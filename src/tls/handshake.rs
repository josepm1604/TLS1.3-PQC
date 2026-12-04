use std::io::{Read, Write};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::crypto::TrafficCipher;
use crate::crypto::kem::{
    HybridClientKeyExchange, NAMED_GROUP_X25519_MLKEM768, server_encapsulate,
};
use crate::crypto::schedule::{
    KeySchedule, Secret, TrafficSecrets, TranscriptHash, compute_finished_mac,
};
use crate::error::{Result, TlsError};
use crate::pki::verify_server_certificate;
use crate::tls::messages::{
    CertificateMsg, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    HandshakeMessage, SIG_SCHEME_ED25519, ServerHello, TLS_AES_256_GCM_SHA384,
    build_server_cert_verify_input,
};
use crate::tls::record::{
    ContentType, read_encrypted_record, read_plaintext_record, write_encrypted_record,
    write_plaintext_record,
};
use crate::tls::stream::TlsStream;

/// Protocolo de aplicacion anunciado via ALPN.
const ALPN_HTTP11: &str = "http/1.1";

/// Configuracion del servidor TLS 1.3 (certificado X.509 en DER y clave privada Ed25519).
#[derive(Clone)]
pub struct ServerConfig {
    pub server_cert_der: Vec<u8>,
    pub signing_key: SigningKey,
}

/// Configuracion del cliente TLS 1.3 (Root CA de confianza en DER y hostname esperado).
#[derive(Clone)]
pub struct ClientConfig {
    pub ca_cert_der: Vec<u8>,
    pub server_name: String,
}

/// Ejecuta el Handshake TLS 1.3 (lado cliente) sobre un transporte `Read + Write` (p. ej. `TcpStream`).
///
/// # Errors
/// Falla ante errores de E/S, mensajes inesperados, parametros no soportados,
/// un certificado no confiable o una firma / `Finished` invalidos.
pub fn client_handshake<S: Read + Write>(stream: S, config: &ClientConfig) -> Result<TlsStream<S>> {
    let mut io = HandshakeIo::new(stream);
    let mut key_schedule = KeySchedule::new();

    // 1. Clave efimera hibrida (ML-KEM-768 + X25519) -> ClientHello
    let kem_client = HybridClientKeyExchange::generate();
    io.send(
        None,
        &ClientHello {
            random: random_32(),
            cipher_suite: TLS_AES_256_GCM_SHA384,
            named_group: NAMED_GROUP_X25519_MLKEM768,
            server_name: config.server_name.clone(),
            key_share: kem_client.client_share_bytes(),
        },
    )?;

    // 2. ServerHello -> secreto compartido hibrido
    let server_hello: ServerHello = io.recv(None)?;
    check_negotiated(server_hello.cipher_suite, server_hello.named_group)?;
    let shared_secret = kem_client.decapsulate(&server_hello.key_share)?;

    // 3. Handshake Traffic Keys
    let hs = key_schedule.advance_to_handshake(shared_secret.as_ref(), &io.transcript_hash())?;
    let (mut client_hs, mut server_hs) = ciphers(&hs)?;

    // 4. EncryptedExtensions (solo informativo en esta implementacion)
    let _: EncryptedExtensions = io.recv(Some(&mut server_hs))?;

    // 5. Certificate: cadena contra la Root CA + SAN
    let cert: CertificateMsg = io.recv(Some(&mut server_hs))?;
    let server_key =
        verify_server_certificate(&cert.cert_der, &config.ca_cert_der, &config.server_name)?;

    // 6. CertificateVerify: firma Ed25519 sobre el transcript hasta Certificate
    let transcript_before_cv = io.transcript_hash();
    let cert_verify: CertificateVerify = io.recv(Some(&mut server_hs))?;
    verify_certificate_verify(&server_key, &transcript_before_cv, &cert_verify)?;

    // 7. Server Finished: HMAC sobre el transcript hasta CertificateVerify
    let transcript_before_sfin = io.transcript_hash();
    let server_finished: Finished = io.recv(Some(&mut server_hs))?;
    verify_finished(&hs.server, &transcript_before_sfin, &server_finished)?;

    // 8. Application Traffic Keys (transcript hasta Server Finished, RFC 8446 §7.1)
    let transcript_after_sfin = io.transcript_hash();
    let app = key_schedule.advance_to_master(&transcript_after_sfin)?;

    // 9. Client Finished (aun con la clave de handshake del cliente)
    let verify_data = compute_finished_mac(&hs.client, &transcript_after_sfin)?;
    io.send(Some(&mut client_hs), &Finished { verify_data })?;

    // 10. TlsStream listo para HTTPS
    let (client_app, server_app) = ciphers(&app)?;
    Ok(TlsStream::new(io.stream, server_app, client_app))
}

/// Ejecuta el Handshake TLS 1.3 (lado servidor) sobre un transporte `Read + Write` (p. ej. `TcpStream`).
///
/// # Errors
/// Falla ante errores de E/S, mensajes inesperados, parametros no soportados
/// o un `Finished` del cliente invalido.
pub fn server_handshake<S: Read + Write>(stream: S, config: &ServerConfig) -> Result<TlsStream<S>> {
    let mut io = HandshakeIo::new(stream);
    let mut key_schedule = KeySchedule::new();

    // 1. ClientHello
    let client_hello: ClientHello = io.recv(None)?;
    check_negotiated(client_hello.cipher_suite, client_hello.named_group)?;

    // 2. Encapsular ML-KEM-768 + X25519 -> ServerHello
    let kem_out = server_encapsulate(&client_hello.key_share)?;
    io.send(
        None,
        &ServerHello {
            random: random_32(),
            cipher_suite: TLS_AES_256_GCM_SHA384,
            named_group: NAMED_GROUP_X25519_MLKEM768,
            key_share: kem_out.server_share,
        },
    )?;

    // 3. Handshake Traffic Keys
    let hs =
        key_schedule.advance_to_handshake(kem_out.shared_secret.as_ref(), &io.transcript_hash())?;
    let (mut client_hs, mut server_hs) = ciphers(&hs)?;

    // 4-5. EncryptedExtensions y Certificate
    io.send(
        Some(&mut server_hs),
        &EncryptedExtensions {
            alpn: ALPN_HTTP11.into(),
        },
    )?;
    io.send(
        Some(&mut server_hs),
        &CertificateMsg {
            cert_der: config.server_cert_der.clone(),
        },
    )?;

    // 6. CertificateVerify: firma del transcript hasta Certificate
    let signature = config
        .signing_key
        .sign(&build_server_cert_verify_input(&io.transcript_hash()));
    io.send(
        Some(&mut server_hs),
        &CertificateVerify {
            signature_scheme: SIG_SCHEME_ED25519,
            signature: signature.to_bytes().to_vec(),
        },
    )?;

    // 7. Server Finished
    let verify_data = compute_finished_mac(&hs.server, &io.transcript_hash())?;
    io.send(Some(&mut server_hs), &Finished { verify_data })?;

    // 8. Application Traffic Keys (transcript hasta Server Finished)
    let transcript_after_sfin = io.transcript_hash();
    let app = key_schedule.advance_to_master(&transcript_after_sfin)?;

    // 9. Client Finished
    let client_finished: Finished = io.recv(Some(&mut client_hs))?;
    verify_finished(&hs.client, &transcript_after_sfin, &client_finished)?;

    // 10. TlsStream listo para HTTPS
    let (client_app, server_app) = ciphers(&app)?;
    Ok(TlsStream::new(io.stream, client_app, server_app))
}

/// Transporte del handshake mas el Transcript Hash, que se actualiza con cada mensaje enviado o recibido.
struct HandshakeIo<S> {
    stream: S,
    transcript: TranscriptHash,
}

impl<S: Read + Write> HandshakeIo<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            transcript: TranscriptHash::new(),
        }
    }

    fn transcript_hash(&self) -> Secret {
        self.transcript.current_hash()
    }

    /// Envia `msg` en un registro cifrado con `cipher`, o en claro si es `None` (solo los Hello).
    fn send<M: HandshakeMessage>(
        &mut self,
        cipher: Option<&mut TrafficCipher>,
        msg: &M,
    ) -> Result<()> {
        let raw = msg.encode()?;
        self.transcript.update(&raw);
        match cipher {
            Some(cipher) => {
                write_encrypted_record(&mut self.stream, cipher, ContentType::Handshake, &raw)
            }
            None => write_plaintext_record(&mut self.stream, ContentType::Handshake, &raw),
        }
    }

    /// Recibe un mensaje del tipo `M` (cifrado con `cipher`, o en claro si es `None`).
    fn recv<M: HandshakeMessage>(&mut self, cipher: Option<&mut TrafficCipher>) -> Result<M> {
        let (content_type, raw) = match cipher {
            Some(cipher) => read_encrypted_record(&mut self.stream, cipher)?,
            None => read_plaintext_record(&mut self.stream)?,
        };
        if content_type != ContentType::Handshake {
            return Err(TlsError::Protocol(format!(
                "ContentType inesperado durante el handshake: {content_type:?}"
            )));
        }
        let msg = M::decode(&raw)?;
        self.transcript.update(&raw);
        Ok(msg)
    }
}

/// Cifradores `(cliente, servidor)` para un par de secretos de trafico.
fn ciphers(secrets: &TrafficSecrets) -> Result<(TrafficCipher, TrafficCipher)> {
    Ok((
        TrafficCipher::from_secret(&secrets.client)?,
        TrafficCipher::from_secret(&secrets.server)?,
    ))
}

/// Unica combinacion soportada: `TLS_AES_256_GCM_SHA384` + `X25519MLKEM768`.
fn check_negotiated(cipher_suite: u16, named_group: u16) -> Result<()> {
    if cipher_suite != TLS_AES_256_GCM_SHA384 {
        return Err(TlsError::Protocol(format!(
            "Cipher suite no soportada: 0x{cipher_suite:04x}"
        )));
    }
    if named_group != NAMED_GROUP_X25519_MLKEM768 {
        return Err(TlsError::Protocol(format!(
            "Grupo de intercambio no soportado: 0x{named_group:04x}"
        )));
    }
    Ok(())
}

fn verify_certificate_verify(
    server_key: &VerifyingKey,
    transcript_hash: &Secret,
    cert_verify: &CertificateVerify,
) -> Result<()> {
    if cert_verify.signature_scheme != SIG_SCHEME_ED25519 {
        return Err(TlsError::Protocol(
            "Esquema de firma no soportado en CertificateVerify".into(),
        ));
    }
    let signature = Signature::from_slice(&cert_verify.signature)
        .map_err(|_| TlsError::VerificationFailed("Longitud de firma Ed25519 invalida".into()))?;
    server_key
        .verify(&build_server_cert_verify_input(transcript_hash), &signature)
        .map_err(|_| {
            TlsError::VerificationFailed("Firma CertificateVerify del servidor invalida".into())
        })
}

fn verify_finished(
    base_secret: &Secret,
    transcript_hash: &Secret,
    received: &Finished,
) -> Result<()> {
    let expected = compute_finished_mac(base_secret, transcript_hash)?;
    if constant_time_eq(&expected, &received.verify_data) {
        Ok(())
    } else {
        Err(TlsError::VerificationFailed("Finished MAC invalido".into()))
    }
}

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    OsRng.fill_bytes(&mut out);
    out
}

/// Comparacion en tiempo constante para no filtrar por temporizacion cuantos bytes coinciden.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}
