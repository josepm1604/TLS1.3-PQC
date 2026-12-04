use std::io::{Read, Write};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::crypto::kem::{
    HybridClientKeyExchange, NAMED_GROUP_X25519_MLKEM768, server_encapsulate,
};
use crate::crypto::schedule::{
    KeySchedule, TranscriptHash, compute_finished_mac, derive_traffic_keys,
};
use crate::crypto::TrafficCipher;
use crate::error::{Result, TlsError};
use crate::pki::verify_server_certificate;
use crate::tls::messages::{
    CertificateMsg, CertificateVerify, ClientHello, EncryptedExtensions, Finished, HandshakeType,
    SIG_SCHEME_ED25519, ServerHello, TLS_AES_256_GCM_SHA384, build_server_cert_verify_input,
    unwrap_handshake_message,
};
use crate::tls::record::{
    ContentType, read_encrypted_record, read_plaintext_record, write_encrypted_record,
    write_plaintext_record,
};
use crate::tls::stream::TlsStream;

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
pub fn client_handshake<S: Read + Write>(
    mut stream: S,
    config: &ClientConfig,
) -> Result<TlsStream<S>> {
    let mut transcript = TranscriptHash::new();
    let mut key_schedule = KeySchedule::new();

    // 1. Generar clave efimera hibrida (ML-KEM-768 + X25519) y enviar ClientHello
    let kem_client = HybridClientKeyExchange::generate();
    let mut client_random = [0u8; 32];
    OsRng.fill_bytes(&mut client_random);

    let client_hello = ClientHello {
        random: client_random,
        cipher_suite: TLS_AES_256_GCM_SHA384,
        named_group: NAMED_GROUP_X25519_MLKEM768,
        server_name: config.server_name.clone(),
        key_share: kem_client.client_share_bytes(),
    };
    let ch_raw = client_hello.encode()?;
    transcript.update(&ch_raw);
    write_plaintext_record(&mut stream, ContentType::Handshake, &ch_raw)?;

    // 2. Recibir ServerHello y completar intercambio hibrido ML-KEM-768 + X25519
    let (rec_type, sh_raw) = read_plaintext_record(&mut stream)?;
    expect_content_type(rec_type, ContentType::Handshake)?;
    let (hs_type, sh_body) = unwrap_handshake_message(&sh_raw)?;
    expect_handshake_type(hs_type, HandshakeType::ServerHello)?;
    let server_hello = ServerHello::decode(sh_body)?;

    if server_hello.cipher_suite != TLS_AES_256_GCM_SHA384 {
        return Err(TlsError::Protocol(
            "El servidor selecciono una cipher suite no soportada".into(),
        ));
    }
    if server_hello.named_group != NAMED_GROUP_X25519_MLKEM768 {
        return Err(TlsError::Protocol(
            "El servidor selecciono un grupo PQC no soportado".into(),
        ));
    }

    transcript.update(&sh_raw);
    let shared_secret = kem_client.decapsulate(&server_hello.key_share)?;

    // 3. Derivar Handshake Traffic Keys (AES-256-GCM)
    let (client_hts, server_hts) =
        key_schedule.advance_to_handshake(&shared_secret, &transcript.current_hash())?;
    let client_hs_keys = derive_traffic_keys(&client_hts)?;
    let server_hs_keys = derive_traffic_keys(&server_hts)?;
    let mut client_hs_cipher = TrafficCipher::new(&client_hs_keys.key, client_hs_keys.iv);
    let mut server_hs_cipher = TrafficCipher::new(&server_hs_keys.key, server_hs_keys.iv);

    // 4. Recibir EncryptedExtensions (cifrado con server_hs_cipher)
    let (t, ee_raw) = read_encrypted_record(&mut stream, &mut server_hs_cipher)?;
    expect_content_type(t, ContentType::Handshake)?;
    let (hs_type, ee_body) = unwrap_handshake_message(&ee_raw)?;
    expect_handshake_type(hs_type, HandshakeType::EncryptedExtensions)?;
    let _ee = EncryptedExtensions::decode(ee_body)?;
    transcript.update(&ee_raw);

    // 5. Recibir Certificate y verificar cadena PKI contra nuestra Root CA + SAN
    let (t, cert_raw) = read_encrypted_record(&mut stream, &mut server_hs_cipher)?;
    expect_content_type(t, ContentType::Handshake)?;
    let (hs_type, cert_body) = unwrap_handshake_message(&cert_raw)?;
    expect_handshake_type(hs_type, HandshakeType::Certificate)?;
    let cert_msg = CertificateMsg::decode(cert_body)?;

    let server_verifying_key = verify_server_certificate(
        &cert_msg.cert_der,
        &config.ca_cert_der,
        &config.server_name,
    )?;
    transcript.update(&cert_raw);

    // 6. Recibir CertificateVerify y comprobar firma Ed25519 sobre el Transcript Hash
    let transcript_before_cv = transcript.current_hash();
    let (t, cv_raw) = read_encrypted_record(&mut stream, &mut server_hs_cipher)?;
    expect_content_type(t, ContentType::Handshake)?;
    let (hs_type, cv_body) = unwrap_handshake_message(&cv_raw)?;
    expect_handshake_type(hs_type, HandshakeType::CertificateVerify)?;
    let cert_verify = CertificateVerify::decode(cv_body)?;

    if cert_verify.signature_scheme != SIG_SCHEME_ED25519 {
        return Err(TlsError::Protocol(
            "Esquema de firma no soportado en CertificateVerify".into(),
        ));
    }
    let sig_bytes: [u8; 64] = cert_verify
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| TlsError::VerificationFailed("Longitud de firma Ed25519 invalida".into()))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let verify_input = build_server_cert_verify_input(&transcript_before_cv);
    server_verifying_key
        .verify(&verify_input, &signature)
        .map_err(|_| {
            TlsError::VerificationFailed("Firma CertificateVerify del servidor invalida".into())
        })?;
    transcript.update(&cv_raw);

    // 7. Recibir Server Finished y verificar HMAC-SHA384
    let expected_server_fin = compute_finished_mac(&server_hts, &transcript.current_hash())?;
    let (t, sfin_raw) = read_encrypted_record(&mut stream, &mut server_hs_cipher)?;
    expect_content_type(t, ContentType::Handshake)?;
    let (hs_type, sfin_body) = unwrap_handshake_message(&sfin_raw)?;
    expect_handshake_type(hs_type, HandshakeType::Finished)?;
    let server_finished = Finished::decode(sfin_body)?;

    if !constant_time_eq(&expected_server_fin, &server_finished.verify_data) {
        return Err(TlsError::VerificationFailed(
            "Server Finished MAC invalido".into(),
        ));
    }
    transcript.update(&sfin_raw);

    // 8. Derivar Application Traffic Keys (tras Server Finished, RFC 8446 §7.1)
    let (client_ats, server_ats) = key_schedule.advance_to_master(&transcript.current_hash())?;
    let client_app_keys = derive_traffic_keys(&client_ats)?;
    let server_app_keys = derive_traffic_keys(&server_ats)?;

    // 9. Enviar Client Finished (cifrado aun con client_hs_cipher)
    let client_verify_data = compute_finished_mac(&client_hts, &transcript.current_hash())?;
    let cfin_raw = Finished {
        verify_data: client_verify_data,
    }
    .encode()?;
    write_encrypted_record(
        &mut stream,
        &mut client_hs_cipher,
        ContentType::Handshake,
        &cfin_raw,
    )?;

    // 10. Instalar claves de aplicacion y devolver TlsStream listo para HTTPS
    let read_cipher = TrafficCipher::new(&server_app_keys.key, server_app_keys.iv);
    let write_cipher = TrafficCipher::new(&client_app_keys.key, client_app_keys.iv);
    Ok(TlsStream::new(stream, read_cipher, write_cipher))
}

/// Ejecuta el Handshake TLS 1.3 (lado servidor) sobre un transporte `Read + Write` (p. ej. `TcpStream`).
pub fn server_handshake<S: Read + Write>(
    mut stream: S,
    config: &ServerConfig,
) -> Result<TlsStream<S>> {
    let mut transcript = TranscriptHash::new();
    let mut key_schedule = KeySchedule::new();

    // 1. Recibir ClientHello
    let (rec_type, ch_raw) = read_plaintext_record(&mut stream)?;
    expect_content_type(rec_type, ContentType::Handshake)?;
    let (hs_type, ch_body) = unwrap_handshake_message(&ch_raw)?;
    expect_handshake_type(hs_type, HandshakeType::ClientHello)?;
    let client_hello = ClientHello::decode(ch_body)?;

    if client_hello.cipher_suite != TLS_AES_256_GCM_SHA384 {
        return Err(TlsError::Protocol(
            "El cliente no ofrecio TLS_AES_256_GCM_SHA384".into(),
        ));
    }
    if client_hello.named_group != NAMED_GROUP_X25519_MLKEM768 {
        return Err(TlsError::Protocol(
            "El cliente no ofrecio X25519MLKEM768".into(),
        ));
    }
    transcript.update(&ch_raw);

    // 2. Encapsular con ML-KEM-768 + X25519 y enviar ServerHello
    let kem_out = server_encapsulate(&client_hello.key_share)?;
    let mut server_random = [0u8; 32];
    OsRng.fill_bytes(&mut server_random);

    let server_hello = ServerHello {
        random: server_random,
        cipher_suite: TLS_AES_256_GCM_SHA384,
        named_group: NAMED_GROUP_X25519_MLKEM768,
        key_share: kem_out.server_share,
    };
    let sh_raw = server_hello.encode()?;
    transcript.update(&sh_raw);
    write_plaintext_record(&mut stream, ContentType::Handshake, &sh_raw)?;

    // 3. Derivar Handshake Traffic Keys (AES-256-GCM)
    let (client_hts, server_hts) =
        key_schedule.advance_to_handshake(&kem_out.shared_secret, &transcript.current_hash())?;
    let client_hs_keys = derive_traffic_keys(&client_hts)?;
    let server_hs_keys = derive_traffic_keys(&server_hts)?;
    let mut client_hs_cipher = TrafficCipher::new(&client_hs_keys.key, client_hs_keys.iv);
    let mut server_hs_cipher = TrafficCipher::new(&server_hs_keys.key, server_hs_keys.iv);

    // 4. Enviar EncryptedExtensions
    let ee_raw = EncryptedExtensions {
        alpn: "http/1.1".to_string(),
    }
    .encode()?;
    transcript.update(&ee_raw);
    write_encrypted_record(
        &mut stream,
        &mut server_hs_cipher,
        ContentType::Handshake,
        &ee_raw,
    )?;

    // 5. Enviar Certificate (X.509 DER)
    let cert_raw = CertificateMsg {
        cert_der: config.server_cert_der.clone(),
    }
    .encode()?;
    transcript.update(&cert_raw);
    write_encrypted_record(
        &mut stream,
        &mut server_hs_cipher,
        ContentType::Handshake,
        &cert_raw,
    )?;

    // 6. Firmar Transcript Hash y enviar CertificateVerify
    let verify_input = build_server_cert_verify_input(&transcript.current_hash());
    let signature = config.signing_key.sign(&verify_input);
    let cv_raw = CertificateVerify {
        signature_scheme: SIG_SCHEME_ED25519,
        signature: signature.to_bytes().to_vec(),
    }
    .encode()?;
    transcript.update(&cv_raw);
    write_encrypted_record(
        &mut stream,
        &mut server_hs_cipher,
        ContentType::Handshake,
        &cv_raw,
    )?;

    // 7. Enviar Server Finished
    let server_verify_data = compute_finished_mac(&server_hts, &transcript.current_hash())?;
    let sfin_raw = Finished {
        verify_data: server_verify_data,
    }
    .encode()?;
    transcript.update(&sfin_raw);
    write_encrypted_record(
        &mut stream,
        &mut server_hs_cipher,
        ContentType::Handshake,
        &sfin_raw,
    )?;

    // 8. Derivar Application Traffic Keys (con transcript hasta Server Finished)
    let transcript_for_client_fin = transcript.current_hash();
    let (client_ats, server_ats) = key_schedule.advance_to_master(&transcript_for_client_fin)?;
    let client_app_keys = derive_traffic_keys(&client_ats)?;
    let server_app_keys = derive_traffic_keys(&server_ats)?;

    // 9. Recibir y verificar Client Finished
    let expected_client_fin = compute_finished_mac(&client_hts, &transcript_for_client_fin)?;
    let (t, cfin_raw) = read_encrypted_record(&mut stream, &mut client_hs_cipher)?;
    expect_content_type(t, ContentType::Handshake)?;
    let (hs_type, cfin_body) = unwrap_handshake_message(&cfin_raw)?;
    expect_handshake_type(hs_type, HandshakeType::Finished)?;
    let client_finished = Finished::decode(cfin_body)?;

    if !constant_time_eq(&expected_client_fin, &client_finished.verify_data) {
        return Err(TlsError::VerificationFailed(
            "Client Finished MAC invalido".into(),
        ));
    }

    // 10. Instalar claves de aplicacion y devolver TlsStream listo para HTTPS
    let read_cipher = TrafficCipher::new(&client_app_keys.key, client_app_keys.iv);
    let write_cipher = TrafficCipher::new(&server_app_keys.key, server_app_keys.iv);
    Ok(TlsStream::new(stream, read_cipher, write_cipher))
}

fn expect_content_type(got: ContentType, expected: ContentType) -> Result<()> {
    if got != expected {
        return Err(TlsError::Protocol(format!(
            "ContentType inesperado: esperado {expected:?}, recibido {got:?}"
        )));
    }
    Ok(())
}

fn expect_handshake_type(got: HandshakeType, expected: HandshakeType) -> Result<()> {
    if got != expected {
        return Err(TlsError::Protocol(format!(
            "Mensaje Handshake inesperado: esperado {expected:?}, recibido {got:?}"
        )));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
