use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::aead::{AES256_KEY_LEN, GCM_IV_LEN};
use crate::error::{Result, TlsError};

/// SHA-384 produce 48 bytes (requerido por TLS_AES_256_GCM_SHA384).
pub const HASH_LEN: usize = 48;

type HmacSha384 = Hmac<Sha384>;

/// Acumulador del Transcript Hash (SHA-384 de todos los mensajes de handshake).
#[derive(Clone)]
pub struct TranscriptHash {
    hasher: Sha384,
}

impl TranscriptHash {
    pub fn new() -> Self {
        Self {
            hasher: Sha384::new(),
        }
    }

    /// Agrega los bytes crudos de un mensaje de handshake (incluyendo su cabecera de 4 bytes).
    pub fn update(&mut self, handshake_msg: &[u8]) {
        self.hasher.update(handshake_msg);
    }

    /// Devuelve el digest SHA-384 actual sin reiniciar el acumulador.
    pub fn current_hash(&self) -> [u8; HASH_LEN] {
        let digest = self.hasher.clone().finalize();
        let mut out = [0u8; HASH_LEN];
        out.copy_from_slice(&digest);
        out
    }
}

impl Default for TranscriptHash {
    fn default() -> Self {
        Self::new()
    }
}

/// Par `(key, iv)` derivado de un `traffic_secret` para AES-256-GCM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TrafficKeys {
    pub key: [u8; AES256_KEY_LEN],
    pub iv: [u8; GCM_IV_LEN],
}

/// Implementacion del Key Schedule de TLS 1.3 (RFC 8446 §7.1) sobre SHA-384.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule {
    current_secret: [u8; HASH_LEN],
}

impl KeySchedule {
    /// Inicializa el Key Schedule en `Early Secret = HKDF-Extract(0, 0)` (sin PSK).
    pub fn new() -> Self {
        let zeros = [0u8; HASH_LEN];
        let (prk, _) = Hkdf::<Sha384>::extract(Some(&zeros), &zeros);
        let mut early_secret = [0u8; HASH_LEN];
        early_secret.copy_from_slice(&prk);
        Self {
            current_secret: early_secret,
        }
    }

    /// Avanza a `Handshake Secret = HKDF-Extract(Derive-Secret(Early, "derived", ""), shared_secret)`.
    /// Devuelve `(client_handshake_traffic_secret, server_handshake_traffic_secret)`.
    pub fn advance_to_handshake(
        &mut self,
        shared_secret: &[u8],
        transcript_hash: &[u8; HASH_LEN],
    ) -> Result<([u8; HASH_LEN], [u8; HASH_LEN])> {
        let empty_hash = sha384_empty();
        let derived = derive_secret(&self.current_secret, b"derived", &empty_hash)?;

        let (prk, _) = Hkdf::<Sha384>::extract(Some(&derived), shared_secret);
        self.current_secret.copy_from_slice(&prk);

        let client_hts = derive_secret(&self.current_secret, b"c hs traffic", transcript_hash)?;
        let server_hts = derive_secret(&self.current_secret, b"s hs traffic", transcript_hash)?;
        Ok((client_hts, server_hts))
    }

    /// Avanza a `Master Secret = HKDF-Extract(Derive-Secret(Handshake, "derived", ""), 0)`.
    /// Devuelve `(client_application_traffic_secret, server_application_traffic_secret)`.
    pub fn advance_to_master(
        &mut self,
        transcript_hash: &[u8; HASH_LEN],
    ) -> Result<([u8; HASH_LEN], [u8; HASH_LEN])> {
        let empty_hash = sha384_empty();
        let derived = derive_secret(&self.current_secret, b"derived", &empty_hash)?;

        let zeros = [0u8; HASH_LEN];
        let (prk, _) = Hkdf::<Sha384>::extract(Some(&derived), &zeros);
        self.current_secret.copy_from_slice(&prk);

        let client_ats = derive_secret(&self.current_secret, b"c ap traffic", transcript_hash)?;
        let server_ats = derive_secret(&self.current_secret, b"s ap traffic", transcript_hash)?;
        Ok((client_ats, server_ats))
    }
}

impl Default for KeySchedule {
    fn default() -> Self {
        Self::new()
    }
}

/// `HKDF-Expand-Label(Secret, Label, Context, Length)` segun RFC 8446 §7.1.
pub fn hkdf_expand_label(
    secret: &[u8; HASH_LEN],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    if full_label_len > 255 || context.len() > 255 {
        return Err(TlsError::Crypto(
            "Label o contexto excede 255 bytes en HKDF-Expand-Label".into(),
        ));
    }

    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let hk = Hkdf::<Sha384>::from_prk(secret)
        .map_err(|_| TlsError::Crypto("PRK invalida en HKDF-Expand-Label".into()))?;
    hk.expand(&hkdf_label, out)
        .map_err(|_| TlsError::Crypto("Fallo en HKDF-Expand-Label".into()))
}

/// `Derive-Secret(Secret, Label, Transcript-Hash)` = `HKDF-Expand-Label(..., HASH_LEN)`.
pub fn derive_secret(
    secret: &[u8; HASH_LEN],
    label: &[u8],
    transcript_hash: &[u8; HASH_LEN],
) -> Result<[u8; HASH_LEN]> {
    let mut out = [0u8; HASH_LEN];
    hkdf_expand_label(secret, label, transcript_hash, &mut out)?;
    Ok(out)
}

/// Deriva `key` (32 B para AES-256) e `iv` (12 B para GCM) a partir de un `traffic_secret`.
pub fn derive_traffic_keys(traffic_secret: &[u8; HASH_LEN]) -> Result<TrafficKeys> {
    let mut key = [0u8; AES256_KEY_LEN];
    let mut iv = [0u8; GCM_IV_LEN];
    hkdf_expand_label(traffic_secret, b"key", b"", &mut key)?;
    hkdf_expand_label(traffic_secret, b"iv", b"", &mut iv)?;
    Ok(TrafficKeys { key, iv })
}

/// Calcula `verify_data = HMAC(finished_key, Transcript-Hash)` para el mensaje `Finished` (RFC 8446 §4.4.4).
pub fn compute_finished_mac(
    base_traffic_secret: &[u8; HASH_LEN],
    transcript_hash: &[u8; HASH_LEN],
) -> Result<[u8; HASH_LEN]> {
    let mut finished_key = [0u8; HASH_LEN];
    hkdf_expand_label(base_traffic_secret, b"finished", b"", &mut finished_key)?;

    let mut mac = <HmacSha384 as Mac>::new_from_slice(&finished_key)
        .map_err(|_| TlsError::Crypto("No se pudo inicializar HMAC-SHA384".into()))?;
    mac.update(transcript_hash);
    let result = mac.finalize().into_bytes();

    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&result);
    finished_key.zeroize();
    Ok(out)
}

fn sha384_empty() -> [u8; HASH_LEN] {
    let digest = Sha384::digest([]);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}
