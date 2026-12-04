use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::aead::{AES256_KEY_LEN, GCM_IV_LEN};
use crate::error::{Result, TlsError};

/// SHA-384 produce 48 bytes (requerido por `TLS_AES_256_GCM_SHA384`).
pub const HASH_LEN: usize = 48;

/// Digest o secreto de longitud `HASH_LEN`.
pub type Secret = [u8; HASH_LEN];

type HmacSha384 = Hmac<Sha384>;

/// Acumulador del Transcript Hash (SHA-384 de todos los mensajes de handshake).
#[derive(Clone, Default)]
pub struct TranscriptHash {
    hasher: Sha384,
}

impl TranscriptHash {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Agrega los bytes crudos de un mensaje de handshake (incluyendo su cabecera de 4 bytes).
    pub fn update(&mut self, handshake_msg: &[u8]) {
        self.hasher.update(handshake_msg);
    }

    /// Devuelve el digest SHA-384 actual sin reiniciar el acumulador.
    #[must_use]
    pub fn current_hash(&self) -> Secret {
        self.hasher.clone().finalize().into()
    }
}

/// Par `(key, iv)` derivado de un `traffic_secret` para AES-256-GCM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TrafficKeys {
    pub key: [u8; AES256_KEY_LEN],
    pub iv: [u8; GCM_IV_LEN],
}

/// Secretos de trafico `(cliente, servidor)` de una etapa del Key Schedule.
pub struct TrafficSecrets {
    pub client: Zeroizing<Secret>,
    pub server: Zeroizing<Secret>,
}

/// Implementacion del Key Schedule de TLS 1.3 (RFC 8446 §7.1) sobre SHA-384.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule {
    current_secret: Secret,
}

impl KeySchedule {
    /// Inicializa el Key Schedule en `Early Secret = HKDF-Extract(0, 0)` (sin PSK).
    #[must_use]
    pub fn new() -> Self {
        let zeros = [0u8; HASH_LEN];
        let (prk, _) = Hkdf::<Sha384>::extract(Some(&zeros), &zeros);
        Self {
            current_secret: prk.into(),
        }
    }

    /// Avanza a `Handshake Secret` mezclando el secreto compartido del intercambio hibrido.
    ///
    /// # Errors
    /// Falla si HKDF no puede expandir las etiquetas.
    pub fn advance_to_handshake(
        &mut self,
        shared_secret: &[u8],
        transcript_hash: &Secret,
    ) -> Result<TrafficSecrets> {
        self.advance(
            shared_secret,
            b"c hs traffic",
            b"s hs traffic",
            transcript_hash,
        )
    }

    /// Avanza a `Master Secret` (IKM = ceros) tras el `Server Finished`.
    ///
    /// # Errors
    /// Falla si HKDF no puede expandir las etiquetas.
    pub fn advance_to_master(&mut self, transcript_hash: &Secret) -> Result<TrafficSecrets> {
        self.advance(
            &[0u8; HASH_LEN],
            b"c ap traffic",
            b"s ap traffic",
            transcript_hash,
        )
    }

    /// `secret = HKDF-Extract(Derive-Secret(secret, "derived", ""), ikm)` y deriva ambos secretos de trafico.
    fn advance(
        &mut self,
        ikm: &[u8],
        client_label: &[u8],
        server_label: &[u8],
        transcript_hash: &Secret,
    ) -> Result<TrafficSecrets> {
        let derived = derive_secret(&self.current_secret, b"derived", &sha384_empty())?;
        let (prk, _) = Hkdf::<Sha384>::extract(Some(&derived), ikm);
        self.current_secret = prk.into();

        Ok(TrafficSecrets {
            client: Zeroizing::new(derive_secret(
                &self.current_secret,
                client_label,
                transcript_hash,
            )?),
            server: Zeroizing::new(derive_secret(
                &self.current_secret,
                server_label,
                transcript_hash,
            )?),
        })
    }
}

impl Default for KeySchedule {
    fn default() -> Self {
        Self::new()
    }
}

/// `HKDF-Expand-Label(Secret, Label, Context, Length)` segun RFC 8446 §7.1.
///
/// # Errors
/// Falla si la etiqueta, el contexto o la salida exceden los limites del formato.
pub fn hkdf_expand_label(
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    const PREFIX: &[u8] = b"tls13 ";
    let too_long = || TlsError::Crypto("Parametro excede su limite en HKDF-Expand-Label".into());
    let out_len = u16::try_from(out.len()).map_err(|_| too_long())?;
    let label_len = u8::try_from(PREFIX.len() + label.len()).map_err(|_| too_long())?;
    let context_len = u8::try_from(context.len()).map_err(|_| too_long())?;

    let mut hkdf_label = Vec::with_capacity(4 + label_len as usize + context.len());
    hkdf_label.extend_from_slice(&out_len.to_be_bytes());
    hkdf_label.push(label_len);
    hkdf_label.extend_from_slice(PREFIX);
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context_len);
    hkdf_label.extend_from_slice(context);

    Hkdf::<Sha384>::from_prk(secret)
        .map_err(|_| TlsError::Crypto("PRK invalida en HKDF-Expand-Label".into()))?
        .expand(&hkdf_label, out)
        .map_err(|_| TlsError::Crypto("Fallo en HKDF-Expand-Label".into()))
}

/// `Derive-Secret(Secret, Label, Transcript-Hash)` = `HKDF-Expand-Label(..., HASH_LEN)`.
///
/// # Errors
/// Propaga los errores de [`hkdf_expand_label`].
pub fn derive_secret(secret: &Secret, label: &[u8], transcript_hash: &Secret) -> Result<Secret> {
    let mut out = [0u8; HASH_LEN];
    hkdf_expand_label(secret, label, transcript_hash, &mut out)?;
    Ok(out)
}

/// Deriva `key` (32 B para AES-256) e `iv` (12 B para GCM) a partir de un `traffic_secret`.
///
/// # Errors
/// Propaga los errores de [`hkdf_expand_label`].
pub fn derive_traffic_keys(traffic_secret: &Secret) -> Result<TrafficKeys> {
    let mut keys = TrafficKeys {
        key: [0u8; AES256_KEY_LEN],
        iv: [0u8; GCM_IV_LEN],
    };
    hkdf_expand_label(traffic_secret, b"key", b"", &mut keys.key)?;
    hkdf_expand_label(traffic_secret, b"iv", b"", &mut keys.iv)?;
    Ok(keys)
}

/// Calcula `verify_data = HMAC(finished_key, Transcript-Hash)` para el mensaje `Finished` (RFC 8446 §4.4.4).
///
/// # Errors
/// Propaga los errores de [`hkdf_expand_label`].
pub fn compute_finished_mac(
    base_traffic_secret: &Secret,
    transcript_hash: &Secret,
) -> Result<Secret> {
    let mut finished_key = Zeroizing::new([0u8; HASH_LEN]);
    hkdf_expand_label(base_traffic_secret, b"finished", b"", finished_key.as_mut())?;

    let mut mac = <HmacSha384 as Mac>::new_from_slice(finished_key.as_ref())
        .map_err(|_| TlsError::Crypto("No se pudo inicializar HMAC-SHA384".into()))?;
    mac.update(transcript_hash);
    Ok(mac.finalize().into_bytes().into())
}

fn sha384_empty() -> Secret {
    Sha384::digest([]).into()
}
