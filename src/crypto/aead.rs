use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use zeroize::Zeroize;

use crate::crypto::schedule::{Secret, derive_traffic_keys};
use crate::error::{Result, TlsError};

pub const AES256_KEY_LEN: usize = 32;
pub const GCM_IV_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;

/// Cifrador de trafico TLS 1.3 usando AES-256-GCM.
///
/// Mantiene un contador monotono `seq_num` de 64 bits. Cada registro cifra con:
/// `nonce = iv XOR (0x00000000 || seq_num_be64)` (RFC 8446 §5.3).
pub struct TrafficCipher {
    cipher: Aes256Gcm,
    iv: [u8; GCM_IV_LEN],
    seq_num: u64,
}

impl Drop for TrafficCipher {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl TrafficCipher {
    #[must_use]
    pub fn new(key: &[u8; AES256_KEY_LEN], iv: [u8; GCM_IV_LEN]) -> Self {
        Self {
            cipher: Aes256Gcm::new(key.into()),
            iv,
            seq_num: 0,
        }
    }

    /// Deriva `(key, iv)` de un `traffic_secret` (RFC 8446 §7.3) y crea el cifrador.
    ///
    /// # Errors
    /// Propaga los errores de HKDF al derivar las claves.
    pub fn from_secret(traffic_secret: &Secret) -> Result<Self> {
        let keys = derive_traffic_keys(traffic_secret)?;
        Ok(Self::new(&keys.key, keys.iv))
    }

    /// Calcula el nonce de 96 bits para el registro actual segun RFC 8446 §5.3.
    fn next_nonce(&mut self) -> Result<[u8; GCM_IV_LEN]> {
        let seq = self.seq_num;
        self.seq_num = self
            .seq_num
            .checked_add(1)
            .ok_or_else(|| TlsError::Crypto("Desbordamiento de sequence number TLS 1.3".into()))?;

        let mut nonce = self.iv;
        // XOR de los ultimos 8 bytes del IV con seq_num en big-endian
        for (n, s) in nonce[GCM_IV_LEN - 8..].iter_mut().zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        Ok(nonce)
    }

    /// Cifra `plaintext` autenticando la cabecera de 5 bytes `aad` (`TLSCiphertext` header).
    ///
    /// # Errors
    /// Falla si se agota el `seq_num` o si AES-GCM rechaza la entrada.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| TlsError::Crypto("Fallo al cifrar registro con AES-256-GCM".into()))
    }

    /// Descifra y verifica el tag GCM de 16 bytes y el `aad`.
    ///
    /// # Errors
    /// Falla si el tag no verifica (registro manipulado) o se agota el `seq_num`.
    pub fn decrypt(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                TlsError::VerificationFailed(
                    "Tag AES-256-GCM invalido: registro corrupto o manipulado".into(),
                )
            })
    }
}
