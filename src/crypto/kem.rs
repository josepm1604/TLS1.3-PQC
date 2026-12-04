use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::error::{Result, TlsError};

/// Codigo IANA del grupo hibrido X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem).
pub const NAMED_GROUP_X25519_MLKEM768: u16 = 0x11EC;

/// ML-KEM-768 EncapsulationKey = 1184 bytes; X25519 PublicKey = 32 bytes.
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const X25519_PUB_LEN: usize = 32;

pub const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_PUB_LEN; // 1216 bytes
pub const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_PUB_LEN; // 1120 bytes

/// Estado efimero del cliente para el intercambio de claves hibrido X25519 + ML-KEM-768.
pub struct HybridClientKeyExchange {
    mlkem_dk: DecapsulationKey<MlKem768Params>,
    mlkem_ek_bytes: Vec<u8>,
    x25519_secret: EphemeralSecret,
    x25519_pub_bytes: [u8; X25519_PUB_LEN],
}

/// Resultado generado por el servidor tras encapsular contra el KeyShare del cliente.
pub struct HybridServerOutput {
    /// `ct_mlkem (1088 B) || server_x25519_pub (32 B)`
    pub server_share: Vec<u8>,
    /// Secreto compartido combinado `ss_mlkem (32 B) || ss_x25519 (32 B)` = 64 bytes.
    pub shared_secret: Zeroizing<Vec<u8>>,
}

impl HybridClientKeyExchange {
    /// Genera un par de claves efimero ML-KEM-768 + X25519.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
        let mlkem_ek_bytes = mlkem_ek.as_bytes().as_slice().to_vec();

        let x25519_secret = EphemeralSecret::random_from_rng(&mut rng);
        let x25519_pub = X25519PublicKey::from(&x25519_secret);
        let x25519_pub_bytes = x25519_pub.to_bytes();

        Self {
            mlkem_dk,
            mlkem_ek_bytes,
            x25519_secret,
            x25519_pub_bytes,
        }
    }

    /// Serializa el KeyShare del cliente: `ek_mlkem (1184 B) || x25519_pub (32 B)`.
    pub fn client_share_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
        out.extend_from_slice(&self.mlkem_ek_bytes);
        out.extend_from_slice(&self.x25519_pub_bytes);
        out
    }

    /// Completa el intercambio en el lado cliente usando el `server_share` recibido en `ServerHello`.
    pub fn decapsulate(self, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if server_share.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(TlsError::Crypto(format!(
                "server_share invalido: esperados {HYBRID_SERVER_SHARE_LEN} bytes, recibidos {}",
                server_share.len()
            )));
        }

        let (ct_slice, x25519_slice) = server_share.split_at(MLKEM768_CT_LEN);

        // 1. Decapsular secreto post-cuantico ML-KEM-768
        let ct: Ciphertext<MlKem768> = ct_slice
            .try_into()
            .map_err(|_| TlsError::Crypto("Ciphertext ML-KEM-768 con longitud invalida".into()))?;
        let ss_mlkem = self
            .mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| TlsError::Crypto("Fallo al decapsular ML-KEM-768".into()))?;

        // 2. Calcular Diffie-Hellman clasico X25519
        let server_x25519_arr: [u8; X25519_PUB_LEN] = x25519_slice
            .try_into()
            .map_err(|_| TlsError::Crypto("Clave publica X25519 invalida".into()))?;
        let server_x25519_pub = X25519PublicKey::from(server_x25519_arr);
        let ss_x25519 = self.x25519_secret.diffie_hellman(&server_x25519_pub);

        // 3. Combinar ambos secretos: ss_mlkem || ss_x25519 (segun draft X25519MLKEM768)
        let mut combined = Vec::with_capacity(64);
        combined.extend_from_slice(ss_mlkem.as_slice());
        combined.extend_from_slice(ss_x25519.as_bytes());
        Ok(Zeroizing::new(combined))
    }
}

/// Ejecuta el lado servidor del intercambio hibrido: encapsula con ML-KEM-768 y hace DH con X25519.
pub fn server_encapsulate(client_share: &[u8]) -> Result<HybridServerOutput> {
    if client_share.len() != HYBRID_CLIENT_SHARE_LEN {
        return Err(TlsError::Crypto(format!(
            "client_share invalido: esperados {HYBRID_CLIENT_SHARE_LEN} bytes, recibidos {}",
            client_share.len()
        )));
    }

    let (ek_slice, x25519_slice) = client_share.split_at(MLKEM768_EK_LEN);
    let mut rng = OsRng;

    // 1. Encapsular con la clave publica ML-KEM-768 del cliente
    let ek_encoded = ek_slice
        .try_into()
        .map_err(|_| TlsError::Crypto("EncapsulationKey ML-KEM-768 invalida".into()))?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(ek_encoded);
    let (ct_mlkem, ss_mlkem) = ek
        .encapsulate(&mut rng)
        .map_err(|_| TlsError::Crypto("Fallo al encapsular ML-KEM-768".into()))?;

    // 2. Generar clave efimera X25519 del servidor y calcular secreto compartido
    let server_x25519_secret = EphemeralSecret::random_from_rng(&mut rng);
    let server_x25519_pub = X25519PublicKey::from(&server_x25519_secret);
    let client_x25519_arr: [u8; X25519_PUB_LEN] = x25519_slice
        .try_into()
        .map_err(|_| TlsError::Crypto("Clave publica X25519 del cliente invalida".into()))?;
    let ss_x25519 = server_x25519_secret.diffie_hellman(&X25519PublicKey::from(client_x25519_arr));

    // 3. Empaquetar server_share y secreto compartido combinado
    let mut server_share = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
    server_share.extend_from_slice(ct_mlkem.as_slice());
    server_share.extend_from_slice(server_x25519_pub.as_bytes());

    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(ss_mlkem.as_slice());
    combined.extend_from_slice(ss_x25519.as_bytes());

    Ok(HybridServerOutput {
        server_share,
        shared_secret: Zeroizing::new(combined),
    })
}
