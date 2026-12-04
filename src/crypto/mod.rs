//! Primitivas criptograficas y Key Schedule de TLS 1.3 (RFC 8446):
//! - Intercambio de claves hibrido post-cuantico: X25519 + ML-KEM-768 (FIPS 203)
//! - Cifrado autenticado AEAD: AES-256-GCM
//! - Derivacion de claves: HKDF-SHA384 y HMAC-SHA384 (suite TLS_AES_256_GCM_SHA384)

pub mod aead;
pub mod kem;
pub mod schedule;

pub use aead::{AES256_KEY_LEN, GCM_IV_LEN, GCM_TAG_LEN, TrafficCipher};
pub use kem::{
    HYBRID_CLIENT_SHARE_LEN, HYBRID_SECRET_LEN, HYBRID_SERVER_SHARE_LEN, HybridClientKeyExchange,
    HybridSecret, HybridServerOutput, NAMED_GROUP_X25519_MLKEM768,
};
pub use schedule::{
    HASH_LEN, KeySchedule, Secret, TrafficKeys, TrafficSecrets, TranscriptHash,
    compute_finished_mac,
};
