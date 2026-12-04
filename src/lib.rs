//! # ProyectoTLS1.3-PQC
//!
//! Implementacion educativa (nivel intermedio) de TLS 1.3 + HTTPS sobre sockets TCP
//! con PKI propia (X.509 + Ed25519), intercambio de claves hibrido post-cuantico
//! `X25519 + ML-KEM-768` (NIST FIPS 203) y cifrado autenticado `TLS_AES_256_GCM_SHA384`.

pub mod crypto;
pub mod error;
pub mod http;
pub mod pki;
pub mod tls;

pub use error::{Result, TlsError};

/// Direccion de la demo `https-server` / `https-client`.
pub const DEMO_ADDR: &str = "127.0.0.1:8443";
