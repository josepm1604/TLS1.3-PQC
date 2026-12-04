//! Infraestructura de Clave Publica (PKI):
//! - Generacion de Autoridad Certificadora Raiz (Root CA)
//! - Emision de certificados de servidor X.509 firmados por la CA
//! - Verificacion de cadena de confianza, vigencia y hostname (SAN)

pub mod ca;
pub mod verify;

pub use ca::{PkiBundle, generate_pki, load_pem_cert_der, load_signing_key};
pub use verify::verify_server_certificate;
