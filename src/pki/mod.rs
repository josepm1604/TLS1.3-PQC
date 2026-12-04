//! Infraestructura de Clave Publica (PKI):
//! - Generacion de Autoridad Certificadora Raiz (Root CA)
//! - Emision de certificados de servidor X.509 firmados por la CA
//! - Verificacion de cadena de confianza, vigencia y hostname (SAN)

pub mod ca;
pub mod verify;

pub use ca::{
    CA_CERT_FILE, DEFAULT_CERTS_DIR, PkiBundle, SERVER_CERT_FILE, SERVER_KEY_FILE, generate_pki,
    load_pem_cert_der, load_signing_key, parse_signing_key, save_pki_to_dir,
};
pub use verify::verify_server_certificate;
