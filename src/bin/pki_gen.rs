use std::path::Path;

use proyecto_tls13_pqc::pki::{
    CA_CERT_FILE, DEFAULT_CERTS_DIR, SERVER_CERT_FILE, SERVER_KEY_FILE, generate_pki,
    save_pki_to_dir,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "[PKI] Generando Root CA (Ed25519) y certificado de servidor para localhost / 127.0.0.1..."
    );

    let bundle = generate_pki(&["localhost", "127.0.0.1"])?;
    save_pki_to_dir(&bundle, Path::new(DEFAULT_CERTS_DIR))?;

    println!("[PKI] Archivos creados en ./{DEFAULT_CERTS_DIR}/:");
    println!("      - {CA_CERT_FILE}  (CA raiz de confianza para el cliente)");
    println!("      - {SERVER_CERT_FILE}   (Certificado X.509 del servidor)");
    println!("      - {SERVER_KEY_FILE}   (Clave privada Ed25519 del servidor)");
    Ok(())
}
