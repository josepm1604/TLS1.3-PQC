use std::path::Path;

use proyecto_tls13_pqc::pki::ca::{generate_pki, save_pki_to_dir};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let certs_dir = Path::new("certs");
    println!("[PKI] Generando Root CA (Ed25519) y certificado de servidor para localhost / 127.0.0.1...");

    let bundle = generate_pki(&["localhost", "127.0.0.1"])?;
    save_pki_to_dir(&bundle, certs_dir)?;

    println!("[PKI] Archivos creados en ./certs/:");
    println!("      - certs/root_ca.pem  (CA raiz de confianza para el cliente)");
    println!("      - certs/server.crt   (Certificado X.509 del servidor)");
    println!("      - certs/server.key   (Clave privada Ed25519 del servidor)");
    Ok(())
}
