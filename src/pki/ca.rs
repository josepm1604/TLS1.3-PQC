use std::fs;
use std::path::Path;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ED25519, SanType,
};

use crate::error::{Result, TlsError};

/// Directorio por defecto de la PKI generada por `pki-gen`.
pub const DEFAULT_CERTS_DIR: &str = "certs";
/// Certificado de la Root CA (confianza del cliente).
pub const CA_CERT_FILE: &str = "root_ca.pem";
/// Certificado X.509 del servidor.
pub const SERVER_CERT_FILE: &str = "server.crt";
/// Clave privada Ed25519 (PKCS#8) del servidor.
pub const SERVER_KEY_FILE: &str = "server.key";

/// Contiene la CA raiz y el certificado del servidor recien generados.
pub struct PkiBundle {
    pub ca_cert_pem: String,
    pub ca_cert_der: Vec<u8>,
    pub server_cert_pem: String,
    pub server_cert_der: Vec<u8>,
    pub server_key_pem: String,
}

/// Genera una Root CA (Ed25519) y un certificado de servidor X.509 firmado por ella
/// para los hostnames/IPs indicados (por ejemplo `localhost`, `127.0.0.1`).
///
/// # Errors
/// Falla si no se pueden generar las claves, firmar los certificados o algun nombre no es un SAN valido.
pub fn generate_pki(server_dns_names: &[&str]) -> Result<PkiBundle> {
    // 1. Crear clave y parametros de la Root CA
    let ca_key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| TlsError::Pki(format!("No se pudo generar clave CA: {e}")))?;

    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "ProyectoTLS1.3-PQC Root CA");
    ca_dn.push(DnType::OrganizationName, "Laboratorio PQC");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| TlsError::Pki(format!("No se pudo autofirmar la CA: {e}")))?;

    // 2. Crear clave y certificado del servidor firmado por la CA
    let server_key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| TlsError::Pki(format!("No se pudo generar clave del servidor: {e}")))?;

    let mut server_params = CertificateParams::default();
    let mut server_dn = DistinguishedName::new();
    let cn = server_dns_names.first().copied().unwrap_or("localhost");
    server_dn.push(DnType::CommonName, cn);
    server_dn.push(DnType::OrganizationName, "Servidor HTTPS PQC");
    server_params.distinguished_name = server_dn;
    server_params.is_ca = IsCa::NoCa;
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    for name in server_dns_names {
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            server_params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let ia5 = rcgen::Ia5String::try_from(*name)
                .map_err(|e| TlsError::Pki(format!("DNS SAN invalido '{name}': {e}")))?;
            server_params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }

    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .map_err(|e| TlsError::Pki(format!("No se pudo firmar cert del servidor: {e}")))?;

    Ok(PkiBundle {
        ca_cert_pem: ca_cert.pem(),
        ca_cert_der: ca_cert.der().to_vec(),
        server_cert_pem: server_cert.pem(),
        server_cert_der: server_cert.der().to_vec(),
        server_key_pem: server_key.serialize_pem(),
    })
}

/// Guarda los archivos PEM en disco dentro de `dir`.
///
/// # Errors
/// Falla ante errores de E/S.
pub fn save_pki_to_dir(bundle: &PkiBundle, dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join(CA_CERT_FILE), &bundle.ca_cert_pem)?;
    fs::write(dir.join(SERVER_CERT_FILE), &bundle.server_cert_pem)?;
    fs::write(dir.join(SERVER_KEY_FILE), &bundle.server_key_pem)?;
    Ok(())
}

/// Lee un archivo PEM de certificado y devuelve sus bytes DER crudos.
///
/// # Errors
/// Falla si el archivo no existe o no es PEM valido.
pub fn load_pem_cert_der(path: &Path) -> Result<Vec<u8>> {
    let pem_text = fs::read_to_string(path)?;
    let parsed = pem::parse(&pem_text)
        .map_err(|e| TlsError::Pki(format!("PEM invalido en {}: {e}", path.display())))?;
    Ok(parsed.into_contents())
}

/// Lee la clave privada Ed25519 (formato PKCS#8 PEM) del servidor.
///
/// # Errors
/// Falla si el archivo no existe o no contiene una clave Ed25519 PKCS#8.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    parse_signing_key(&fs::read_to_string(path)?)
}

/// Decodifica una clave privada Ed25519 en formato PKCS#8 PEM.
///
/// # Errors
/// Falla si el texto no es una clave Ed25519 PKCS#8 valida.
pub fn parse_signing_key(pem_text: &str) -> Result<SigningKey> {
    SigningKey::from_pkcs8_pem(pem_text)
        .map_err(|e| TlsError::Pki(format!("Clave PKCS#8 invalida: {e}")))
}
