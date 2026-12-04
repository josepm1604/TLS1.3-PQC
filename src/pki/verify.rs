use ed25519_dalek::VerifyingKey;
use x509_parser::prelude::*;

use crate::error::{Result, TlsError};

/// Verifica que un certificado de servidor (DER):
/// 1. Sea un X.509 valido y este dentro de su periodo de vigencia.
/// 2. Este firmado criptograficamente por la `ca_cert_der` de confianza.
/// 3. Incluya `expected_hostname` en sus Subject Alternative Names (SAN).
///
/// Devuelve la clave publica Ed25519 (`VerifyingKey`) extraida del certificado
/// para que el handshake pueda verificar `CertificateVerify`.
///
/// # Errors
/// Falla si cualquiera de las comprobaciones de la cadena, vigencia, firma o SAN no se cumple.
pub fn verify_server_certificate(
    server_cert_der: &[u8],
    ca_cert_der: &[u8],
    expected_hostname: &str,
) -> Result<VerifyingKey> {
    let (_, ca_cert) = X509Certificate::from_der(ca_cert_der)
        .map_err(|e| TlsError::Pki(format!("CA DER invalido: {e}")))?;

    let (_, server_cert) = X509Certificate::from_der(server_cert_der)
        .map_err(|e| TlsError::Pki(format!("Certificado de servidor DER invalido: {e}")))?;

    // 1. Verificar que la CA realmente tenga BasicConstraints CA=true
    if !ca_cert.is_ca() {
        return Err(TlsError::Pki(
            "El certificado raiz configurado no tiene bandera CA=true".into(),
        ));
    }

    // 2. Verificar vigencia temporal (NotBefore <= ahora <= NotAfter)
    if !ca_cert.validity().is_valid() {
        return Err(TlsError::Pki(
            "El certificado de la CA ha expirado o aun no es valido".into(),
        ));
    }
    if !server_cert.validity().is_valid() {
        return Err(TlsError::Pki(
            "El certificado del servidor ha expirado o aun no es valido".into(),
        ));
    }

    // 3. Verificar cadena de emision (Issuer del servidor == Subject de la CA)
    if server_cert.issuer() != ca_cert.subject() {
        return Err(TlsError::Pki(
            "El emisor del certificado no coincide con la CA raiz de confianza".into(),
        ));
    }

    // 4. Verificar firma criptografica X.509 del servidor usando la clave publica de la CA
    server_cert
        .verify_signature(Some(ca_cert.public_key()))
        .map_err(|e| {
            TlsError::VerificationFailed(format!(
                "La firma X.509 del servidor no fue emitida por la CA de confianza: {e}"
            ))
        })?;

    // 5. Verificar Subject Alternative Name (SAN) contra el hostname esperado
    verify_san_hostname(&server_cert, expected_hostname)?;

    // 6. Extraer clave publica Ed25519 (32 bytes en SubjectPublicKeyInfo.subject_public_key)
    let pub_key_bytes: [u8; 32] = server_cert
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| {
            TlsError::Pki("La clave publica del certificado no es Ed25519 de 32 bytes".into())
        })?;

    VerifyingKey::from_bytes(&pub_key_bytes)
        .map_err(|e| TlsError::Pki(format!("Clave publica Ed25519 invalida: {e}")))
}

fn verify_san_hostname(cert: &X509Certificate<'_>, expected_hostname: &str) -> Result<()> {
    let san_ext = cert
        .subject_alternative_name()
        .map_err(|e| TlsError::Pki(format!("Error leyendo extension SAN: {e}")))?
        .ok_or_else(|| TlsError::Pki("El certificado no contiene extension SAN".into()))?;

    let expected_ip = expected_hostname.parse::<std::net::IpAddr>().ok();

    let matched = san_ext.value.general_names.iter().any(|name| match name {
        GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(expected_hostname),
        GeneralName::IPAddress(bytes) => match (expected_ip, bytes.len()) {
            (Some(std::net::IpAddr::V4(ip)), 4) => ip.octets() == bytes[..],
            (Some(std::net::IpAddr::V6(ip)), 16) => ip.octets() == bytes[..],
            _ => false,
        },
        _ => false,
    });

    if !matched {
        return Err(TlsError::VerificationFailed(format!(
            "El hostname '{expected_hostname}' no coincide con ningun SAN del certificado"
        )));
    }

    Ok(())
}
