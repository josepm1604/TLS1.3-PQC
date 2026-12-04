use std::io::{Read, Write};

use crate::crypto::{GCM_TAG_LEN, TrafficCipher};
use crate::error::{Result, TlsError};

/// Version legacy en la cabecera del Record Layer de TLS 1.3 (0x0303 = TLS 1.2, RFC 8446 §5.1).
pub const TLS_LEGACY_VERSION: u16 = 0x0303;

/// Tamano maximo de texto plano por registro TLS 1.3 (16 KiB).
pub const MAX_RECORD_PLAINTEXT: usize = 16_384;

/// Limite maximo aceptado en un TLSCiphertext (16 KiB + 256 bytes de overhead).
const MAX_RECORD_CIPHERTEXT: usize = MAX_RECORD_PLAINTEXT + 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl TryFrom<u8> for ContentType {
    type Error = TlsError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            21 => Ok(Self::Alert),
            22 => Ok(Self::Handshake),
            23 => Ok(Self::ApplicationData),
            other => Err(TlsError::Protocol(format!(
                "ContentType TLS desconocido: {other}"
            ))),
        }
    }
}

/// Escribe un `TLSPlaintext` sin cifrar (usado solo para ClientHello y ServerHello).
pub fn write_plaintext_record<W: Write>(
    stream: &mut W,
    content_type: ContentType,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_RECORD_PLAINTEXT {
        return Err(TlsError::Protocol(
            "Payload excede MAX_RECORD_PLAINTEXT (16 KiB)".into(),
        ));
    }
    let header = build_record_header(content_type as u8, payload.len() as u16);
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

/// Lee un `TLSPlaintext` desde el socket.
pub fn read_plaintext_record<R: Read>(stream: &mut R) -> Result<(ContentType, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;

    let content_type = ContentType::try_from(header[0])?;
    let version = u16::from_be_bytes([header[1], header[2]]);
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;

    if version != TLS_LEGACY_VERSION && version != 0x0301 {
        return Err(TlsError::Protocol(format!(
            "Version legacy de registro invalida: 0x{version:04x}"
        )));
    }
    if length > MAX_RECORD_PLAINTEXT {
        return Err(TlsError::Protocol(format!(
            "Registro plaintext demasiado grande: {length} bytes"
        )));
    }

    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok((content_type, payload))
}

/// Escribe un `TLSCiphertext` cifrado con AES-256-GCM (RFC 8446 §5.2).
///
/// El tipo real va oculto al final del plaintext (`TLSInnerPlaintext = payload || inner_type`),
/// mientras que la cabecera externa siempre anuncia `ApplicationData (23)` y se autentica como AAD.
pub fn write_encrypted_record<W: Write>(
    stream: &mut W,
    cipher: &mut TrafficCipher,
    inner_type: ContentType,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_RECORD_PLAINTEXT {
        return Err(TlsError::Protocol(
            "Payload excede MAX_RECORD_PLAINTEXT (16 KiB)".into(),
        ));
    }

    // TLSInnerPlaintext = content || ContentType
    let mut inner = Vec::with_capacity(payload.len() + 1);
    inner.extend_from_slice(payload);
    inner.push(inner_type as u8);

    let encrypted_len = (inner.len() + GCM_TAG_LEN) as u16;
    let aad_header = build_record_header(ContentType::ApplicationData as u8, encrypted_len);
    let ciphertext = cipher.encrypt(&inner, &aad_header)?;

    stream.write_all(&aad_header)?;
    stream.write_all(&ciphertext)?;
    stream.flush()?;
    Ok(())
}

/// Lee y descifra un `TLSCiphertext`, devolviendo el `ContentType` interno y el texto plano.
pub fn read_encrypted_record<R: Read>(
    stream: &mut R,
    cipher: &mut TrafficCipher,
) -> Result<(ContentType, Vec<u8>)> {
    let mut aad_header = [0u8; 5];
    stream.read_exact(&mut aad_header)?;

    let outer_type = ContentType::try_from(aad_header[0])?;
    if outer_type != ContentType::ApplicationData {
        return Err(TlsError::Protocol(format!(
            "Se esperaba TLSCiphertext (outer type 23), recibido {:?}",
            outer_type
        )));
    }

    let version = u16::from_be_bytes([aad_header[1], aad_header[2]]);
    if version != TLS_LEGACY_VERSION {
        return Err(TlsError::Protocol(format!(
            "Version en TLSCiphertext invalida: 0x{version:04x}"
        )));
    }

    let length = u16::from_be_bytes([aad_header[3], aad_header[4]]) as usize;
    if !(GCM_TAG_LEN + 1..=MAX_RECORD_CIPHERTEXT).contains(&length) {
        return Err(TlsError::Protocol(format!(
            "Longitud de TLSCiphertext fuera de rango: {length}"
        )));
    }

    let mut ciphertext = vec![0u8; length];
    stream.read_exact(&mut ciphertext)?;

    let mut inner = cipher.decrypt(&ciphertext, &aad_header)?;

    // Eliminar padding de ceros al final segun RFC 8446 §5.4
    while inner.last() == Some(&0) {
        inner.pop();
    }

    let inner_type_byte = inner
        .pop()
        .ok_or_else(|| TlsError::Protocol("TLSInnerPlaintext vacio".into()))?;
    let inner_type = ContentType::try_from(inner_type_byte)?;

    Ok((inner_type, inner))
}

fn build_record_header(content_type: u8, length: u16) -> [u8; 5] {
    let [v_hi, v_lo] = TLS_LEGACY_VERSION.to_be_bytes();
    let [l_hi, l_lo] = length.to_be_bytes();
    [content_type, v_hi, v_lo, l_hi, l_lo]
}
