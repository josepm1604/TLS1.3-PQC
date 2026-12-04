use crate::crypto::{HASH_LEN, Secret};
use crate::error::{Result, TlsError};

/// Cipher suite: `TLS_AES_256_GCM_SHA384` (RFC 8446 Appendix B.4).
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;

/// Esquema de firma Ed25519 en TLS 1.3 (RFC 8446 §4.2.3).
pub const SIG_SCHEME_ED25519: u16 = 0x0807;

/// Cabecera de todo mensaje de handshake: `type (1 B) || length (3 B)`.
pub const HANDSHAKE_HEADER_LEN: usize = 4;

const MAX_U24: usize = 0x00FF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeType {
    ClientHello = 1,
    ServerHello = 2,
    EncryptedExtensions = 8,
    Certificate = 11,
    CertificateVerify = 15,
    Finished = 20,
}

impl TryFrom<u8> for HandshakeType {
    type Error = TlsError;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::ClientHello),
            2 => Ok(Self::ServerHello),
            8 => Ok(Self::EncryptedExtensions),
            11 => Ok(Self::Certificate),
            15 => Ok(Self::CertificateVerify),
            20 => Ok(Self::Finished),
            other => Err(TlsError::Protocol(format!(
                "Tipo de mensaje Handshake desconocido: {other}"
            ))),
        }
    }
}

/// Mensaje de handshake con codificacion binaria propia.
///
/// Cada mensaje solo describe su cuerpo; la cabecera `type || length` y la
/// validacion del tipo esperado se resuelven aqui una sola vez.
pub trait HandshakeMessage: Sized {
    const TYPE: HandshakeType;

    /// Serializa el cuerpo del mensaje (sin cabecera).
    ///
    /// # Errors
    /// Falla si algun campo excede el tamano de su prefijo de longitud.
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()>;

    /// Decodifica el cuerpo del mensaje (sin cabecera).
    ///
    /// # Errors
    /// Falla si el cuerpo esta truncado, tiene bytes sobrantes o campos invalidos.
    fn decode_body(body: &[u8]) -> Result<Self>;

    /// Serializa el mensaje completo, con cabecera.
    ///
    /// # Errors
    /// Propaga los errores de [`HandshakeMessage::encode_body`].
    fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        self.encode_body(&mut body)?;
        wrap_handshake_message(Self::TYPE, &body)
    }

    /// Decodifica un mensaje completo (con cabecera), verificando que sea del tipo esperado.
    ///
    /// # Errors
    /// Falla si el tipo no coincide o el cuerpo es invalido.
    fn decode(raw: &[u8]) -> Result<Self> {
        let (msg_type, body) = unwrap_handshake_message(raw)?;
        if msg_type != Self::TYPE {
            return Err(TlsError::Protocol(format!(
                "Mensaje Handshake inesperado: esperado {:?}, recibido {msg_type:?}",
                Self::TYPE
            )));
        }
        Self::decode_body(body)
    }
}

/// Envuelve un cuerpo en la cabecera estandar de Handshake TLS 1.3: `type (1 B) || length (3 B)`.
///
/// # Errors
/// Falla si el cuerpo excede 2^24 - 1 bytes.
pub fn wrap_handshake_message(msg_type: HandshakeType, body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(HANDSHAKE_HEADER_LEN + body.len());
    out.push(msg_type as u8);
    write_vec_u24(&mut out, body)?;
    Ok(out)
}

/// Desempaqueta la cabecera de 4 bytes de un mensaje de handshake.
///
/// # Errors
/// Falla si el tipo es desconocido o la longitud no coincide con la cabecera.
pub fn unwrap_handshake_message(raw: &[u8]) -> Result<(HandshakeType, &[u8])> {
    parse(raw, |cur| {
        let msg_type = HandshakeType::try_from(cur.read_u8()?)?;
        let len = cur.read_u24()?;
        Ok((msg_type, cur.read_bytes(len)?))
    })
}

#[derive(Debug)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub cipher_suite: u16,
    pub named_group: u16,
    pub server_name: String,
    pub key_share: Vec<u8>,
}

impl HandshakeMessage for ClientHello {
    const TYPE: HandshakeType = HandshakeType::ClientHello;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.random);
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.extend_from_slice(&self.named_group.to_be_bytes());
        write_vec_u16(out, self.server_name.as_bytes())?;
        write_vec_u16(out, &self.key_share)
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            Ok(Self {
                random: cur.read_array()?,
                cipher_suite: cur.read_u16()?,
                named_group: cur.read_u16()?,
                server_name: cur.read_string_u16("SNI")?,
                key_share: cur.read_vec_u16()?.to_vec(),
            })
        })
    }
}

#[derive(Debug)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub cipher_suite: u16,
    pub named_group: u16,
    pub key_share: Vec<u8>,
}

impl HandshakeMessage for ServerHello {
    const TYPE: HandshakeType = HandshakeType::ServerHello;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.random);
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.extend_from_slice(&self.named_group.to_be_bytes());
        write_vec_u16(out, &self.key_share)
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            Ok(Self {
                random: cur.read_array()?,
                cipher_suite: cur.read_u16()?,
                named_group: cur.read_u16()?,
                key_share: cur.read_vec_u16()?.to_vec(),
            })
        })
    }
}

#[derive(Debug)]
pub struct EncryptedExtensions {
    pub alpn: String,
}

impl HandshakeMessage for EncryptedExtensions {
    const TYPE: HandshakeType = HandshakeType::EncryptedExtensions;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        write_vec_u16(out, self.alpn.as_bytes())
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            Ok(Self {
                alpn: cur.read_string_u16("ALPN")?,
            })
        })
    }
}

#[derive(Debug)]
pub struct CertificateMsg {
    pub cert_der: Vec<u8>,
}

impl HandshakeMessage for CertificateMsg {
    const TYPE: HandshakeType = HandshakeType::Certificate;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        write_vec_u24(out, &self.cert_der)
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            let len = cur.read_u24()?;
            Ok(Self {
                cert_der: cur.read_bytes(len)?.to_vec(),
            })
        })
    }
}

#[derive(Debug)]
pub struct CertificateVerify {
    pub signature_scheme: u16,
    pub signature: Vec<u8>,
}

impl HandshakeMessage for CertificateVerify {
    const TYPE: HandshakeType = HandshakeType::CertificateVerify;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.signature_scheme.to_be_bytes());
        write_vec_u16(out, &self.signature)
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            Ok(Self {
                signature_scheme: cur.read_u16()?,
                signature: cur.read_vec_u16()?.to_vec(),
            })
        })
    }
}

#[derive(Debug)]
pub struct Finished {
    pub verify_data: Secret,
}

impl HandshakeMessage for Finished {
    const TYPE: HandshakeType = HandshakeType::Finished;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.verify_data);
        Ok(())
    }

    fn decode_body(body: &[u8]) -> Result<Self> {
        parse(body, |cur| {
            Ok(Self {
                verify_data: cur.read_array()?,
            })
        })
    }
}

/// Construye el bloque firmado en `CertificateVerify` segun RFC 8446 §4.4.3:
/// `64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash`.
#[must_use]
pub fn build_server_cert_verify_input(transcript_hash: &Secret) -> Vec<u8> {
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
    let mut buf = Vec::with_capacity(64 + CONTEXT.len() + 1 + HASH_LEN);
    buf.extend_from_slice(&[0x20u8; 64]);
    buf.extend_from_slice(CONTEXT);
    buf.push(0x00);
    buf.extend_from_slice(transcript_hash);
    buf
}

fn write_vec_u16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| TlsError::Protocol("Campo excede 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn write_vec_u24(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    if data.len() > MAX_U24 {
        return Err(TlsError::Protocol("Campo excede 24 bits".into()));
    }
    // Los 3 bytes bajos del u32 big-endian
    out.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(data);
    Ok(())
}

/// Ejecuta `f` sobre un cursor y exige que consuma todo el buffer.
fn parse<'a, T>(buf: &'a [u8], f: impl FnOnce(&mut Cursor<'a>) -> Result<T>) -> Result<T> {
    let mut cur = Cursor { buf, pos: 0 };
    let value = f(&mut cur)?;
    let leftover = buf.len() - cur.pos;
    if leftover != 0 {
        return Err(TlsError::Protocol(format!(
            "Bytes sobrantes al decodificar mensaje: {leftover}"
        )));
    }
    Ok(value)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let slice = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| TlsError::Protocol("Fin inesperado al decodificar mensaje".into()))?;
        self.pos += n;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self
            .read_bytes(N)?
            .try_into()
            .expect("read_bytes devuelve N bytes"))
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.read_array()?))
    }

    fn read_u24(&mut self) -> Result<usize> {
        let [a, b, c] = self.read_array()?;
        Ok(u32::from_be_bytes([0, a, b, c]) as usize)
    }

    fn read_vec_u16(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u16()?;
        self.read_bytes(len.into())
    }

    fn read_string_u16(&mut self, field: &str) -> Result<String> {
        let bytes = self.read_vec_u16()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| TlsError::Protocol(format!("{field} no es UTF-8 valido")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_roundtrip() {
        let msg = ClientHello {
            random: [7; 32],
            cipher_suite: TLS_AES_256_GCM_SHA384,
            named_group: 0x11EC,
            server_name: "localhost".into(),
            key_share: vec![1, 2, 3],
        };
        let decoded = ClientHello::decode(&msg.encode().unwrap()).unwrap();
        assert_eq!(decoded.random, msg.random);
        assert_eq!(decoded.server_name, msg.server_name);
        assert_eq!(decoded.key_share, msg.key_share);
    }

    #[test]
    fn certificate_roundtrip_uses_u24_length() {
        let msg = CertificateMsg {
            cert_der: vec![0xAB; 70_000],
        };
        let decoded = CertificateMsg::decode(&msg.encode().unwrap()).unwrap();
        assert_eq!(decoded.cert_der, msg.cert_der);
    }

    #[test]
    fn rejects_wrong_type_truncation_and_trailing_bytes() {
        let raw = Finished {
            verify_data: [1; HASH_LEN],
        }
        .encode()
        .unwrap();
        assert!(ServerHello::decode(&raw).is_err());
        assert!(Finished::decode(&raw[..raw.len() - 1]).is_err());

        let mut extra = raw.clone();
        extra.push(0);
        assert!(Finished::decode(&extra).is_err());
    }
}
