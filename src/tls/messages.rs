use crate::crypto::HASH_LEN;
use crate::error::{Result, TlsError};

/// Cipher suite: TLS_AES_256_GCM_SHA384 (RFC 8446 Appendix B.4).
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;

/// Esquema de firma Ed25519 en TLS 1.3 (RFC 8446 §4.2.3).
pub const SIG_SCHEME_ED25519: u16 = 0x0807;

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

/// Envuelve un cuerpo en la cabecera estandar de Handshake TLS 1.3: `type (1 B) || length (3 B)`.
pub fn wrap_handshake_message(msg_type: HandshakeType, body: &[u8]) -> Result<Vec<u8>> {
    let len = body.len();
    if len > 0x00FF_FFFF {
        return Err(TlsError::Protocol(
            "Mensaje de handshake excede 24 bits de longitud".into(),
        ));
    }
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type as u8);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

/// Desempaqueta la cabecera de 4 bytes de un mensaje de handshake.
pub fn unwrap_handshake_message(raw: &[u8]) -> Result<(HandshakeType, &[u8])> {
    if raw.len() < 4 {
        return Err(TlsError::Protocol("Mensaje de handshake truncado".into()));
    }
    let msg_type = HandshakeType::try_from(raw[0])?;
    let len = ((raw[1] as usize) << 16) | ((raw[2] as usize) << 8) | (raw[3] as usize);
    if raw.len() != 4 + len {
        return Err(TlsError::Protocol(format!(
            "Longitud de handshake inconsistente: cabecera={len}, recibido={}",
            raw.len() - 4
        )));
    }
    Ok((msg_type, &raw[4..]))
}

#[derive(Debug)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub cipher_suite: u16,
    pub named_group: u16,
    pub server_name: String,
    pub key_share: Vec<u8>,
}

impl ClientHello {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.random);
        body.extend_from_slice(&self.cipher_suite.to_be_bytes());
        body.extend_from_slice(&self.named_group.to_be_bytes());
        write_vec_u16(&mut body, self.server_name.as_bytes())?;
        write_vec_u16(&mut body, &self.key_share)?;
        wrap_handshake_message(HandshakeType::ClientHello, &body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(body);
        let random = cur.read_array::<32>()?;
        let cipher_suite = cur.read_u16()?;
        let named_group = cur.read_u16()?;
        let sni_bytes = cur.read_vec_u16()?;
        let server_name = String::from_utf8(sni_bytes)
            .map_err(|_| TlsError::Protocol("SNI no es UTF-8 valido".into()))?;
        let key_share = cur.read_vec_u16()?;
        cur.ensure_exhausted()?;

        Ok(Self {
            random,
            cipher_suite,
            named_group,
            server_name,
            key_share,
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

impl ServerHello {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.random);
        body.extend_from_slice(&self.cipher_suite.to_be_bytes());
        body.extend_from_slice(&self.named_group.to_be_bytes());
        write_vec_u16(&mut body, &self.key_share)?;
        wrap_handshake_message(HandshakeType::ServerHello, &body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(body);
        let random = cur.read_array::<32>()?;
        let cipher_suite = cur.read_u16()?;
        let named_group = cur.read_u16()?;
        let key_share = cur.read_vec_u16()?;
        cur.ensure_exhausted()?;

        Ok(Self {
            random,
            cipher_suite,
            named_group,
            key_share,
        })
    }
}

#[derive(Debug)]
pub struct EncryptedExtensions {
    pub alpn: String,
}

impl EncryptedExtensions {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        write_vec_u16(&mut body, self.alpn.as_bytes())?;
        wrap_handshake_message(HandshakeType::EncryptedExtensions, &body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(body);
        let alpn_bytes = cur.read_vec_u16()?;
        let alpn = String::from_utf8(alpn_bytes)
            .map_err(|_| TlsError::Protocol("ALPN no es UTF-8 valido".into()))?;
        cur.ensure_exhausted()?;
        Ok(Self { alpn })
    }
}

#[derive(Debug)]
pub struct CertificateMsg {
    pub cert_der: Vec<u8>,
}

impl CertificateMsg {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        write_vec_u24(&mut body, &self.cert_der)?;
        wrap_handshake_message(HandshakeType::Certificate, &body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(body);
        let cert_der = cur.read_vec_u24()?;
        cur.ensure_exhausted()?;
        Ok(Self { cert_der })
    }
}

#[derive(Debug)]
pub struct CertificateVerify {
    pub signature_scheme: u16,
    pub signature: Vec<u8>,
}

impl CertificateVerify {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.signature_scheme.to_be_bytes());
        write_vec_u16(&mut body, &self.signature)?;
        wrap_handshake_message(HandshakeType::CertificateVerify, &body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(body);
        let signature_scheme = cur.read_u16()?;
        let signature = cur.read_vec_u16()?;
        cur.ensure_exhausted()?;
        Ok(Self {
            signature_scheme,
            signature,
        })
    }
}

#[derive(Debug)]
pub struct Finished {
    pub verify_data: [u8; HASH_LEN],
}

impl Finished {
    pub fn encode(&self) -> Result<Vec<u8>> {
        wrap_handshake_message(HandshakeType::Finished, &self.verify_data)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let verify_data: [u8; HASH_LEN] = body.try_into().map_err(|_| {
            TlsError::Protocol(format!(
                "Finished.verify_data invalido: esperados {HASH_LEN} bytes, recibidos {}",
                body.len()
            ))
        })?;
        Ok(Self { verify_data })
    }
}

/// Construye el bloque firmado en `CertificateVerify` segun RFC 8446 §4.4.3:
/// `64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash`.
pub fn build_server_cert_verify_input(transcript_hash: &[u8; HASH_LEN]) -> Vec<u8> {
    let context = b"TLS 1.3, server CertificateVerify";
    let mut buf = Vec::with_capacity(64 + context.len() + 1 + HASH_LEN);
    buf.extend_from_slice(&[0x20u8; 64]);
    buf.extend_from_slice(context);
    buf.push(0x00);
    buf.extend_from_slice(transcript_hash);
    buf
}

fn write_vec_u16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len: u16 = data
        .len()
        .try_into()
        .map_err(|_| TlsError::Protocol("Campo excede 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn write_vec_u24(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = data.len();
    if len > 0x00FF_FFFF {
        return Err(TlsError::Protocol("Campo excede 24 bits".into()));
    }
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(data);
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return Err(TlsError::Protocol("Fin inesperado al decodificar mensaje".into()));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self.read_bytes(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    fn read_vec_u16(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u16()? as usize;
        Ok(self.read_bytes(len)?.to_vec())
    }

    fn read_vec_u24(&mut self) -> Result<Vec<u8>> {
        let b = self.read_array::<3>()?;
        let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
        Ok(self.read_bytes(len)?.to_vec())
    }

    fn ensure_exhausted(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(TlsError::Protocol(format!(
                "Bytes sobrantes al decodificar mensaje: {}",
                self.buf.len() - self.pos
            )));
        }
        Ok(())
    }
}
