use std::io::{self, Read, Write};

use crate::crypto::TrafficCipher;
use crate::tls::record::{
    ContentType, MAX_RECORD_PLAINTEXT, read_encrypted_record, write_encrypted_record,
};

/// Flujo cifrado TLS 1.3 que envuelve cualquier transporte `Read + Write` (como `TcpStream`).
///
/// Implementa `std::io::Read` y `std::io::Write` para que la capa HTTP funcione
/// de forma totalmente transparente sobre el tunel AES-256-GCM.
pub struct TlsStream<S: Read + Write> {
    inner: S,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S: Read + Write> TlsStream<S> {
    pub fn new(inner: S, read_cipher: TrafficCipher, write_cipher: TrafficCipher) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_pos < self.read_buf.len() {
            let available = &self.read_buf[self.read_pos..];
            let n = available.len().min(buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.read_pos += n;
            return Ok(n);
        }

        loop {
            match read_encrypted_record(&mut self.inner, &mut self.read_cipher) {
                Ok((ContentType::ApplicationData, plaintext)) => {
                    if plaintext.is_empty() {
                        continue;
                    }
                    self.read_buf = plaintext;
                    self.read_pos = 0;
                    let n = self.read_buf.len().min(buf.len());
                    buf[..n].copy_from_slice(&self.read_buf[..n]);
                    self.read_pos = n;
                    return Ok(n);
                }
                Ok((ContentType::Alert, _)) => {
                    // close_notify u otra alerta: fin limpio del flujo
                    return Ok(0);
                }
                Ok((ContentType::Handshake, _)) => {
                    // Ignorar mensajes post-handshake en esta implementacion educativa
                    continue;
                }
                Err(crate::error::TlsError::Io(e))
                    if e.kind() == io::ErrorKind::UnexpectedEof =>
                {
                    return Ok(0);
                }
                Err(e) => {
                    return Err(io::Error::other(e.to_string()));
                }
            }
        }
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk_len = buf.len().min(MAX_RECORD_PLAINTEXT);
        write_encrypted_record(
            &mut self.inner,
            &mut self.write_cipher,
            ContentType::ApplicationData,
            &buf[..chunk_len],
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(chunk_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
