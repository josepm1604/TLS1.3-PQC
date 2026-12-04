use std::io::{self, Read, Write};

use crate::crypto::TrafficCipher;
use crate::error::TlsError;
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
    #[must_use]
    pub fn new(inner: S, read_cipher: TrafficCipher, write_cipher: TrafficCipher) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }

    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.read_pos >= self.read_buf.len() {
            match read_encrypted_record(&mut self.inner, &mut self.read_cipher) {
                Ok((ContentType::ApplicationData, plaintext)) => {
                    self.read_buf = plaintext;
                    self.read_pos = 0;
                }
                // close_notify u otra alerta: fin del flujo
                Ok((ContentType::Alert, _)) => return Ok(0),
                // Mensajes post-handshake (p. ej. NewSessionTicket): no soportados, se ignoran
                Ok((ContentType::Handshake, _)) => {}
                Err(TlsError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e.into()),
            }
        }

        let available = &self.read_buf[self.read_pos..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.read_pos += n;
        Ok(n)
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
        )?;
        Ok(chunk_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
