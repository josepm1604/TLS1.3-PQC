use std::io::{BufReader, Read, Write};

use super::{Headers, base_headers, read_headers_and_body, read_start_line, write_message};
use crate::error::{Result, TlsError};

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl HttpResponse {
    #[must_use]
    pub fn new(status_code: u16, reason: &str, content_type: &str, body: Vec<u8>) -> Self {
        let mut headers = base_headers("Server", &body);
        headers.insert("Content-Type".into(), content_type.into());
        Self {
            status_code,
            reason: reason.into(),
            headers,
            body,
        }
    }

    #[must_use]
    pub fn ok_text(body: impl Into<String>) -> Self {
        Self::new(200, "OK", TEXT_PLAIN, body.into().into_bytes())
    }

    #[must_use]
    pub fn ok_json(body: impl Into<String>) -> Self {
        Self::new(200, "OK", "application/json", body.into().into_bytes())
    }

    #[must_use]
    pub fn not_found() -> Self {
        Self::new(404, "Not Found", TEXT_PLAIN, b"404 Not Found\n".to_vec())
    }

    /// # Errors
    /// Falla ante errores de E/S del flujo.
    pub fn write_to<W: Write>(&self, stream: &mut W) -> Result<()> {
        let start_line = format!("HTTP/1.1 {} {}", self.status_code, self.reason);
        write_message(stream, &start_line, &self.headers, &self.body)
    }

    /// # Errors
    /// Falla si la conexion se cierra, la linea de estado es invalida o el cuerpo excede el limite.
    pub fn read_from<R: Read>(stream: &mut R) -> Result<Self> {
        let mut reader = BufReader::new(stream);
        let status_line = read_start_line(&mut reader)?;

        let mut parts = status_line.splitn(3, ' ');
        let _version = parts.next();
        let status_code = parts
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| {
                TlsError::Http(format!("Linea de estado HTTP invalida: '{status_line}'"))
            })?;
        let reason = parts.next().unwrap_or_default().to_string();

        let (headers, body) = read_headers_and_body(&mut reader)?;
        Ok(Self {
            status_code,
            reason,
            headers,
            body,
        })
    }
}
