use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};

use crate::error::{Result, TlsError};

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_text(body: impl Into<String>) -> Self {
        Self::new(200, "OK", "text/plain; charset=utf-8", body.into().into_bytes())
    }

    pub fn ok_json(body: impl Into<String>) -> Self {
        Self::new(200, "OK", "application/json", body.into().into_bytes())
    }

    pub fn not_found() -> Self {
        Self::new(404, "Not Found", "text/plain; charset=utf-8", b"404 Not Found\n".to_vec())
    }

    pub fn new(status_code: u16, reason: &str, content_type: &str, body: Vec<u8>) -> Self {
        let mut headers = HashMap::new();
        headers.insert("Content-Type".into(), content_type.into());
        headers.insert("Content-Length".into(), body.len().to_string());
        headers.insert("Server".into(), "ProyectoTLS1.3-PQC/0.1".into());
        headers.insert("Connection".into(), "close".into());
        Self {
            status_code,
            reason: reason.into(),
            headers,
            body,
        }
    }

    pub fn write_to<W: Write>(&self, stream: &mut W) -> Result<()> {
        let mut raw = format!("HTTP/1.1 {} {}\r\n", self.status_code, self.reason);
        for (k, v) in &self.headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");

        stream.write_all(raw.as_bytes())?;
        if !self.body.is_empty() {
            stream.write_all(&self.body)?;
        }
        stream.flush()?;
        Ok(())
    }

    pub fn read_from<R: Read>(stream: &mut R) -> Result<Self> {
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader.read_line(&mut status_line)?;
        if n == 0 {
            return Err(TlsError::Http("Conexion cerrada antes de la respuesta HTTP".into()));
        }

        let mut parts = status_line.trim().splitn(3, ' ');
        let _version = parts
            .next()
            .ok_or_else(|| TlsError::Http("Version HTTP faltante".into()))?;
        let status_code = parts
            .next()
            .ok_or_else(|| TlsError::Http("Status code HTTP faltante".into()))?
            .parse::<u16>()
            .map_err(|_| TlsError::Http("Status code HTTP invalido".into()))?;
        let reason = parts.next().unwrap_or("").to_string();

        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);

        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body)?;
        }

        Ok(Self {
            status_code,
            reason,
            headers,
            body,
        })
    }
}
