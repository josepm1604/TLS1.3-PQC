use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};

use crate::error::{Result, TlsError};

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn get(host: &str, path: &str) -> Self {
        let mut headers = HashMap::new();
        headers.insert("Host".into(), host.into());
        headers.insert("User-Agent".into(), "ProyectoTLS1.3-PQC/0.1".into());
        headers.insert("Connection".into(), "close".into());
        Self {
            method: "GET".into(),
            path: path.into(),
            version: "HTTP/1.1".into(),
            headers,
            body: Vec::new(),
        }
    }

    pub fn post(host: &str, path: &str, body: Vec<u8>, content_type: &str) -> Self {
        let mut headers = HashMap::new();
        headers.insert("Host".into(), host.into());
        headers.insert("User-Agent".into(), "ProyectoTLS1.3-PQC/0.1".into());
        headers.insert("Content-Type".into(), content_type.into());
        headers.insert("Content-Length".into(), body.len().to_string());
        headers.insert("Connection".into(), "close".into());
        Self {
            method: "POST".into(),
            path: path.into(),
            version: "HTTP/1.1".into(),
            headers,
            body,
        }
    }

    pub fn write_to<W: Write>(&self, stream: &mut W) -> Result<()> {
        let mut raw = format!("{} {} {}\r\n", self.method, self.path, self.version);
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
        let mut request_line = String::new();
        let n = reader.read_line(&mut request_line)?;
        if n == 0 {
            return Err(TlsError::Http("Conexion cerrada antes de la peticion HTTP".into()));
        }

        let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
        if parts.len() != 3 {
            return Err(TlsError::Http(format!(
                "Linea de peticion HTTP invalida: '{request_line}'"
            )));
        }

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
            method: parts[0].to_string(),
            path: parts[1].to_string(),
            version: parts[2].to_string(),
            headers,
            body,
        })
    }
}
