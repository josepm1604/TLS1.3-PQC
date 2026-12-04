use std::io::{BufReader, Read, Write};

use super::{Headers, base_headers, read_headers_and_body, read_start_line, write_message};
use crate::error::{Result, TlsError};

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Peticion con las cabeceras basicas (`Host`, `User-Agent`, `Content-Length`, `Connection`).
    #[must_use]
    pub fn new(method: &str, host: &str, path: &str, body: Vec<u8>) -> Self {
        let mut headers = base_headers("User-Agent", &body);
        headers.insert("Host".into(), host.into());
        Self {
            method: method.into(),
            path: path.into(),
            version: "HTTP/1.1".into(),
            headers,
            body,
        }
    }

    #[must_use]
    pub fn get(host: &str, path: &str) -> Self {
        Self::new("GET", host, path, Vec::new())
    }

    #[must_use]
    pub fn post(host: &str, path: &str, body: Vec<u8>, content_type: &str) -> Self {
        let mut req = Self::new("POST", host, path, body);
        req.headers
            .insert("Content-Type".into(), content_type.into());
        req
    }

    /// # Errors
    /// Falla ante errores de E/S del flujo.
    pub fn write_to<W: Write>(&self, stream: &mut W) -> Result<()> {
        let start_line = format!("{} {} {}", self.method, self.path, self.version);
        write_message(stream, &start_line, &self.headers, &self.body)
    }

    /// # Errors
    /// Falla si la conexion se cierra, la linea de peticion es invalida o el cuerpo excede el limite.
    pub fn read_from<R: Read>(stream: &mut R) -> Result<Self> {
        let mut reader = BufReader::new(stream);
        let request_line = read_start_line(&mut reader)?;

        let mut parts = request_line.split_whitespace();
        let (Some(method), Some(path), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TlsError::Http(format!(
                "Linea de peticion HTTP invalida: '{request_line}'"
            )));
        };

        let (headers, body) = read_headers_and_body(&mut reader)?;
        Ok(Self {
            method: method.into(),
            path: path.into(),
            version: version.into(),
            headers,
            body,
        })
    }
}
