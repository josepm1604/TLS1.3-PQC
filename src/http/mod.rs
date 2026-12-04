//! Capa HTTP/1.1 minima que opera sobre cualquier flujo `Read + Write` (en particular `TlsStream`).

pub mod request;
pub mod response;

pub use request::HttpRequest;
pub use response::HttpResponse;

use std::collections::HashMap;
use std::io::{BufRead, Write};

use crate::error::{Result, TlsError};

/// Identificador usado en `User-Agent` y `Server`.
const PRODUCT: &str = concat!("ProyectoTLS1.3-PQC/", env!("CARGO_PKG_VERSION"));

/// Tamano maximo de cuerpo aceptado: evita que un `Content-Length` hostil reserve memoria sin limite.
pub const MAX_BODY_LEN: usize = 1024 * 1024;

/// Cabeceras HTTP. Al leer, los nombres se normalizan a minusculas.
pub type Headers = HashMap<String, String>;

/// Cabeceras comunes a toda peticion/respuesta de este proyecto (sin keep-alive).
fn base_headers(identity_header: &str, body: &[u8]) -> Headers {
    HashMap::from([
        (identity_header.to_string(), PRODUCT.to_string()),
        ("Content-Length".to_string(), body.len().to_string()),
        ("Connection".to_string(), "close".to_string()),
    ])
}

/// Escribe `start_line`, las cabeceras y el cuerpo de un mensaje HTTP/1.1.
fn write_message<W: Write>(
    stream: &mut W,
    start_line: &str,
    headers: &Headers,
    body: &[u8],
) -> Result<()> {
    let mut head = format!("{start_line}\r\n");
    for (k, v) in headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

/// Lee la linea inicial de un mensaje HTTP (sin `\r\n`). Falla si la conexion ya esta cerrada.
fn read_start_line<R: BufRead>(reader: &mut R) -> Result<String> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(TlsError::Http(
            "Conexion cerrada antes del mensaje HTTP".into(),
        ));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Lee las cabeceras hasta la linea vacia y el cuerpo indicado por `Content-Length`.
fn read_headers_and_body<R: BufRead>(reader: &mut R) -> Result<(Headers, Vec<u8>)> {
    let mut headers = Headers::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = match headers.get("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| TlsError::Http(format!("Content-Length invalido: '{v}'")))?,
        None => 0,
    };
    if content_len > MAX_BODY_LEN {
        return Err(TlsError::Http(format!(
            "Cuerpo HTTP demasiado grande: {content_len} bytes (max {MAX_BODY_LEN})"
        )));
    }

    let mut body = vec![0u8; content_len];
    reader.read_exact(&mut body)?;
    Ok((headers, body))
}
