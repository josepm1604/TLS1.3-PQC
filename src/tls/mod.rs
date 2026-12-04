//! Capa de protocolo TLS 1.3 (RFC 8446) sobre sockets TCP:
//! - `record`: Framing TLSPlaintext / TLSCiphertext con AES-256-GCM
//! - `messages`: Serializacion binaria de mensajes del Handshake
//! - `handshake`: Maquina de estados cliente/servidor con ML-KEM-768 + X25519
//! - `stream`: `TlsStream<S>` que implementa `Read` y `Write`

pub mod handshake;
pub mod messages;
pub mod record;
pub mod stream;

pub use handshake::{ClientConfig, ServerConfig, client_handshake, server_handshake};
pub use stream::TlsStream;
