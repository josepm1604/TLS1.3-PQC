//! Capa HTTP/1.1 minima que opera sobre cualquier flujo `Read + Write` (en particular `TlsStream`).

pub mod request;
pub mod response;

pub use request::HttpRequest;
pub use response::HttpResponse;
