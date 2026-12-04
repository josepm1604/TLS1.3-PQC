use thiserror::Error;

/// Errores tipados para las capas PKI, Cripto, TLS 1.3 y HTTP.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("Error de E/S en socket o archivo: {0}")]
    Io(#[from] std::io::Error),

    #[error("Error de PKI / Certificado: {0}")]
    Pki(String),

    #[error("Error criptografico: {0}")]
    Crypto(String),

    #[error("Error de protocolo TLS 1.3: {0}")]
    Protocol(String),

    #[error("Fallo de verificacion (firma o Finished MAC invalido): {0}")]
    VerificationFailed(String),

    #[error("Error de HTTP: {0}")]
    Http(String),
}

pub type Result<T> = std::result::Result<T, TlsError>;

/// Permite usar `?` con `TlsError` dentro de implementaciones de `std::io::Read`/`Write`,
/// conservando el `io::Error` original cuando lo hay.
impl From<TlsError> for std::io::Error {
    fn from(err: TlsError) -> Self {
        match err {
            TlsError::Io(e) => e,
            other => Self::other(other),
        }
    }
}
