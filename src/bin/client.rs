use std::net::TcpStream;
use std::path::Path;

use proyecto_tls13_pqc::DEMO_ADDR;
use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::{CA_CERT_FILE, DEFAULT_CERTS_DIR, load_pem_cert_der};
use proyecto_tls13_pqc::tls::{ClientConfig, client_handshake};

const SERVER_NAME: &str = "localhost";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig {
        ca_cert_der: load_pem_cert_der(&Path::new(DEFAULT_CERTS_DIR).join(CA_CERT_FILE))?,
        server_name: SERVER_NAME.into(),
    };

    println!("[CLIENTE] Conectando a {DEMO_ADDR} con TLS 1.3 + X25519MLKEM768...");
    let requests = [
        HttpRequest::get(SERVER_NAME, "/status"),
        HttpRequest::post(
            SERVER_NAME,
            "/echo",
            b"Mensaje confidencial resistente a computacion cuantica".to_vec(),
            "text/plain",
        ),
    ];

    // El servidor responde una peticion por conexion (`Connection: close`).
    for req in &requests {
        let resp = fetch(&config, req)?;
        println!(
            "[CLIENTE] {} {} -> {} {}\n{}\n",
            req.method,
            req.path,
            resp.status_code,
            resp.reason,
            String::from_utf8_lossy(&resp.body)
        );
    }
    Ok(())
}

/// Abre una conexion TCP, completa el handshake TLS 1.3 y envia una unica peticion HTTP.
fn fetch(config: &ClientConfig, req: &HttpRequest) -> proyecto_tls13_pqc::Result<HttpResponse> {
    let mut tls = client_handshake(TcpStream::connect(DEMO_ADDR)?, config)?;
    req.write_to(&mut tls)?;
    HttpResponse::read_from(&mut tls)
}
