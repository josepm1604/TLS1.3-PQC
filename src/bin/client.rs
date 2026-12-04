use std::net::TcpStream;
use std::path::Path;

use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::load_pem_cert_der;
use proyecto_tls13_pqc::tls::{ClientConfig, client_handshake};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ca_cert_der = load_pem_cert_der(Path::new("certs/root_ca.pem"))?;
    let config = ClientConfig {
        ca_cert_der,
        server_name: "localhost".into(),
    };

    // 1. Peticion GET /status
    println!("[CLIENTE] Conectando a 127.0.0.1:8443 con TLS 1.3 + ML-KEM-768...");
    let tcp = TcpStream::connect("127.0.0.1:8443")?;
    let mut tls = client_handshake(tcp, &config)?;
    println!("[CLIENTE] Handshake exitoso y certificado X.509 verificado contra Root CA.");

    let req = HttpRequest::get("localhost", "/status");
    req.write_to(&mut tls)?;

    let resp = HttpResponse::read_from(&mut tls)?;
    println!(
        "[CLIENTE] Respuesta GET /status -> {} {}\n{}\n",
        resp.status_code,
        resp.reason,
        String::from_utf8_lossy(&resp.body)
    );

    // 2. Peticion POST /echo
    let tcp2 = TcpStream::connect("127.0.0.1:8443")?;
    let mut tls2 = client_handshake(tcp2, &config)?;
    let post = HttpRequest::post(
        "localhost",
        "/echo",
        b"Mensaje confidencial resistente a computacion cuantica".to_vec(),
        "text/plain",
    );
    post.write_to(&mut tls2)?;

    let resp2 = HttpResponse::read_from(&mut tls2)?;
    println!(
        "[CLIENTE] Respuesta POST /echo -> {} {}\n{}",
        resp2.status_code,
        resp2.reason,
        String::from_utf8_lossy(&resp2.body)
    );

    Ok(())
}
