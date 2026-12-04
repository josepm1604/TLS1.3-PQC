use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;

use proyecto_tls13_pqc::DEMO_ADDR;
use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::{
    DEFAULT_CERTS_DIR, SERVER_CERT_FILE, SERVER_KEY_FILE, load_pem_cert_der, load_signing_key,
};
use proyecto_tls13_pqc::tls::{ServerConfig, server_handshake};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let certs = Path::new(DEFAULT_CERTS_DIR);
    let config = Arc::new(ServerConfig {
        server_cert_der: load_pem_cert_der(&certs.join(SERVER_CERT_FILE))?,
        signing_key: load_signing_key(&certs.join(SERVER_KEY_FILE))?,
    });

    let listener = TcpListener::bind(DEMO_ADDR)?;
    println!("[HTTPS-PQC] Servidor escuchando en https://{DEMO_ADDR}");
    println!("[HTTPS-PQC] Suite: TLS_AES_256_GCM_SHA384 | KEM: X25519 + ML-KEM-768 (FIPS 203)");

    for incoming in listener.incoming() {
        let tcp = match incoming {
            Ok(tcp) => tcp,
            Err(e) => {
                eprintln!("[TCP] Error aceptando conexion: {e}");
                continue;
            }
        };
        let config = Arc::clone(&config);
        thread::spawn(move || {
            let peer = tcp
                .peer_addr()
                .map_or_else(|_| "desconocido".into(), |a| a.to_string());
            println!("[TCP] Nueva conexion desde {peer}");
            if let Err(e) = handle_connection(tcp, &config) {
                eprintln!("[ERROR] Conexion con {peer}: {e}");
            }
        });
    }
    Ok(())
}

/// Handshake TLS 1.3 + una peticion/respuesta HTTP por conexion.
fn handle_connection(tcp: TcpStream, config: &ServerConfig) -> proyecto_tls13_pqc::Result<()> {
    let mut tls = server_handshake(tcp, config)?;
    println!("[TLS 1.3] Handshake PQC completado");

    let req = HttpRequest::read_from(&mut tls)?;
    println!("[HTTP] {} {}", req.method, req.path);
    route(&req).write_to(&mut tls)
}

fn route(req: &HttpRequest) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => HttpResponse::ok_text(
            "Hola desde ProyectoTLS1.3-PQC!\nCanal protegido con X25519 + ML-KEM-768 y AES-256-GCM.\n",
        ),
        ("GET", "/status") => HttpResponse::ok_json(
            r#"{"tls":"1.3","kem":"X25519MLKEM768","cipher":"TLS_AES_256_GCM_SHA384","pqc":true}"#,
        ),
        ("POST", "/echo") => HttpResponse::ok_text(format!(
            "Echo seguro PQC: {}\n",
            String::from_utf8_lossy(&req.body)
        )),
        _ => HttpResponse::not_found(),
    }
}
