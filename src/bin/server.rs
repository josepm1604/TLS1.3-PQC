use std::net::TcpListener;
use std::path::Path;
use std::thread;

use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::{load_pem_cert_der, load_signing_key};
use proyecto_tls13_pqc::tls::{ServerConfig, server_handshake};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cert_path = Path::new("certs/server.crt");
    let key_path = Path::new("certs/server.key");

    let config = ServerConfig {
        server_cert_der: load_pem_cert_der(cert_path)?,
        signing_key: load_signing_key(key_path)?,
    };

    let addr = "127.0.0.1:8443";
    let listener = TcpListener::bind(addr)?;
    println!("[HTTPS-PQC] Servidor escuchando en https://{addr}");
    println!("[HTTPS-PQC] Suite: TLS_AES_256_GCM_SHA384 | KEM: X25519 + ML-KEM-768 (FIPS 203)");

    for incoming in listener.incoming() {
        match incoming {
            Ok(tcp_stream) => {
                let peer = tcp_stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "desconocido".into());
                let cfg = config.clone();

                thread::spawn(move || {
                    println!("[TCP] Nueva conexion desde {peer}");
                    match server_handshake(tcp_stream, &cfg) {
                        Ok(mut tls) => {
                            println!("[TLS 1.3] Handshake PQC completado con {peer}");
                            match HttpRequest::read_from(&mut tls) {
                                Ok(req) => {
                                    println!("[HTTP] {} {}", req.method, req.path);
                                    let resp = route(&req);
                                    if let Err(e) = resp.write_to(&mut tls) {
                                        eprintln!("[HTTP] Error enviando respuesta: {e}");
                                    }
                                }
                                Err(e) => eprintln!("[HTTP] Error leyendo peticion: {e}"),
                            }
                        }
                        Err(e) => eprintln!("[TLS 1.3] Handshake fallido con {peer}: {e}"),
                    }
                });
            }
            Err(e) => eprintln!("[TCP] Error aceptando conexion: {e}"),
        }
    }

    Ok(())
}

fn route(req: &HttpRequest) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => HttpResponse::ok_text(
            "Hola desde ProyectoTLS1.3-PQC!\nCanal protegido con X25519 + ML-KEM-768 y AES-256-GCM.\n",
        ),
        ("GET", "/status") => HttpResponse::ok_json(
            r#"{"tls":"1.3","kem":"X25519MLKEM768","cipher":"TLS_AES_256_GCM_SHA384","pqc":true}"#,
        ),
        ("POST", "/echo") => {
            let body_text = String::from_utf8_lossy(&req.body);
            HttpResponse::ok_text(format!("Echo seguro PQC: {body_text}\n"))
        }
        _ => HttpResponse::not_found(),
    }
}
