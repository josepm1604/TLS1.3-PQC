use std::net::{TcpListener, TcpStream};
use std::thread::{self, JoinHandle};

use proyecto_tls13_pqc::Result;
use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::{PkiBundle, generate_pki, parse_signing_key};
use proyecto_tls13_pqc::tls::{
    ClientConfig, ServerConfig, TlsStream, client_handshake, server_handshake,
};

fn server_config(pki: &PkiBundle) -> ServerConfig {
    ServerConfig {
        server_cert_der: pki.server_cert_der.clone(),
        signing_key: parse_signing_key(&pki.server_key_pem).expect("clave valida"),
    }
}

/// Lanza un servidor en un puerto efimero que ejecuta `on_session` tras el handshake,
/// y conecta un cliente con `client_cfg`. Devuelve el resultado del cliente y el hilo del servidor.
fn connect_pair<F>(
    server_cfg: ServerConfig,
    client_cfg: &ClientConfig,
    on_session: F,
) -> (Result<TlsStream<TcpStream>>, JoinHandle<()>)
where
    F: FnOnce(Result<TlsStream<TcpStream>>) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind puerto efimero");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        on_session(server_handshake(tcp, &server_cfg));
    });

    let tcp = TcpStream::connect(addr).expect("connect");
    (client_handshake(tcp, client_cfg), server)
}

#[test]
fn full_tls13_pqc_https_roundtrip() {
    let pki = generate_pki(&["localhost", "127.0.0.1"]).expect("PKI generada");
    let client_cfg = ClientConfig {
        ca_cert_der: pki.ca_cert_der.clone(),
        server_name: "localhost".into(),
    };

    let (client, server) = connect_pair(server_config(&pki), &client_cfg, |session| {
        let mut tls = session.expect("server handshake");
        let req = HttpRequest::read_from(&mut tls).expect("leer request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/echo");
        HttpResponse::ok_text(format!("OK: {}", String::from_utf8_lossy(&req.body)))
            .write_to(&mut tls)
            .expect("escribir response");
    });

    let mut tls = client.expect("client handshake");
    HttpRequest::post(
        "localhost",
        "/echo",
        b"Hola ML-KEM-768".to_vec(),
        "text/plain",
    )
    .write_to(&mut tls)
    .expect("enviar request");
    let resp = HttpResponse::read_from(&mut tls).expect("leer response");

    assert_eq!(resp.status_code, 200);
    assert_eq!(String::from_utf8_lossy(&resp.body), "OK: Hola ML-KEM-768");
    server.join().unwrap();
}

#[test]
fn rejects_untrusted_ca() {
    let server_pki = generate_pki(&["localhost"]).unwrap();
    let other_pki = generate_pki(&["localhost"]).unwrap();
    let client_cfg = ClientConfig {
        ca_cert_der: other_pki.ca_cert_der, // CA distinta -> debe fallar
        server_name: "localhost".into(),
    };

    let (client, server) = connect_pair(server_config(&server_pki), &client_cfg, drop);
    assert!(
        client.is_err(),
        "Debe rechazar un certificado firmado por otra CA"
    );
    server.join().unwrap();
}

#[test]
fn rejects_wrong_hostname_san() {
    let pki = generate_pki(&["localhost"]).unwrap();
    let client_cfg = ClientConfig {
        ca_cert_der: pki.ca_cert_der.clone(),
        server_name: "banco-falso.com".into(), // No esta en el SAN
    };

    let (client, server) = connect_pair(server_config(&pki), &client_cfg, drop);
    assert!(
        client.is_err(),
        "Debe rechazar hostname que no coincide con el SAN"
    );
    server.join().unwrap();
}

#[test]
fn large_payload_spans_multiple_records() {
    let pki = generate_pki(&["localhost"]).unwrap();
    let client_cfg = ClientConfig {
        ca_cert_der: pki.ca_cert_der.clone(),
        server_name: "localhost".into(),
    };
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let (client, server) = connect_pair(server_config(&pki), &client_cfg, move |session| {
        let mut tls = session.expect("server handshake");
        let req = HttpRequest::read_from(&mut tls).expect("leer request");
        assert_eq!(req.body, expected);
    });

    HttpRequest::post("localhost", "/upload", payload, "application/octet-stream")
        .write_to(&mut client.expect("client handshake"))
        .expect("enviar request");
    server.join().unwrap();
}
