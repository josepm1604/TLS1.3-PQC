use std::net::{TcpListener, TcpStream};
use std::thread;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey;

use proyecto_tls13_pqc::http::{HttpRequest, HttpResponse};
use proyecto_tls13_pqc::pki::generate_pki;
use proyecto_tls13_pqc::tls::{ClientConfig, ServerConfig, client_handshake, server_handshake};

#[test]
fn full_tls13_pqc_https_roundtrip() {
    let pki = generate_pki(&["localhost", "127.0.0.1"]).expect("PKI generada");
    let signing_key = SigningKey::from_pkcs8_pem(&pki.server_key_pem).expect("clave valida");

    let server_cfg = ServerConfig {
        server_cert_der: pki.server_cert_der.clone(),
        signing_key,
    };
    let client_cfg = ClientConfig {
        ca_cert_der: pki.ca_cert_der.clone(),
        server_name: "localhost".into(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind puerto efimero");
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let mut tls = server_handshake(tcp, &server_cfg).expect("server handshake");
        let req = HttpRequest::read_from(&mut tls).expect("leer request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/echo");
        let reply = format!("OK: {}", String::from_utf8_lossy(&req.body));
        HttpResponse::ok_text(reply)
            .write_to(&mut tls)
            .expect("escribir response");
    });

    let tcp = TcpStream::connect(addr).expect("connect");
    let mut tls = client_handshake(tcp, &client_cfg).expect("client handshake");
    HttpRequest::post("localhost", "/echo", b"Hola ML-KEM-768".to_vec(), "text/plain")
        .write_to(&mut tls)
        .expect("enviar request");
    let resp = HttpResponse::read_from(&mut tls).expect("leer response");

    assert_eq!(resp.status_code, 200);
    assert_eq!(String::from_utf8_lossy(&resp.body), "OK: Hola ML-KEM-768");

    server_handle.join().unwrap();
}

#[test]
fn rejects_untrusted_ca() {
    let server_pki = generate_pki(&["localhost"]).unwrap();
    let other_ca = generate_pki(&["localhost"]).unwrap();
    let signing_key = SigningKey::from_pkcs8_pem(&server_pki.server_key_pem).unwrap();

    let server_cfg = ServerConfig {
        server_cert_der: server_pki.server_cert_der,
        signing_key,
    };
    let client_cfg = ClientConfig {
        ca_cert_der: other_ca.ca_cert_der, // CA distinta -> debe fallar
        server_name: "localhost".into(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let _ = server_handshake(tcp, &server_cfg);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let res = client_handshake(tcp, &client_cfg);
    assert!(res.is_err(), "Debe rechazar un certificado firmado por otra CA");

    let _ = server_handle.join();
}

#[test]
fn rejects_wrong_hostname_san() {
    let pki = generate_pki(&["localhost"]).unwrap();
    let signing_key = SigningKey::from_pkcs8_pem(&pki.server_key_pem).unwrap();

    let server_cfg = ServerConfig {
        server_cert_der: pki.server_cert_der,
        signing_key,
    };
    let client_cfg = ClientConfig {
        ca_cert_der: pki.ca_cert_der,
        server_name: "banco-falso.com".into(), // No esta en el SAN
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let _ = server_handshake(tcp, &server_cfg);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let res = client_handshake(tcp, &client_cfg);
    assert!(res.is_err(), "Debe rechazar hostname que no coincide con el SAN");

    let _ = server_handle.join();
}
