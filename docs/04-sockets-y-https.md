# Capítulo 4: Sockets TCP, Capa HTTPS y Pruebas de Seguridad

## 1. Teoría: Cómo HTTPS se monta sobre TLS 1.3

**HTTPS** no es un protocolo distinto a HTTP: es literalmente **HTTP/1.1 (o HTTP/2/3) corriendo dentro de un `TlsStream` en lugar de un `TcpStream` sin cifrar**.

Gracias a que `TlsStream<S>` en `src/tls/stream.rs` implementa los traits estándar `std::io::Read` y `std::io::Write`:
* La capa `src/http/` ni siquiera necesita saber que existe ML-KEM-768 ni AES-256-GCM.
* Cada `write_all()` de HTTP se cifra automáticamente en registros `TLSCiphertext` de hasta 16 KiB.
* Cada `read()` de HTTP descifra registros, valida el tag GCM de 16 bytes y entrega los bytes en claro a `BufReader`.

---

## 2. Cómo codear los ejecutables sobre Sockets TCP (`src/bin/`)

### 2.1 Generador de PKI (`src/bin/pki_gen.rs`)
Llama a `generate_pki(&["localhost", "127.0.0.1"])` y guarda `root_ca.pem`, `server.crt` y `server.key` en `./certs/`.

### 2.2 Servidor HTTPS concurrente (`src/bin/server.rs`)
1. Carga `certs/server.crt` (DER) y `certs/server.key` (`SigningKey` Ed25519) en `ServerConfig`.
2. Abre un socket TCP con `TcpListener::bind("127.0.0.1:8443")`.
3. Por cada conexión entrante lanza un hilo (`thread::spawn`):
   * Ejecuta `server_handshake(tcp_stream, &cfg)` → obtiene `TlsStream<TcpStream>`.
   * Lee la petición con `HttpRequest::read_from(&mut tls)`.
   * Enruta `GET /`, `GET /status` y `POST /echo`.
   * Responde con `resp.write_to(&mut tls)`.

### 2.3 Cliente HTTPS (`src/bin/client.rs`)
1. Carga únicamente `certs/root_ca.pem` (nunca tiene acceso a `server.key`).
2. Abre `TcpStream::connect("127.0.0.1:8443")`.
3. Ejecuta `client_handshake(tcp, &config)` indicando `server_name: "localhost"`.
4. Envía `GET /status` y `POST /echo` cifrados de extremo a extremo.

---

## 3. Cómo ejecutarlo y verificarlo paso a paso

```bash
# 1. Generar la PKI local
cargo run --bin pki-gen

# 2. En la terminal 1: iniciar el servidor HTTPS PQC
cargo run --bin https-server

# 3. En la terminal 2: ejecutar el cliente HTTPS PQC
cargo run --bin https-client
```

### Tests automatizados de seguridad (`tests/tls_handshake_test.rs`)

Ejecuta:
```bash
cargo test
```

Incluye 3 pruebas de integración reales sobre sockets loopback (`127.0.0.1:0`):
1. **`full_tls13_pqc_https_roundtrip`**: handshake completo ML-KEM-768 + X25519 + AES-256-GCM + petición `POST /echo` + respuesta `200 OK`.
2. **`rejects_untrusted_ca`**: verifica que el cliente **rechaza** un servidor cuyo certificado fue firmado por otra CA distinta.
3. **`rejects_wrong_hostname_san`**: verifica que el cliente **rechaza** la conexión si pide `banco-falso.com` pero el certificado solo es válido para `localhost`.

---

## 4. Retos propuestos para seguir subiendo de nivel

Si quieres llevar el proyecto de nivel intermedio a avanzado:
1. **mTLS (Autenticación Mutua):** haz que el servidor envíe `CertificateRequest` y valide también un certificado de cliente firmado por la Root CA.
2. **CA Intermedia:** añade una cadena de 3 niveles (`Root CA → Intermediate CA → Server Cert`) en `src/pki/`.
3. **Firmas Post-Cuánticas (ML-DSA / FIPS 204):** sustituye Ed25519 por **ML-DSA-65** (antes Dilithium) en `CertificateVerify` y certificados para tener una pila 100% post-cuántica.
4. **Key Update (RFC 8446 §4.6.3):** implementa rotación periódica de claves `application_traffic_secret` en conexiones largas.
5. **Async con Tokio:** migra `TcpListener`/`TcpStream` a `tokio::net` para soportar miles de conexiones simultáneas.
