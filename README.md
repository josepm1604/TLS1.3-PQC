# ProyectoTLS1.3-PQC

Implementación educativa (nivel intermedio) de **TLS 1.3 + HTTPS desde cero sobre sockets TCP** en Rust, integrando:

- **PKI propia (X.509 + Ed25519):** generación de Autoridad Certificadora Raíz (Root CA), emisión de certificado de servidor y verificación de cadena de confianza + hostname (SAN).
- **Criptografía Post-Cuántica (PQC):** intercambio de claves híbrido **`X25519 + ML-KEM-768`** (NIST FIPS 203).
- **Cifrado simétrico:** **`TLS_AES_256_GCM_SHA384`** (AES-256-GCM con nonce `IV XOR seq_num` y AAD según RFC 8446).
- **Key Schedule TLS 1.3:** derivación de claves con `HKDF-Extract` y `HKDF-Expand-Label` sobre SHA-384.
- **Capa HTTP/1.1 mínima:** servidor y cliente HTTPS corriendo sobre `TcpListener` / `TcpStream`.

> **Aviso educativo:** este proyecto implementa la máquina de estados y framing de TLS 1.3 con fines de aprendizaje. Para producción usa librerías auditadas como `rustls` u `OpenSSL`.

## Estructura del proyecto

```text
ProyectoTLS1.3-PQC/
├── docs/                          # Tutorial paso a paso (teoría + cómo codearlo)
│   ├── 00-arquitectura-y-mapa.md
│   ├── 01-pki-y-certificados.md
│   ├── 02-criptografia-pqc-y-key-schedule.md
│   ├── 03-tls13-record-y-handshake.md
│   └── 04-sockets-y-https.md
├── src/
│   ├── lib.rs
│   ├── error.rs                   # Errores tipados del protocolo
│   ├── pki/                       # Generación CA/Server X.509 y verificación
│   ├── crypto/                    # ML-KEM-768 + X25519, HKDF-SHA384, AES-256-GCM
│   ├── tls/                       # Record Layer, Handshake, TlsStream<TcpStream>
│   ├── http/                      # Parser y builder HTTP/1.1
│   └── bin/                       # Ejecutables: pki-gen, https-server, https-client
└── tests/
    └── tls_handshake_test.rs      # Tests de integración (handshake, HTTPS, cert inválido)
```

## Guía rápida de ejecución

```bash
# 1. Generar la PKI (Root CA + certificado de servidor en ./certs/)
cargo run --bin pki-gen

# 2. Levantar el servidor HTTPS en 127.0.0.1:8443 (en una terminal)
cargo run --bin https-server

# 3. Conectar con el cliente HTTPS (en otra terminal)
cargo run --bin https-client

# 4. Ejecutar los tests de integración
cargo test
```

## Tutorial completo

Empieza leyendo [docs/00-arquitectura-y-mapa.md](docs/00-arquitectura-y-mapa.md) y sigue los capítulos en orden (`00` → `04`).
