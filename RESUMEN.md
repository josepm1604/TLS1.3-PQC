# Resumen del Proyecto: ProyectoTLS1.3-PQC

Guía rápida de referencia sobre la arquitectura, la teoría criptográfica, los algoritmos y las piezas clave del código de **ProyectoTLS1.3-PQC** (implementación educativa de TLS 1.3 + HTTPS desde cero en Rust con intercambio de claves híbrido post-cuántico).

---

## 1. Visión general y arquitectura

El proyecto implementa un canal **HTTPS completo sobre sockets TCP** sin depender de librerías TLS externas (`rustls`, `OpenSSL`), organizado en **4 capas**:

1. **PKI (`src/pki/`)**: genera una Autoridad Certificadora Raíz (Root CA) y un certificado X.509 de servidor, y verifica la cadena de confianza del lado cliente.
2. **Criptografía (`src/crypto/`)**: implementa el intercambio de claves híbrido PQC (`X25519 + ML-KEM-768`), el *Key Schedule* de TLS 1.3 (`HKDF-SHA384`) y el cifrado autenticado (`AES-256-GCM`).
3. **Protocolo TLS 1.3 (`src/tls/`)**: implementa el *Record Layer*, los mensajes del *Handshake*, la máquina de estados cliente/servidor y el wrapper `TlsStream<S>`.
4. **HTTP/1.1 y Binarios (`src/http/`, `src/bin/`)**: capa HTTP mínima y ejecutables que corren transparentemente sobre `TlsStream<TcpStream>`.

### Ejecutables (`Cargo.toml`)

| Binario | Archivo | Función |
| :--- | :--- | :--- |
| `pki-gen` | `src/bin/pki_gen.rs` | Genera `certs/root_ca.pem`, `certs/server.crt` y `certs/server.key`. |
| `https-server` | `src/bin/server.rs` | Servidor TCP en `127.0.0.1:8443` con handshake TLS 1.3 PQC por hilo (`GET /`, `GET /status`, `POST /echo`). |
| `https-client` | `src/bin/client.rs` | Cliente que valida el certificado contra `root_ca.pem`, completa el handshake y realiza peticiones HTTPS. |

```bash
cargo run --bin pki-gen
cargo run --bin https-server   # Terminal 1
cargo run --bin https-client   # Terminal 2
cargo test                     # Tests de integración
```

---

## 2. Conceptos teóricos y definiciones clave

### A. TLS 1.3 (RFC 8446)
- **Handshake en 1-RTT**: el cliente envía su *key share* desde el primer mensaje (`ClientHello`). Tras recibir `ServerHello`, ambos extremos ya derivan claves de handshake y **todo lo demás del handshake viaja cifrado** (incluido el certificado del servidor).
- **Forward Secrecy (Secreto hacia adelante) obligatoria**: las claves del intercambio son *efímeras* (se generan y destruyen en cada sesión). Comprometer en el futuro la clave privada del servidor (`server.key`) no permite descifrar tráfico pasado.
- **Transcript Hash**: hash acumulativo (`SHA-384`) de todos los mensajes del handshake en orden exacto. Se usa para derivar claves, firmar (`CertificateVerify`) y validar el cierre (`Finished`), previniendo ataques *Man-in-the-Middle* y de *downgrade*.

### B. Criptografía Post-Cuántica (PQC) e intercambio híbrido
- **Ataque *Harvest Now, Decrypt Later* (HNDL)**: un atacante puede capturar tráfico cifrado hoy y descifrarlo en el futuro con una computadora cuántica (el algoritmo de Shor rompe RSA, DH y curvas elípticas como X25519).
- **KEM (*Key Encapsulation Mechanism*)**: a diferencia de Diffie-Hellman (intercambio simétrico de claves públicas), en un KEM:
  1. El cliente genera `(dk, ek)` (*Decapsulation Key* privada, *Encapsulation Key* pública) y envía `ek`.
  2. El servidor ejecuta `Encapsulate(ek)` → produce un **ciphertext `ct`** y un **secreto compartido `ss`**, y envía `ct`.
  3. El cliente ejecuta `Decapsulate(dk, ct)` → recupera exactamente el mismo `ss`.
- **¿Por qué híbrido (`X25519 + ML-KEM-768`)?**
  - `X25519` aporta seguridad clásica ampliamente probada (respaldo si apareciera alguna vulnerabilidad en ML-KEM).
  - `ML-KEM-768` aporta resistencia frente a computación cuántica.
  - Ambos secretos se concatenan: `shared_secret = ss_mlkem (32 B) || ss_x25519 (32 B)` = **64 bytes**. Mientras al menos uno siga siendo seguro, el canal es seguro.

### C. PKI y Certificados X.509
- **Autenticación**: el intercambio de claves da confidencialidad, pero la PKI demuestra la identidad del servidor.
- **Root CA**: autoridad en la que el cliente confía previamente (`root_ca.pem`) y que firma el certificado del servidor (`server.crt`).
- **PEM vs DER**: **DER** es la codificación binaria ASN.1 del certificado; **PEM** es DER en Base64 rodeado de cabeceras `-----BEGIN CERTIFICATE-----`.
- **SAN (*Subject Alternative Name*)**: extensión del certificado con los dominios/IPs válidos (`localhost`, `127.0.0.1`). El cliente valida que el destino coincida con algún SAN.
- **`CertificateVerify`**: prueba de posesión de la clave privada. El servidor firma el *Transcript Hash* con su clave privada Ed25519 y el cliente lo verifica con la clave pública extraída del certificado.

### D. Key Schedule (HKDF)
El secreto compartido no se usa directamente como clave AES; se procesa con **HKDF** (*HMAC-based Key Derivation Function*) en tres etapas:
1. **`Early Secret`**: derivado de ceros (en este proyecto no se usa PSK).
2. **`Handshake Secret`**: mezcla `Early Secret` + `shared_secret` → deriva `client_hts` y `server_hts` (claves temporales para cifrar el resto del handshake).
3. **`Master Secret`**: avanza tras `Server Finished` → deriva `client_ats` y `server_ats` (claves finales para cifrar los datos HTTP).

`HKDF-Expand-Label` inyecta contexto (`"tls13 " + label` + `transcript_hash`) para separar criptográficamente todas las claves derivadas.

### E. AEAD (AES-256-GCM)
- Provee **confidencialidad** (cifrado) + **integridad/autenticidad** (Tag de 16 bytes) en una única primitiva.
- **Nonce por registro**: nunca se reutiliza con la misma clave. En TLS 1.3 se calcula como:
  ```text
  nonce = iv XOR (0x00000000 || seq_num_be64)
  ```
  incrementando `seq_num` en cada registro enviado o recibido.
- **AAD (*Additional Authenticated Data*)**: la cabecera externa de 5 bytes del `TLSCiphertext` viaja en claro, pero se autentica con GCM; cualquier alteración invalida el Tag.

---

## 3. Algoritmos concretos usados en el proyecto

| Propósito | Algoritmo | Parámetros / Tamaños | Estándar / Crate |
| :--- | :--- | :--- | :--- |
| Intercambio PQC | **ML-KEM-768** (Kyber-768) | `ek`: 1184 B, `ct`: 1088 B, `ss`: 32 B | NIST FIPS 203 (`ml-kem`) |
| Intercambio clásico | **X25519** (ECDH Curve25519) | Clave pública: 32 B, `ss`: 32 B | RFC 7748 (`x25519-dalek`) |
| Grupo híbrido TLS | **X25519MLKEM768** | Código IANA `0x11EC`; client share `1216 B`, server share `1120 B` | `draft-ietf-tls-ecdhe-mlkem` |
| Cifrado simétrico | **AES-256-GCM** | Clave 32 B, IV/Nonce 12 B, Tag 16 B (`0x1302`) | RFC 8446 (`aes-gcm`) |
| Hash / KDF / MAC | **SHA-384**, **HKDF-SHA384**, **HMAC-SHA384** | Digest de 48 bytes (`HASH_LEN`) | RFC 5869 / 8446 (`sha2`, `hkdf`, `hmac`) |
| Firma digital (PKI / Handshake) | **Ed25519** | Clave pública 32 B, firma 64 B (`0x0807`) | RFC 8032 (`ed25519-dalek`, `rcgen`) |

---

## 4. Partes clave del código

### `src/crypto/kem.rs` — Intercambio híbrido
- `HybridClientKeyExchange::generate()`: genera el par efímero ML-KEM-768 + X25519.
- `client_share_bytes()`: serializa `ek_mlkem (1184 B) || x25519_pub (32 B)`.
- `server_encapsulate()`: encapsula con ML-KEM-768, hace DH con X25519 y retorna `server_share` (`ct_mlkem || server_x25519_pub`) y `shared_secret` de 64 B envuelto en `Zeroizing` (limpia la memoria al liberarse).
- `HybridClientKeyExchange::decapsulate()`: recupera el mismo secreto compartido de 64 B en el cliente.

### `src/crypto/schedule.rs` — Key Schedule y Transcript Hash
- `TranscriptHash`: envuelve `Sha384`. Su método `current_hash()` clona el hasher antes de llamar a `.finalize()` para poder seguir acumulando mensajes posteriores.
- `KeySchedule`: mantiene `current_secret` (con `#[derive(Zeroize, ZeroizeOnDrop)]`) y expone `advance_to_handshake()` y `advance_to_master()`.
- `derive_traffic_keys()`: deriva `(key, iv)` con labels `"key"` e `"iv"`.
- `compute_finished_mac()`: calcula `HMAC-SHA384(finished_key, transcript_hash)` para los mensajes `Finished`.

### `src/crypto/aead.rs` — Cifrador de tráfico
- `TrafficCipher`: mantiene `Aes256Gcm`, `iv` y `seq_num: u64`.
- `next_nonce()`: incrementa `seq_num` con `checked_add(1)` (evitando desbordamiento) y aplica XOR sobre los últimos 8 bytes del `iv`.

### `src/pki/ca.rs` y `src/pki/verify.rs` — PKI y validación
- `generate_pki()`: crea la Root CA autofirmada (`IsCa::Ca`) y firma el certificado del servidor (`IsCa::NoCa`, `ServerAuth`) con los SANs configurados.
- `verify_server_certificate()` realiza **6 comprobaciones** en orden:
  1. Bandera `CA=true` en la Root CA (`ca_cert.is_ca()`).
  2. Vigencia temporal (`validity().is_valid()`) de CA y servidor.
  3. Emisor del servidor igual al sujeto de la CA (`issuer == subject`).
  4. Firma criptográfica X.509 del servidor con la clave pública de la CA.
  5. Coincidencia del hostname esperado contra los SANs (`verify_san_hostname`).
  6. Extracción de la clave pública Ed25519 (`VerifyingKey`) para verificar `CertificateVerify`.

### `src/tls/record.rs` — Record Layer
- Tamaño máximo de plaintext por registro: `MAX_RECORD_PLAINTEXT = 16_384` bytes (16 KiB).
- `write_plaintext_record` / `read_plaintext_record`: usados únicamente para `ClientHello` y `ServerHello`.
- `write_encrypted_record` / `read_encrypted_record`: empaquetan `TLSInnerPlaintext = payload || inner_type`, cifran con AES-256-GCM usando la cabecera externa de 5 bytes (`outer_type = 23 ApplicationData`, versión legacy `0x0303`, longitud) como **AAD**. Al descifrar, eliminan ceros de padding y extraen el último byte como `ContentType` real.

### `src/tls/handshake.rs` — Flujo del Handshake

```text
Cliente                                                     Servidor
  | --- ClientHello (en claro: random, 0x1302, 0x11EC,       |
  |                  SNI, client_share 1216 B) ------------> |
  |                                                          | server_encapsulate()
  | <--- ServerHello (en claro: random, server_share 1120 B) |
  | decapsulate() -> shared_secret (64 B)                    |
  | [Ambos derivan Handshake Traffic Keys (AES-256-GCM)]     |
  |                                                          |
  | <--- {EncryptedExtensions}   (cifrado server_hs_cipher)  |
  | <--- {Certificate}           (verifica CA + SAN)         |
  | <--- {CertificateVerify}     (verifica firma Ed25519)    |
  | <--- {Finished}              (verifica HMAC constant-t)  |
  |                                                          |
  | [Ambos avanzan a Master Secret -> Application Keys]      |
  |                                                          |
  | --- {Finished}               (cifrado client_hs_cipher)->|
  |                                                          |
  | <========= Tráfico HTTPS (Application Keys) ===========> |
```

> Detalle importante de seguridad: la comparación del MAC en `Finished` usa `constant_time_eq` para evitar ataques de temporización (*timing attacks*).

### `src/tls/stream.rs` — Abstracción `TlsStream<S>`
- Envuelve cualquier transporte `S: Read + Write` (como `TcpStream`) e implementa `std::io::Read` y `std::io::Write`.
- `write()` fragmenta en bloques de máximo 16 KiB y cifra cada registro con `write_encrypted_record()`.
- `read()` descifra registros `ApplicationData` y mantiene un buffer interno (`read_buf`, `read_pos`) por si el lector pide menos bytes de los que contenía el registro.
- Permite que `src/http/` funcione sin conocer detalles de TLS ni PQC.

---

## 5. Tutorial detallado en el repositorio

Para profundizar paso a paso en teoría e implementación, el proyecto incluye los capítulos en `docs/`:

1. [docs/00-arquitectura-y-mapa.md](docs/00-arquitectura-y-mapa.md)
2. [docs/01-pki-y-certificados.md](docs/01-pki-y-certificados.md)
3. [docs/02-criptografia-pqc-y-key-schedule.md](docs/02-criptografia-pqc-y-key-schedule.md)
4. [docs/03-tls13-record-y-handshake.md](docs/03-tls13-record-y-handshake.md)
5. [docs/04-sockets-y-https.md](docs/04-sockets-y-https.md)
