# Capítulo 3: Record Layer y Handshake TLS 1.3 (RFC 8446)

## 1. Teoría: El Record Layer (cómo viajan los bytes por TCP)

TCP es un flujo continuo de bytes sin fronteras de mensajes. El **Record Layer** de TLS 1.3 trocea todo en registros con una cabecera fija de **5 bytes**:

```text
+-------------------+-------------------+-------------------+
| ContentType (1 B) | LegacyVer (2 B)   | Length (2 B, BE)  |  <-- Cabecera (5 bytes)
+-------------------+-------------------+-------------------+
|                 Payload (hasta 16 KiB)                    |
+-----------------------------------------------------------+
```

* **`TLSPlaintext`** (solo `ClientHello` y `ServerHello`): `ContentType = 22 (Handshake)`, `LegacyVer = 0x0303`.
* **`TLSCiphertext`** (todo lo demás, incluido el certificado):
  1. Antes de cifrar, se construye `TLSInnerPlaintext = payload || real_content_type`.
  2. La cabecera externa **siempre** pone `ContentType = 23 (ApplicationData)` para ocultar metadatos al observador de red.
  3. Esa cabecera externa de 5 bytes se pasa como **AAD** a `AES-256-GCM`.
  4. Al descifrar, el receptor lee el último byte distinto de `0x00` para recuperar el `ContentType` real (RFC 8446 §5.4).

---

## 2. Teoría: Secuencia completa del Handshake (1-RTT)

TLS 1.3 redujo el handshake a **1 solo viaje de ida y vuelta (1-RTT)** y cifra el certificado del servidor desde el segundo mensaje:

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor

    Note over C: Genera ML-KEM-768 + X25519
    C->>S: ClientHello (random, suite 0x1302, group 0x11EC, client_share 1216 B)

    Note over S: Encapsula ML-KEM-768 + DH X25519
    S->>C: ServerHello (random, server_share 1120 B)

    Note over C,S: Ambos derivan Handshake Traffic Keys (AES-256-GCM)
    S-->>C: {EncryptedExtensions} (cifrado)
    S-->>C: {Certificate (X.509)} (cifrado)
    S-->>C: {CertificateVerify (Ed25519 sobre Transcript Hash)} (cifrado)
    S-->>C: {Finished (HMAC-SHA384)} (cifrado)

    Note over C: Valida PKI (CA + SAN), firma Ed25519 y Finished MAC
    Note over C,S: Ambos derivan Application Traffic Keys (AES-256-GCM)
    C-->>S: {Finished (HMAC-SHA384)} (cifrado con hs key)

    C-->>S: {HTTP Request} (cifrado con app key)
    S-->>C: {HTTP Response} (cifrado con app key)
```

### ¿Para qué sirve el Transcript Hash?

Cada mensaje del handshake (incluyendo sus 4 bytes de cabecera `type || u24_len`) se alimenta a un acumulador `SHA-384` (`TranscriptHash`).
* Si un atacante modifica un solo bit del `ClientHello` (por ejemplo, intenta degradar la cipher suite), el `TranscriptHash` del cliente y el del servidor serán distintos.
* Como `CertificateVerify` firma ese hash y `Finished` calcula un HMAC sobre ese hash, **cualquier manipulación en el camino hace fallar la conexión**.

### Formato de `CertificateVerify` (RFC 8446 §4.4.3)

El servidor **no** firma el hash a secas; firma este bloque con separación de dominio para prevenir ataques entre protocolos:
```text
64 bytes de 0x20 (' ') || "TLS 1.3, server CertificateVerify" || 0x00 || TranscriptHash (48 B)
```

---

## 3. Cómo codear esta capa (`src/tls/`)

1. **`src/tls/record.rs`:** implementa `write_plaintext_record`, `read_plaintext_record`, `write_encrypted_record` y `read_encrypted_record`.
2. **`src/tls/messages.rs`:** implementa la codificación/decodificación binaria en big-endian de cada mensaje (`ClientHello`, `ServerHello`, `EncryptedExtensions`, `CertificateMsg`, `CertificateVerify`, `Finished`) y `build_server_cert_verify_input()`.
3. **`src/tls/handshake.rs`:** orquesta los 10 pasos del cliente (`client_handshake`) y del servidor (`server_handshake`), usando **comparación en tiempo constante** (`constant_time_eq`) al validar el `Finished` MAC para evitar ataques de temporización (*timing attacks*).
4. **`src/tls/stream.rs`:** envuelve el socket TCP junto con `read_cipher` y `write_cipher` en `TlsStream<S>` e implementa `std::io::Read` y `std::io::Write`.

Siguiente capítulo: [04-sockets-y-https.md](04-sockets-y-https.md).
