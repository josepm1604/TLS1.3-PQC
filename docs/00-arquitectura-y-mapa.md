# Capítulo 0: Arquitectura, Criptografía Post-Cuántica (PQC) y Mapa del Tutorial

## 1. Sí, ML-KEM es criptografía post-cuántica (PQC)

**ML-KEM** (*Module-Lattice-Based Key-Encapsulation Mechanism*, estandarizado por el NIST en **FIPS 203**, antes llamado *CRYSTALS-Kyber*) es uno de los pilares de la **criptografía post-cuántica (PQC)**.

### ¿Por qué existe PQC si ya teníamos RSA y curvas elípticas (X25519)?

* El algoritmo cuántico de **Shor** puede factorizar números grandes (rompiendo **RSA**) y resolver logaritmos discretos en curvas elípticas (rompiendo **ECDH / X25519 / ECDSA**) en tiempo polinómico en una computadora cuántica suficientemente grande.
* Incluso hoy existe el ataque **"Harvest Now, Decrypt Later"** (recolectar tráfico TLS cifrado hoy, guardarlo y descifrarlo en el futuro cuando existan computadoras cuánticas).
* **ML-KEM** se basa en el problema matemático **Module-LWE** (*Learning With Errors* sobre retículos/lattices), para el cual **no se conoce ningún algoritmo cuántico eficiente**.
* **¿Y AES-256?** Los algoritmos simétricos solo se ven afectados por el algoritmo de **Grover**, que reduce la seguridad efectiva a la mitad: **AES-256** conserva ~128 bits de seguridad post-cuántica, por eso en este proyecto combinamos **ML-KEM-768 + AES-256-GCM + SHA-384**.

### ¿Por qué usamos modo híbrido (`X25519 + ML-KEM-768`)?

En producción real (Chrome, Firefox, Cloudflare, OpenSSL 3.5+) no se usa ML-KEM solo, sino el grupo híbrido **`X25519MLKEM768` (`0x11EC`)**:
1. Si en el futuro apareciera un fallo matemático en ML-KEM, seguimos protegidos por **X25519**.
2. Si aparece una computadora cuántica que rompa X25519, seguimos protegidos por **ML-KEM-768**.

---

## 2. Arquitectura por capas del proyecto

```mermaid
flowchart TD
    HTTP["Capa 4: HTTP/1.1 (src/http/)<br/>GET / POST, Headers, Body"]
    STREAM["Capa 3b: TlsStream&lt;TcpStream&gt; (src/tls/stream.rs)<br/>Implementa std::io::Read + Write"]
    HANDSHAKE["Capa 3a: Handshake TLS 1.3 + Record Layer (src/tls/)<br/>ClientHello -> ServerHello -> Cert -> CertVerify -> Finished"]
    PKI["Capa 1: PKI / X.509 (src/pki/)<br/>Root CA + Server Cert + SAN + Ed25519"]
    CRYPTO["Capa 2: Cripto PQC + AEAD + HKDF (src/crypto/)<br/>X25519 + ML-KEM-768 | HKDF-SHA384 | AES-256-GCM"]
    TCP["Capa 0: Sockets TCP (std::net::TcpListener / TcpStream)"]

    HTTP --> STREAM
    STREAM --> HANDSHAKE
    HANDSHAKE --> PKI
    HANDSHAKE --> CRYPTO
    HANDSHAKE --> TCP
```

---

## 3. Mapa de capítulos del tutorial

| Capítulo | Qué aprenderás | Código correspondiente |
| :--- | :--- | :--- |
| [01-pki-y-certificados.md](01-pki-y-certificados.md) | Cómo funciona una CA Raíz, certificados X.509, SAN, firmas Ed25519 y verificación de confianza. | `src/pki/` |
| [02-criptografia-pqc-y-key-schedule.md](02-criptografia-pqc-y-key-schedule.md) | Cómo funciona un KEM (KeyGen/Encaps/Decaps), combinación híbrida con X25519, AES-256-GCM y el TLS 1.3 Key Schedule con HKDF-SHA384. | `src/crypto/` |
| [03-tls13-record-y-handshake.md](03-tls13-record-y-handshake.md) | Cómo se empaquetan los registros `TLSPlaintext`/`TLSCiphertext`, Transcript Hash y máquina de estados del Handshake. | `src/tls/` |
| [04-sockets-y-https.md](04-sockets-y-https.md) | Cómo exponer `TlsStream` como un socket normal, montar HTTP/1.1 encima y ejecutar pruebas de ataque y verificación. | `src/http/`, `src/bin/`, `tests/` |
