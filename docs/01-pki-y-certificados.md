# Capítulo 1: PKI, Certificados X.509 y Cadena de Confianza

## 1. Teoría: ¿Por qué ML-KEM no basta sin PKI?

El intercambio de claves (`X25519 + ML-KEM-768`) garantiza **confidencialidad** frente a alguien que solo escucha el cable, pero **no autentica con quién estás hablando**.

Sin PKI, un atacante *Man-in-the-Middle (MitM)* puede interceptar tu `ClientHello`, responder con su propia clave ML-KEM y hacerse pasar por el servidor.

La **PKI (Public Key Infrastructure)** resuelve esto mediante una **cadena de confianza**:
1. **Root CA (Autoridad Certificadora Raíz):** tiene un par de claves propio y un certificado autofirmado (`root_ca.pem`) que el cliente instala/confía de antemano.
2. **Certificado del servidor (`server.crt`):** contiene la clave pública del servidor, los dominios/IPs válidos en la extensión **SAN (*Subject Alternative Name*)**, fechas de vigencia (`NotBefore`/`NotAfter`), y está **firmado criptográficamente por la Root CA**.
3. **Prueba de posesión en el Handshake:** en TLS 1.3 no basta con enviar `server.crt` (cualquiera podría copiarlo). El servidor además firma el *Transcript Hash* del handshake con su clave privada (`server.key`) en el mensaje `CertificateVerify`.

### Reglas mínimas que TODO cliente TLS debe verificar

Si te saltas cualquiera de estas 5 comprobaciones, eres vulnerable a MitM:
1. La CA raíz realmente tiene `BasicConstraints: CA = true`.
2. Tanto la CA como el certificado del servidor están dentro de su vigencia temporal.
3. `server.issuer == ca.subject`.
4. La firma X.509 de `server.crt` es válida bajo la clave pública de la Root CA.
5. El hostname al que te conectas (por ejemplo `localhost`) aparece en el **SAN** del certificado.

---

## 2. Cómo codear la PKI paso a paso

### Paso 1: Generar Root CA y Certificado de Servidor (`src/pki/ca.rs`)

Usamos `rcgen` con **Ed25519** (`PKCS_ED25519`) por ser rápido, determinista y seguro:

```rust
let ca_key = KeyPair::generate_for(&PKCS_ED25519)?;
let mut ca_params = CertificateParams::default();
ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
let ca_cert = ca_params.self_signed(&ca_key)?;
```

Luego emitimos el certificado de hoja (*leaf certificate*) del servidor, marcando `IsCa::NoCa`, `ExtendedKeyUsagePurpose::ServerAuth` y agregando los SAN (`localhost`, `127.0.0.1`), y lo firmamos con `ca_cert` + `ca_key`:

```rust
let server_cert = server_params.signed_by(&server_key, &ca_cert, &ca_key)?;
```

### Paso 2: Verificar el certificado en el cliente (`src/pki/verify.rs`)

Cuando el cliente recibe los bytes DER del certificado del servidor durante el handshake:

```rust
let (_, ca_cert) = X509Certificate::from_der(ca_cert_der)?;
let (_, server_cert) = X509Certificate::from_der(server_cert_der)?;

// 1. Verificar CA=true, vigencia e issuer
assert!(ca_cert.is_ca());
assert!(server_cert.validity().is_valid());

// 2. Verificar firma X.509 hecha por la CA
server_cert.verify_signature(Some(ca_cert.public_key()))?;

// 3. Verificar SAN contra expected_hostname
verify_san_hostname(&server_cert, expected_hostname)?;

// 4. Extraer la clave publica Ed25519 (32 bytes) para usarla en CertificateVerify
let pub_bytes: [u8; 32] = server_cert.public_key().subject_public_key.data.as_ref().try_into()?;
let verifying_key = VerifyingKey::from_bytes(&pub_bytes)?;
```

---

## 3. Ejercicio práctico

1. Ejecuta `cargo run --bin pki-gen` para generar `./certs/root_ca.pem`, `./certs/server.crt` y `./certs/server.key`.
2. Inspecciona tu certificado con OpenSSL para ver los campos X.509 reales que acabas de generar:
   ```bash
   openssl x509 -in certs/server.crt -text -noout
   ```
3. Fíjate en las secciones `Issuer`, `Subject`, `X509v3 Subject Alternative Name` y `Signature Algorithm: ED25519`.

Siguiente capítulo: [02-criptografia-pqc-y-key-schedule.md](02-criptografia-pqc-y-key-schedule.md).
