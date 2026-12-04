# Capítulo 2: ML-KEM-768 (PQC), AES-256-GCM y el Key Schedule de TLS 1.3

## 1. Teoría: ¿En qué se diferencia un KEM de Diffie-Hellman?

En Diffie-Hellman clásico (`X25519`), ambos lados generan un par de claves y calculan `DH(mi_privada, tu_publica)`.
Un **KEM (Key Encapsulation Mechanism)** como **ML-KEM-768 (FIPS 203)** es asimétrico en su operación y tiene 3 funciones:

1. `KeyGen() -> (dk, ek)` (en el **Cliente**):
   * `ek` (*Encapsulation Key*): clave pública de **1184 bytes**. Va dentro del `ClientHello`.
   * `dk` (*Decapsulation Key*): clave privada que el cliente guarda en memoria.
2. `Encaps(ek) -> (ct, ss)` (en el **Servidor**):
   * El servidor genera un secreto compartido `ss` de **32 bytes** y lo encapsula en un *ciphertext* `ct` de **1088 bytes**.
   * Envía `ct` dentro del `ServerHello`.
3. `Decaps(dk, ct) -> ss` (en el **Cliente**):
   * El cliente abre `ct` con `dk` y recupera exactamente los mismos **32 bytes** de `ss`.

### Combinación híbrida `X25519 + ML-KEM-768`

En `src/crypto/kem.rs` concatenamos los mensajes y los secretos siguiendo el borrador IETF `X25519MLKEM768` (`0x11EC`):
* `client_share` = `ek_mlkem (1184 B) || x25519_pub (32 B)` = **1216 bytes**
* `server_share` = `ct_mlkem (1088 B) || x25519_pub (32 B)` = **1120 bytes**
* `shared_secret` = `ss_mlkem (32 B) || ss_x25519 (32 B)` = **64 bytes**

---

## 2. Teoría: TLS 1.3 Key Schedule (HKDF-SHA384)

Nunca se usa el `shared_secret` directamente como clave AES. TLS 1.3 (RFC 8446 §7.1) pasa el secreto por una cascada de **HKDF-Extract** y **HKDF-Expand-Label** (usando **SHA-384** porque nuestra suite es `TLS_AES_256_GCM_SHA384`):

```mermaid
flowchart TD
    E["Early Secret = HKDF-Extract(0, 0)"]
    D1["Derive-Secret(Early, 'derived', Hash(''))"]
    HS["Handshake Secret = HKDF-Extract(D1, shared_secret)"]
    HTS["c hs traffic / s hs traffic<br/>(cifran Certificate, CertVerify, Finished)"]
    D2["Derive-Secret(Handshake, 'derived', Hash(''))"]
    MS["Master Secret = HKDF-Extract(D2, 0)"]
    ATS["c ap traffic / s ap traffic<br/>(cifran el trafico HTTPS)"]

    E --> D1 --> HS
    HS --> HTS
    HS --> D2 --> MS --> ATS
```

De cada `traffic_secret` (48 bytes) se derivan dos valores para AES-256-GCM:
* `key` = `HKDF-Expand-Label(traffic_secret, "key", "", 32)` (256 bits)
* `iv` = `HKDF-Expand-Label(traffic_secret, "iv", "", 12)` (96 bits)

---

## 3. Teoría: AES-256-GCM y Nonce por Número de Secuencia

**AES-256-GCM** es un cifrado **AEAD** (*Authenticated Encryption with Associated Data*):
* Cifra el mensaje (confidencialidad).
* Añade un **tag de 16 bytes** que autentica tanto el mensaje cifrado como los **AAD** (la cabecera de 5 bytes del registro TLS). Si un atacante cambia un solo bit de la cabecera o del ciphertext, `decrypt()` falla inmediatamente.
* **Regla de oro de GCM:** jamás reutilizar el mismo `(key, nonce)`. TLS 1.3 garantiza esto manteniendo un contador `seq_num: u64` (0, 1, 2...) por dirección y calculando:
  ```text
  nonce[0..12] = iv XOR (0x00000000 || seq_num en big-endian de 8 bytes)
  ```

---

## 4. Cómo codear esta capa (`src/crypto/`)

1. **`src/crypto/kem.rs`:** implementa `HybridClientKeyExchange::generate()`, `server_encapsulate()` y `HybridClientKeyExchange::decapsulate()`, envolviendo el secreto en `Zeroizing<Vec<u8>>` para borrarlo de RAM al salir de ámbito.
2. **`src/crypto/schedule.rs`:** implementa `TranscriptHash` (SHA-384 acumulado de cada mensaje del handshake), `hkdf_expand_label()` (formato exacto `u16(len) || "tls13 " + label || context`), `KeySchedule` y `compute_finished_mac()`.
3. **`src/crypto/aead.rs`:** implementa `TrafficCipher` con `next_nonce()`, `encrypt(plaintext, aad)` y `decrypt(ciphertext, aad)`.

Siguiente capítulo: [03-tls13-record-y-handshake.md](03-tls13-record-y-handshake.md).
