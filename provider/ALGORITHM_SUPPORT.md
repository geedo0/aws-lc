# Algorithm support

To see what a build actually registered, ask it rather than this file:

```console
$ openssl list -digest-algorithms -provider awslc
```

## Asymmetric Ciphers (`OSSL_OP_ASYM_CIPHER`)

| Family | Variants |
|---|---|
| RSA | `RSA` |

## Ciphers (`OSSL_OP_CIPHER`)

| Family | Variants |
|---|---|
| AES | `AES-128-ECB`, `AES-192-ECB`, `AES-256-ECB`, `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `AES-128-CFB`, `AES-192-CFB`, `AES-256-CFB`, `AES-128-CTR`, `AES-192-CTR`, `AES-256-CTR`, `AES-128-GCM`, `AES-192-GCM`, `AES-256-GCM`, `AES-128-CCM`, `AES-192-CCM`, `AES-256-CCM`, `AES-256-XTS`, `AES-128-WRAP`, `AES-192-WRAP`, `AES-256-WRAP`, `AES-128-WRAP-PAD`, `AES-192-WRAP-PAD`, `AES-256-WRAP-PAD` |
| ChaCha20-Poly1305 | `ChaCha20-Poly1305` |

## Digests (`OSSL_OP_DIGEST`)

| Family | Variants |
|---|---|
| MD5 | `MD5` |
| SHA-1 | `SHA1` |
| SHA-2 | `SHA2-224`, `SHA2-256`, `SHA2-384`, `SHA2-512`, `SHA2-512/224`, `SHA2-512/256` |
| SHA-3 | `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512` |

## Key Encapsulation Mechanisms (`OSSL_OP_KEM`)

| Family | Variants |
|---|---|
| ML-KEM | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |

## Key Derivation Functions (`OSSL_OP_KDF`)

| Family | Variants |
|---|---|
| HKDF | `HKDF`, `TLS13-KDF` |
| TLS PRF | `TLS1-PRF` |
| PBKDF2 | `PBKDF2` |
| scrypt | `SCRYPT` |

## Key Exchanges (`OSSL_OP_KEYEXCH`)

| Family | Variants |
|---|---|
| EC | `ECDH` |
| X25519 | `X25519` |

## Key Managements (`OSSL_OP_KEYMGMT`)

| Family | Variants |
|---|---|
| EC | `P-224`, `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP224r1`, `brainpoolP256r1`, `brainpoolP320r1`, `brainpoolP384r1`, `brainpoolP512r1` |
| Ed25519 | `ED25519` |
| ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| ML-KEM | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |
| RSA | `RSA`, `RSA-PSS` |
| X25519 | `X25519` |

## Message Authentication Codes (`OSSL_OP_MAC`)

| Family | Variants |
|---|---|
| HMAC | `HMAC` |

## Random Number Generators (`OSSL_OP_RAND`)

None yet.

The provider's `random_bytes` hook serves `RAND_bytes` and `RAND_priv_bytes` when configured.

## Signatures (`OSSL_OP_SIGNATURE`)

| Family | Variants |
|---|---|
| EC | `ECDSA` |
| Ed25519 | `ED25519`, `ED25519ph` |
| ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| RSA | `RSA` |
