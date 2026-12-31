# Algorithm support

To see what a build actually registered, ask it rather than this file:

```console
$ openssl list -digest-algorithms -provider awslc
```

## Asymmetric Ciphers (`OSSL_OP_ASYM_CIPHER`)

None yet.

## Ciphers (`OSSL_OP_CIPHER`)

| Family | Variants |
|---|---|
| AES | `AES-128-ECB`, `AES-192-ECB`, `AES-256-ECB`, `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `AES-128-CTR`, `AES-192-CTR`, `AES-256-CTR` |

## Digests (`OSSL_OP_DIGEST`)

| Family | Variants |
|---|---|
| SHA-2 | `SHA2-224`, `SHA2-256`, `SHA2-384`, `SHA2-512`, `SHA2-512/224`, `SHA2-512/256` |

## Key Encapsulation Mechanisms (`OSSL_OP_KEM`)

None yet.

## Key Derivation Functions (`OSSL_OP_KDF`)

None yet.

## Key Exchanges (`OSSL_OP_KEYEXCH`)

| Family | Variants |
|---|---|
| EC | `ECDH` |

## Key Managements (`OSSL_OP_KEYMGMT`)

| Family | Variants |
|---|---|
| EC | `P-224`, `P-256`, `P-384`, `P-521`, `secp256k1` |
| RSA | `RSA`, `RSA-PSS` |

## Message Authentication Codes (`OSSL_OP_MAC`)

None yet.

## Random Number Generators (`OSSL_OP_RAND`)

None yet.

## Signatures (`OSSL_OP_SIGNATURE`)

| Family | Variants |
|---|---|
| EC | `ECDSA` |
| RSA | `RSA` |
