// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/core.h>
#include <openssl/core_dispatch.h>

#include "boundary/names.h"
#include "frontend/operations/ciphers/ciphers.h"
#include "frontend/operations/digests/digests.h"
#include "frontend/operations/ec.h"
#include "frontend/operations/ecx.h"
#include "frontend/operations/hmac.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/operations/mldsa.h"
#include "frontend/operations/mlkem.h"
#include "frontend/operations/rsa.h"
#include "frontend/provider.h"

// A macro for defining algorithm rows for the OpenSSL provider dispatch table.
//
// |names| is the row's AWSLC_PROV_NAMES_* string from boundary/names.h.
//
// |property_definition| is the row's property string.
//
// |algorithm| is the symbol-name stem for each specific algorithm's macro
// defined symbols and should be given in lower_snake_case.
//
// |description| is a simple string description for the algorithm.
#define AWSLC_PROV_ALG(names, property_definition, algorithm, description) \
  {names, property_definition, awslc_prov_##algorithm##_functions, description},

// |fips_property_definition| is given to every algorithm AWS-LC can approve;
// a row AWS-LC can never approve uses AWSLC_PROV_PROPERTIES directly.
#define AWSLC_PROV_DIGESTS(fips_property_definition)                           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_MD5, AWSLC_PROV_PROPERTIES,                  \
                 md5, "AWS-LC MD5 implementation")                             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA1, fips_property_definition,              \
                 sha1, "AWS-LC SHA1 implementation")                           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_224, fips_property_definition,          \
                 sha224, "AWS-LC SHA2-224 implementation")                     \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_256, fips_property_definition,          \
                 sha256, "AWS-LC SHA2-256 implementation")                     \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_384, fips_property_definition,          \
                 sha384, "AWS-LC SHA2-384 implementation")                     \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_512, fips_property_definition,          \
                 sha512, "AWS-LC SHA2-512 implementation")                     \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_512_224, fips_property_definition,      \
                 sha512_224, "AWS-LC SHA2-512/224 implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA2_512_256, fips_property_definition,      \
                 sha512_256, "AWS-LC SHA2-512/256 implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA3_224, fips_property_definition,          \
                 sha3_224, "AWS-LC SHA3-224 implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA3_256, fips_property_definition,          \
                 sha3_256, "AWS-LC SHA3-256 implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA3_384, fips_property_definition,          \
                 sha3_384, "AWS-LC SHA3-384 implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SHA3_512, fips_property_definition,          \
                 sha3_512, "AWS-LC SHA3-512 implementation")

static const OSSL_ALGORITHM awslc_prov_digests_fips[] = {
    AWSLC_PROV_DIGESTS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_digests[] = {
    AWSLC_PROV_DIGESTS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

#define AWSLC_PROV_CIPHERS(fips_property_definition)                           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_ECB, fips_property_definition,       \
                 aes_256_ecb, "AWS-LC AES-256-ECB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_ECB, fips_property_definition,       \
                 aes_192_ecb, "AWS-LC AES-192-ECB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_ECB, fips_property_definition,       \
                 aes_128_ecb, "AWS-LC AES-128-ECB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_CBC, fips_property_definition,       \
                 aes_256_cbc, "AWS-LC AES-256-CBC implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_CBC, fips_property_definition,       \
                 aes_192_cbc, "AWS-LC AES-192-CBC implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_CBC, fips_property_definition,       \
                 aes_128_cbc, "AWS-LC AES-128-CBC implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_CFB, AWSLC_PROV_PROPERTIES,          \
                 aes_256_cfb, "AWS-LC AES-256-CFB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_CFB, AWSLC_PROV_PROPERTIES,          \
                 aes_192_cfb, "AWS-LC AES-192-CFB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_CFB, AWSLC_PROV_PROPERTIES,          \
                 aes_128_cfb, "AWS-LC AES-128-CFB implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_CTR, fips_property_definition,       \
                 aes_256_ctr, "AWS-LC AES-256-CTR implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_CTR, fips_property_definition,       \
                 aes_192_ctr, "AWS-LC AES-192-CTR implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_CTR, fips_property_definition,       \
                 aes_128_ctr, "AWS-LC AES-128-CTR implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_XTS, fips_property_definition,       \
                 aes_256_xts, "AWS-LC AES-256-XTS implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_WRAP, fips_property_definition,      \
                 aes_256_wrap, "AWS-LC AES-256-WRAP implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_WRAP, fips_property_definition,      \
                 aes_192_wrap, "AWS-LC AES-192-WRAP implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_WRAP, fips_property_definition,      \
                 aes_128_wrap, "AWS-LC AES-128-WRAP implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_WRAP_PAD, fips_property_definition,  \
                 aes_256_wrap_pad, "AWS-LC AES-256-WRAP-PAD implementation")   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_WRAP_PAD, fips_property_definition,  \
                 aes_192_wrap_pad, "AWS-LC AES-192-WRAP-PAD implementation")   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_WRAP_PAD, fips_property_definition,  \
                 aes_128_wrap_pad, "AWS-LC AES-128-WRAP-PAD implementation")   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_GCM, fips_property_definition,       \
                 aes_256_gcm, "AWS-LC AES-256-GCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_GCM, AWSLC_PROV_PROPERTIES,          \
                 aes_192_gcm, "AWS-LC AES-192-GCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_GCM, fips_property_definition,       \
                 aes_128_gcm, "AWS-LC AES-128-GCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_256_CCM, AWSLC_PROV_PROPERTIES,          \
                 aes_256_ccm, "AWS-LC AES-256-CCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_192_CCM, AWSLC_PROV_PROPERTIES,          \
                 aes_192_ccm, "AWS-LC AES-192-CCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_AES_128_CCM, fips_property_definition,       \
                 aes_128_ccm, "AWS-LC AES-128-CCM implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_CHACHA20_POLY1305, AWSLC_PROV_PROPERTIES,    \
                 chacha20_poly1305, "AWS-LC ChaCha20-Poly1305 implementation")

static const OSSL_ALGORITHM awslc_prov_ciphers_fips[] = {
    AWSLC_PROV_CIPHERS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_ciphers[] = {
    AWSLC_PROV_CIPHERS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

#define AWSLC_PROV_MACS(fips_property_definition)                              \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_HMAC, fips_property_definition,              \
                 hmac, "AWS-LC HMAC implementation")

static const OSSL_ALGORITHM awslc_prov_macs_fips[] = {
    AWSLC_PROV_MACS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_macs[] = {
    AWSLC_PROV_MACS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

#define AWSLC_PROV_KDFS(fips_property_definition)                              \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_HKDF, fips_property_definition,              \
                 hkdf, "AWS-LC HKDF implementation")                           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_TLS13_KDF, fips_property_definition,         \
                 tls13_kdf, "AWS-LC TLS13-KDF implementation")                 \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_TLS1_PRF, fips_property_definition,          \
                 tls1_prf, "AWS-LC TLS1-PRF implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_PBKDF2, fips_property_definition,            \
                 pbkdf2, "AWS-LC PBKDF2 implementation")                       \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_SCRYPT, AWSLC_PROV_PROPERTIES,               \
                 scrypt, "AWS-LC SCRYPT implementation")

static const OSSL_ALGORITHM awslc_prov_kdfs_fips[] = {
    AWSLC_PROV_KDFS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_kdfs[] = {
    AWSLC_PROV_KDFS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

#define AWSLC_PROV_KEYMGMT(fips_property_definition)                           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_RSA, fips_property_definition,               \
                 rsa_keymgmt, "AWS-LC RSA implementation")                     \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_RSA_PSS, fips_property_definition,           \
                 rsa_pss_keymgmt, "AWS-LC RSA-PSS implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_X25519, AWSLC_PROV_PROPERTIES,               \
                 x25519_keymgmt, "AWS-LC X25519 implementation")               \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ED25519, fips_property_definition,           \
                 ed25519_keymgmt, "AWS-LC Ed25519 implementation")             \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_512, fips_property_definition,        \
                 mlkem_512_keymgmt, "AWS-LC ML-KEM-512 implementation")        \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_768, fips_property_definition,        \
                 mlkem_768_keymgmt, "AWS-LC ML-KEM-768 implementation")        \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_1024, fips_property_definition,       \
                 mlkem_1024_keymgmt, "AWS-LC ML-KEM-1024 implementation")      \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_EC, fips_property_definition, ec_keymgmt,    \
                 "AWS-LC EC implementation")                                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_44, fips_property_definition,         \
                 mldsa_44_keymgmt, "AWS-LC ML-DSA-44 implementation")          \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_65, fips_property_definition,         \
                 mldsa_65_keymgmt, "AWS-LC ML-DSA-65 implementation")          \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_87, fips_property_definition,         \
                 mldsa_87_keymgmt, "AWS-LC ML-DSA-87 implementation")

static const OSSL_ALGORITHM awslc_prov_keymgmt_fips[] = {
    AWSLC_PROV_KEYMGMT(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_keymgmt[] = {
    AWSLC_PROV_KEYMGMT(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

// The signature rows, expanded the same way.
#define AWSLC_PROV_SIGNATURES(fips_property_definition)                        \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_RSA, fips_property_definition,               \
                 rsa_signature, "AWS-LC RSA implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ECDSA, fips_property_definition,             \
                 ecdsa_signature, "AWS-LC ECDSA implementation")               \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_44, fips_property_definition,         \
                 mldsa_signature, "AWS-LC ML-DSA-44 implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_65, fips_property_definition,         \
                 mldsa_signature, "AWS-LC ML-DSA-65 implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_DSA_87, fips_property_definition,         \
                 mldsa_signature, "AWS-LC ML-DSA-87 implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ED25519, fips_property_definition,           \
                 ed25519_signature, "AWS-LC Ed25519 implementation")           \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ED25519PH, fips_property_definition,         \
                 ed25519ph_signature, "AWS-LC Ed25519ph implementation")

static const OSSL_ALGORITHM awslc_prov_signatures_fips[] = {
    AWSLC_PROV_SIGNATURES(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_signatures[] = {
    AWSLC_PROV_SIGNATURES(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

#define AWSLC_PROV_KEMS(fips_property_definition)                              \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_512, fips_property_definition,        \
                 mlkem_kem, "AWS-LC ML-KEM-512 implementation")                \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_768, fips_property_definition,        \
                 mlkem_kem, "AWS-LC ML-KEM-768 implementation")                \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ML_KEM_1024, fips_property_definition,       \
                 mlkem_kem, "AWS-LC ML-KEM-1024 implementation")

static const OSSL_ALGORITHM awslc_prov_kems_fips[] = {
    AWSLC_PROV_KEMS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_kems[] = {
    AWSLC_PROV_KEMS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

// RSA encryption is outside AWS-LC's FIPS module, so one table serves both
// builds.
static const OSSL_ALGORITHM awslc_prov_asym_ciphers[] = {
    AWSLC_PROV_ALG(AWSLC_PROV_NAMES_RSA, AWSLC_PROV_PROPERTIES, rsa_asym_cipher,
                   "AWS-LC RSA implementation")
    {NULL, NULL, NULL, NULL}};

// The key exchange rows, expanded the same way.
#define AWSLC_PROV_KEYEXCHS(fips_property_definition)                          \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_ECDH, fips_property_definition,              \
                 ecdh_keyexch, "AWS-LC ECDH implementation")                   \
  AWSLC_PROV_ALG(AWSLC_PROV_NAMES_X25519, AWSLC_PROV_PROPERTIES,               \
                 x25519_keyexch, "AWS-LC X25519 implementation")

static const OSSL_ALGORITHM awslc_prov_keyexchs_fips[] = {
    AWSLC_PROV_KEYEXCHS(AWSLC_PROV_FIPS_PROPERTIES)
    {NULL, NULL, NULL, NULL}};
static const OSSL_ALGORITHM awslc_prov_keyexchs[] = {
    AWSLC_PROV_KEYEXCHS(AWSLC_PROV_PROPERTIES)
    {NULL, NULL, NULL, NULL}};

const OSSL_ALGORITHM *awslc_prov_query_operation(void *provctx,
                                                 int operation_id,
                                                 int *no_store) {
  // FIPS mode is fixed for the process, so the core may cache either table.
  if (no_store != NULL) {
    *no_store = 0;
  }

  switch (operation_id) {
    case OSSL_OP_DIGEST:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_digests_fips
                                             : awslc_prov_digests;
    case OSSL_OP_CIPHER:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_ciphers_fips
                                             : awslc_prov_ciphers;
    case OSSL_OP_MAC:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_macs_fips
                                             : awslc_prov_macs;
    case OSSL_OP_KDF:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_kdfs_fips
                                             : awslc_prov_kdfs;
    case OSSL_OP_KEYMGMT:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_keymgmt_fips
                                             : awslc_prov_keymgmt;
    case OSSL_OP_SIGNATURE:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_signatures_fips
                                             : awslc_prov_signatures;
    case OSSL_OP_KEM:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_kems_fips
                                             : awslc_prov_kems;
    case OSSL_OP_ASYM_CIPHER:
      return awslc_prov_asym_ciphers;
    case OSSL_OP_KEYEXCH:
      return awslc_prov_ctx_is_fips(provctx) ? awslc_prov_keyexchs_fips
                                             : awslc_prov_keyexchs;
    default:
      // Returning NULL is what lets the fetch fall through to another provider
      // rather than fail, so every class we do not serve must land here.
      return NULL;
  }
}
