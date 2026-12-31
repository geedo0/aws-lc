// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bytestring.h>
#include <openssl/curve25519.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/obj.h>

#include "boundary/evp_pkey.h"

// The AWS-LC key type and, for the types that have one, the parameter set.
static const struct {
  int pkey_type;
  int nid;
} awslc_prov_pkey_types[AWSLC_PROV_PKEY_TYPE_COUNT] = {
    [AWSLC_PROV_PKEY_X25519] = {EVP_PKEY_X25519, NID_undef},
    [AWSLC_PROV_PKEY_ED25519] = {EVP_PKEY_ED25519, NID_undef},
    [AWSLC_PROV_PKEY_MLKEM_512] = {EVP_PKEY_KEM, NID_MLKEM512},
    [AWSLC_PROV_PKEY_MLKEM_768] = {EVP_PKEY_KEM, NID_MLKEM768},
    [AWSLC_PROV_PKEY_MLKEM_1024] = {EVP_PKEY_KEM, NID_MLKEM1024},
    [AWSLC_PROV_PKEY_MLDSA_44] = {EVP_PKEY_PQDSA, NID_MLDSA44},
    [AWSLC_PROV_PKEY_MLDSA_65] = {EVP_PKEY_PQDSA, NID_MLDSA65},
    [AWSLC_PROV_PKEY_MLDSA_87] = {EVP_PKEY_PQDSA, NID_MLDSA87},
};

// A new |nid| private key that AWS-LC parses and validates from |seed|, the
// expanded key |priv|, or both, wrapped as a PKCS#8 private key of the shape
// ML-KEM and ML-DSA share.
static EVP_PKEY *awslc_prov_pkey_from_seed_or_expanded(int nid,
                                                       const uint8_t *seed,
                                                       size_t seed_len,
                                                       const uint8_t *priv,
                                                       size_t priv_len) {
  CBB cbb, info, algorithm, key, both, field;
  uint8_t *der = NULL;
  size_t der_len = 0;
  EVP_PKEY *pkey = NULL;

  if (seed == NULL && priv == NULL) {
    OPENSSL_PUT_ERROR(EVP, ERR_R_PASSED_NULL_PARAMETER);
    return NULL;
  }
  if (!CBB_init(&cbb, 0)) {
    return NULL;
  }
  // RFC 5208 PrivateKeyInfo whose privateKey holds, per RFC 9935 section 6 for
  // ML-KEM and RFC 9881 section 6 for ML-DSA:
  //
  //   PrivateKey ::= CHOICE {
  //     seed         [0] IMPLICIT OCTET STRING,
  //     expandedKey  OCTET STRING,
  //     both         SEQUENCE {
  //                    seed         OCTET STRING,
  //                    expandedKey  OCTET STRING } }
  //
  // The AlgorithmIdentifier is |nid|'s OID with parameters absent.
  int ok = CBB_add_asn1(&cbb, &info, CBS_ASN1_SEQUENCE) &&
           CBB_add_asn1_uint64(&info, 0) &&
           CBB_add_asn1(&info, &algorithm, CBS_ASN1_SEQUENCE) &&
           OBJ_nid2cbb(&algorithm, nid) &&
           CBB_add_asn1(&info, &key, CBS_ASN1_OCTETSTRING);
  if (ok && seed != NULL && priv != NULL) {
    ok = CBB_add_asn1(&key, &both, CBS_ASN1_SEQUENCE) &&
         CBB_add_asn1_octet_string(&both, seed, seed_len) &&
         CBB_add_asn1_octet_string(&both, priv, priv_len);
  } else if (ok && seed != NULL) {
    ok = CBB_add_asn1(&key, &field, CBS_ASN1_CONTEXT_SPECIFIC | 0) &&
         CBB_add_bytes(&field, seed, seed_len);
  } else if (ok) {
    ok = CBB_add_asn1_octet_string(&key, priv, priv_len);
  }
  ok = ok && CBB_finish(&cbb, &der, &der_len);
  if (!ok) {
    CBB_cleanup(&cbb);
    return NULL;
  }

  CBS cbs;
  CBS_init(&cbs, der, der_len);
  pkey = EVP_parse_private_key(&cbs);
  OPENSSL_cleanse(der, der_len);
  OPENSSL_free(der);
  return pkey;
}

void *awslc_prov_be_pkey_new_private(AWSLC_PROV_PKEY_TYPE type,
                                     const unsigned char *seed, size_t seed_len,
                                     const unsigned char *priv,
                                     size_t priv_len) {
  const int pkey_type = awslc_prov_pkey_types[type].pkey_type;

  if (pkey_type == EVP_PKEY_KEM || pkey_type == EVP_PKEY_PQDSA) {
    return awslc_prov_pkey_from_seed_or_expanded(
        awslc_prov_pkey_types[type].nid, seed, seed_len, priv, priv_len);
  }
  return EVP_PKEY_new_raw_private_key(pkey_type, NULL, priv, priv_len);
}

// AWS-LC checks only the length of |pub|.
static EVP_PKEY *awslc_prov_pkey_from_raw_public(AWSLC_PROV_PKEY_TYPE type,
                                                 const uint8_t *pub,
                                                 size_t pub_len) {
  const int pkey_type = awslc_prov_pkey_types[type].pkey_type;
  const int nid = awslc_prov_pkey_types[type].nid;

  switch (pkey_type) {
    case EVP_PKEY_KEM:
      return EVP_PKEY_kem_new_raw_public_key(nid, pub, pub_len);
    case EVP_PKEY_PQDSA:
      return EVP_PKEY_pqdsa_new_raw_public_key(nid, pub, pub_len);
    default:
      return EVP_PKEY_new_raw_public_key(pkey_type, NULL, pub, pub_len);
  }
}

// Whether any operation can use |pub|, the raw public key of a |pkey_type| key.
static int awslc_prov_pkey_usable_public(int pkey_type, const uint8_t *pub) {
  // Every exchange with a point of small order gives an all-zero secret, which
  // AWS-LC refuses, so one exchange decides. The all-zero private key will do,
  // because AWS-LC clamps it like any other.
  static const uint8_t kPrivate[X25519_PRIVATE_KEY_LEN] = {0};
  uint8_t secret[X25519_SHARED_KEY_LEN];
  int ok = 1;

  if (pkey_type == EVP_PKEY_X25519) {
    ok = X25519(secret, kPrivate, pub);
  } else if (pkey_type == EVP_PKEY_ED25519) {
    ok = ED25519_check_public_key(pub);
  }
  if (!ok) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_PUBLIC_KEY);
  }
  return ok;
}

void *awslc_prov_be_pkey_new_public(AWSLC_PROV_PKEY_TYPE type,
                                    const unsigned char *pub, size_t pub_len) {
  EVP_PKEY *pkey = awslc_prov_pkey_from_raw_public(type, pub, pub_len);

  if (pkey != NULL && !awslc_prov_be_pkey_check(type, pkey, 0)) {
    EVP_PKEY_free(pkey);
    return NULL;
  }
  return pkey;
}

void *awslc_prov_be_pkey_import_public(AWSLC_PROV_PKEY_TYPE type,
                                       const unsigned char *pub,
                                       size_t pub_len) {
  EVP_PKEY *pkey = awslc_prov_be_pkey_new_public(type, pub, pub_len);

  if (pkey != NULL && !awslc_prov_pkey_usable_public(
                          awslc_prov_pkey_types[type].pkey_type, pub)) {
    EVP_PKEY_free(pkey);
    return NULL;
  }
  return pkey;
}

void *awslc_prov_be_pkey_new_public_copy(AWSLC_PROV_PKEY_TYPE type,
                                         const void *key) {
  uint8_t *pub = NULL;
  size_t pub_len = 0;
  EVP_PKEY *copy = NULL;

  if (!awslc_prov_be_pkey_get_public(key, NULL, 0, &pub_len)) {
    return NULL;
  }
  pub = OPENSSL_malloc(pub_len);
  if (pub != NULL &&
      awslc_prov_be_pkey_get_public(key, pub, pub_len, &pub_len)) {
    copy = awslc_prov_pkey_from_raw_public(type, pub, pub_len);
  }
  OPENSSL_free(pub);
  return copy;
}

void *awslc_prov_be_pkey_generate(AWSLC_PROV_PKEY_TYPE type) {
  const int pkey_type = awslc_prov_pkey_types[type].pkey_type;
  const int nid = awslc_prov_pkey_types[type].nid;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(pkey_type, NULL);
  EVP_PKEY *pkey = NULL;
  int ok = ctx != NULL;

  if (ok && pkey_type == EVP_PKEY_KEM) {
    ok = EVP_PKEY_CTX_kem_set_params(ctx, nid);
  } else if (ok && pkey_type == EVP_PKEY_PQDSA) {
    ok = EVP_PKEY_CTX_pqdsa_set_params(ctx, nid);
  }
  if (!ok || !EVP_PKEY_keygen_init(ctx) || !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

// The FIPS 203 section 7.2 modulus check, and with |include_private| a pairwise
// consistency test too.
static int awslc_prov_kem_check(EVP_PKEY *pkey, int include_private) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
  int ok = 0;

  if (ctx != NULL) {
    ok = include_private ? EVP_PKEY_check(ctx) : EVP_PKEY_public_check(ctx);
  }
  EVP_PKEY_CTX_free(ctx);
  return ok == 1;
}

// AWS-LC's EVP_PKEY_check does not take ML-DSA keys. Its parser derives the
// public key from an expanded private key, so parsing |pkey|'s again supplies
// the pair to compare with.
static int awslc_prov_mldsa_check_private(int nid, const EVP_PKEY *pkey) {
  uint8_t *priv = NULL;
  size_t priv_len = 0;
  EVP_PKEY *derived = NULL;
  int ok = 0;

  if (!EVP_PKEY_get_raw_private_key(pkey, NULL, &priv_len)) {
    return 0;
  }
  priv = OPENSSL_malloc(priv_len);
  if (priv != NULL && EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len)) {
    derived =
        awslc_prov_pkey_from_seed_or_expanded(nid, NULL, 0, priv, priv_len);
    ok = awslc_prov_be_pkey_public_equal(pkey, derived);
  }
  OPENSSL_free(priv);
  EVP_PKEY_free(derived);
  return ok;
}

int awslc_prov_be_pkey_check(AWSLC_PROV_PKEY_TYPE type, const void *key,
                             int include_private) {
  if (key == NULL) {
    return 0;
  }
  switch (awslc_prov_pkey_types[type].pkey_type) {
    case EVP_PKEY_KEM:
      return awslc_prov_kem_check((EVP_PKEY *)key, include_private);
    case EVP_PKEY_PQDSA:
      return !include_private ||
             awslc_prov_mldsa_check_private(awslc_prov_pkey_types[type].nid,
                                            (const EVP_PKEY *)key);
    default:
      return 1;
  }
}

void awslc_prov_be_pkey_free(void *key) { EVP_PKEY_free((EVP_PKEY *)key); }

void awslc_prov_be_pkey_up_ref(void *key) {
  if (key != NULL) {
    EVP_PKEY_up_ref((EVP_PKEY *)key);
  }
}

int awslc_prov_be_pkey_get_public(const void *key, unsigned char *out,
                                  size_t out_size, size_t *out_len) {
  if (key == NULL || out_len == NULL) {
    return 0;
  }
  // AWS-LC reads the output size from |*out_len|.
  *out_len = out_size;
  return EVP_PKEY_get_raw_public_key((const EVP_PKEY *)key, out, out_len);
}

int awslc_prov_be_pkey_get_private(const void *key, unsigned char *out,
                                   size_t out_size, size_t *out_len) {
  if (key == NULL || out_len == NULL) {
    return 0;
  }
  // AWS-LC reads the output size from |*out_len|.
  *out_len = out_size;
  return EVP_PKEY_get_raw_private_key((const EVP_PKEY *)key, out, out_len);
}

int awslc_prov_be_pkey_has_seed(const void *key) {
  size_t len = 0;
  int has = 0;

  if (key == NULL) {
    return 0;
  }
  // A seedless key answers with an error, which is no failure here.
  ERR_set_mark();
  has = EVP_PKEY_get_private_seed((const EVP_PKEY *)key, NULL, &len);
  ERR_pop_to_mark();
  return has;
}

int awslc_prov_be_pkey_get_seed(const void *key, unsigned char *out,
                                size_t out_size, size_t *out_len) {
  if (key == NULL || out_len == NULL) {
    return 0;
  }
  // AWS-LC reads the output size from |*out_len|.
  *out_len = out_size;
  return EVP_PKEY_get_private_seed((const EVP_PKEY *)key, out, out_len);
}

int awslc_prov_be_pkey_public_key_matches(const void *key,
                                          const unsigned char *pub,
                                          size_t pub_len) {
  uint8_t *own = NULL;
  size_t own_len = 0;
  int same = 0;

  if (key == NULL || pub == NULL ||
      !awslc_prov_be_pkey_get_public(key, NULL, 0, &own_len)) {
    return 0;
  }
  if (own_len != pub_len) {
    return 0;
  }
  own = OPENSSL_malloc(own_len);
  same = own != NULL &&
         awslc_prov_be_pkey_get_public(key, own, own_len, &own_len) &&
         CRYPTO_memcmp(own, pub, pub_len) == 0;
  OPENSSL_free(own);
  return same;
}

int awslc_prov_be_pkey_public_equal(const void *a, const void *b) {
  return a != NULL && b != NULL &&
         EVP_PKEY_cmp((const EVP_PKEY *)a, (const EVP_PKEY *)b) == 1;
}
