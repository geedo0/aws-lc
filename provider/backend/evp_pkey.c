// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/obj.h>

#include "backend/evp_pkey.h"
#include "boundary/evp_pkey.h"

EVP_PKEY *awslc_prov_pkey_from_seed_or_expanded(int nid, const uint8_t *seed,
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

void awslc_prov_be_pkey_free(void *key) { EVP_PKEY_free((EVP_PKEY *)key); }

int awslc_prov_be_pkey_up_ref(void *key) {
  return key != NULL && EVP_PKEY_up_ref((EVP_PKEY *)key);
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
