// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>
#include <openssl/mem.h>

#include "boundary/evp_pkey.h"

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
