// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>

#include "boundary/operations/ecx.h"

void *awslc_prov_be_ecx_new_private(const unsigned char *priv,
                                    size_t priv_len) {
  return EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, priv_len);
}

void *awslc_prov_be_ecx_new_public(const unsigned char *pub, size_t pub_len) {
  return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, pub_len);
}

void *awslc_prov_be_ecx_generate(void) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY *pkey = NULL;

  if (ctx == NULL || !EVP_PKEY_keygen_init(ctx) ||
      !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}
