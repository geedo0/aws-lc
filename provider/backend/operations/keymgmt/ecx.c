// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>

#include "boundary/operations/ecx.h"

static int awslc_prov_ecx_nid(AWSLC_PROV_ECX_TYPE type) {
  switch (type) {
    case AWSLC_PROV_ECX_X25519:
      return EVP_PKEY_X25519;
    case AWSLC_PROV_ECX_ED25519:
      return EVP_PKEY_ED25519;
    case AWSLC_PROV_ECX_TYPE_COUNT:
      break;
  }
  return EVP_PKEY_NONE;
}

void *awslc_prov_be_ecx_new_private(AWSLC_PROV_ECX_TYPE type,
                                    const unsigned char *priv,
                                    size_t priv_len) {
  return EVP_PKEY_new_raw_private_key(awslc_prov_ecx_nid(type), NULL, priv,
                                      priv_len);
}

void *awslc_prov_be_ecx_new_public(AWSLC_PROV_ECX_TYPE type,
                                   const unsigned char *pub, size_t pub_len) {
  return EVP_PKEY_new_raw_public_key(awslc_prov_ecx_nid(type), NULL, pub,
                                     pub_len);
}

void *awslc_prov_be_ecx_generate(AWSLC_PROV_ECX_TYPE type) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(awslc_prov_ecx_nid(type), NULL);
  EVP_PKEY *pkey = NULL;

  if (ctx == NULL || !EVP_PKEY_keygen_init(ctx) ||
      !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}
