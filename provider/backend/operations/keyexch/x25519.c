// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>

#include "boundary/operations/ecx.h"

int awslc_prov_be_x25519_derive(const void *key, const void *peer,
                                unsigned char *secret, size_t *secret_len) {
  EVP_PKEY_CTX *ctx = NULL;
  int ok = 0;

  if (key == NULL || peer == NULL) {
    return 0;
  }
  ctx = EVP_PKEY_CTX_new((EVP_PKEY *)key, NULL);
  ok = ctx != NULL && EVP_PKEY_derive_init(ctx) &&
       EVP_PKEY_derive_set_peer(ctx, (EVP_PKEY *)peer) &&
       EVP_PKEY_derive(ctx, secret, secret_len);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}
