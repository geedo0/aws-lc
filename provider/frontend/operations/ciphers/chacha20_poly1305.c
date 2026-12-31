// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ChaCha20-Poly1305 row, over the AEAD cipher slots.

#include <openssl/evp.h>

#include "boundary/operations/chacha20_poly1305.h"
#include "frontend/operations/ciphers/aead.h"
#include "frontend/operations/ciphers/ciphers.h"

static const AWSLC_PROV_CIPHER awslc_prov_chacha20_poly1305 = {
    .name = "ChaCha20-Poly1305",
    .evp_cipher = awslc_prov_be_chacha20_poly1305_evp_cipher,
    .mode = EVP_CIPH_STREAM_CIPHER,
    .aead = 1,
};

AWSLC_PROV_DECLARE_CIPHER_SLOTS(chacha20_poly1305);

static void *awslc_prov_chacha20_poly1305_newctx(void *provctx) {
  return awslc_prov_aead_newctx(provctx, &awslc_prov_chacha20_poly1305);
}

static int awslc_prov_chacha20_poly1305_get_params(OSSL_PARAM params[]) {
  return awslc_prov_cipher_get_params(params, &awslc_prov_chacha20_poly1305);
}

AWSLC_PROV_CIPHER_DISPATCH_TABLE(chacha20_poly1305, aead, aead);
