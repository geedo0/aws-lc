// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/cipher.h>

#include "boundary/operations/chacha20_poly1305.h"

const void *awslc_prov_be_chacha20_poly1305_evp_cipher(void) {
  return EVP_chacha20_poly1305();
}
