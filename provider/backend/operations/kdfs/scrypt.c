// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>

#include "boundary/operations/scrypt.h"

int awslc_prov_be_scrypt(const unsigned char *pass, size_t pass_len,
                         const unsigned char *salt, size_t salt_len, uint64_t n,
                         uint64_t r, uint64_t p, uint64_t max_mem,
                         unsigned char *out, size_t out_len) {
  // A limit that does not fit a size_t is no limit.
  const size_t capped = (size_t)max_mem;

  return EVP_PBE_scrypt((const char *)pass, pass_len, salt, salt_len, n, r, p,
                        capped == max_mem ? capped : SIZE_MAX, out,
                        out == NULL ? 0 : out_len);
}
