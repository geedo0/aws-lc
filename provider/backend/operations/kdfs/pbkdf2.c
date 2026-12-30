// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/evp.h>

#include "backend/utils.h"
#include "boundary/operations/pbkdf2.h"

int awslc_prov_be_pbkdf2(const char *digest, const unsigned char *pass,
                         size_t pass_len, const unsigned char *salt,
                         size_t salt_len, uint32_t iterations,
                         unsigned char *out, size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return md != NULL && (out != NULL || out_len == 0) &&
         PKCS5_PBKDF2_HMAC((const char *)pass, pass_len, salt, salt_len,
                           iterations, md, out_len, out);
}
