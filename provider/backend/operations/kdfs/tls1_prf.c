// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/kdf.h>

#include "backend/utils.h"
#include "boundary/operations/tls1_prf.h"

int awslc_prov_be_tls1_prf(const char *digest, const unsigned char *secret,
                           size_t secret_len, const unsigned char *seed,
                           size_t seed_len, unsigned char *out,
                           size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  // The seed goes in the label argument, the only one AWS-LC reads when it
  // decides whether to approve.
  return md != NULL && (out != NULL || out_len == 0) &&
         CRYPTO_tls1_prf(md, out, out_len, secret, secret_len,
                         (const char *)seed, seed_len, NULL, 0, NULL, 0);
}
