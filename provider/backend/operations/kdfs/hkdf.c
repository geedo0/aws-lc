// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>
#include <openssl/hkdf.h>

#include "backend/utils.h"
#include "boundary/operations/hkdf.h"

int awslc_prov_be_hkdf(const char *digest, const unsigned char *key,
                       size_t key_len, const unsigned char *salt,
                       size_t salt_len, const unsigned char *info,
                       size_t info_len, unsigned char *out, size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return md != NULL && (out != NULL || out_len == 0) &&
         HKDF(out, out_len, md, key, key_len, salt, salt_len, info, info_len);
}

int awslc_prov_be_hkdf_extract(const char *digest, const unsigned char *key,
                               size_t key_len, const unsigned char *salt,
                               size_t salt_len, unsigned char *out,
                               size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);
  size_t written = 0;

  return md != NULL && out != NULL && out_len == EVP_MD_size(md) &&
         HKDF_extract(out, &written, md, key, key_len, salt, salt_len);
}

int awslc_prov_be_hkdf_expand(const char *digest, const unsigned char *prk,
                              size_t prk_len, const unsigned char *info,
                              size_t info_len, unsigned char *out,
                              size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return md != NULL && (out != NULL || out_len == 0) &&
         HKDF_expand(out, out_len, md, prk, prk_len, info, info_len);
}
