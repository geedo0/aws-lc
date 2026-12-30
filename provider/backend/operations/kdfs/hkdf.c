// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/kdf.h>
#include <openssl/mem.h>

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

int awslc_prov_be_tls13_kdf_expand(const char *digest, const unsigned char *prk,
                                   size_t prk_len, const unsigned char *label,
                                   size_t label_len, const unsigned char *data,
                                   size_t data_len, unsigned char *out,
                                   size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return md != NULL && (out != NULL || out_len == 0) &&
         CRYPTO_tls13_hkdf_expand_label(out, out_len, md, prk, prk_len, label,
                                        label_len, data, data_len);
}

int awslc_prov_be_tls13_kdf_extract(const char *digest,
                                    const unsigned char *key, size_t key_len,
                                    const unsigned char *prev, size_t prev_len,
                                    const unsigned char *label,
                                    size_t label_len, unsigned char *out,
                                    size_t out_len) {
  static const unsigned char kZeros[EVP_MAX_MD_SIZE] = {0};
  const EVP_MD *md = awslc_prov_digest_md(digest);
  unsigned char empty_hash[EVP_MAX_MD_SIZE];
  unsigned char salt[EVP_MAX_MD_SIZE];
  size_t salt_len = 0;
  size_t written = 0;
  int ok = 0;

  if (md == NULL || out == NULL || out_len != EVP_MD_size(md)) {
    return 0;
  }
  if (key == NULL) {
    key = kZeros;
    key_len = out_len;
  }
  if (prev != NULL) {
    salt_len = out_len;
    if (!EVP_Digest(NULL, 0, empty_hash, NULL, md, NULL) ||
        !CRYPTO_tls13_hkdf_expand_label(salt, salt_len, md, prev, prev_len,
                                        label, label_len, empty_hash,
                                        out_len)) {
      goto end;
    }
  }
  ok = HKDF_extract(out, &written, md, key, key_len, salt, salt_len);

end:
  OPENSSL_cleanse(salt, sizeof(salt));
  return ok;
}
