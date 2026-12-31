// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/cipher.h>
#include <openssl/digest.h>
#include <openssl/hmac.h>

#include "backend/utils.h"
#include "boundary/operations/hmac.h"

void *awslc_prov_be_hmac_new(void) { return HMAC_CTX_new(); }

void awslc_prov_be_hmac_free(void *ctx) { HMAC_CTX_free((HMAC_CTX *)ctx); }

void *awslc_prov_be_hmac_dup(const void *ctx) {
  HMAC_CTX *copy = NULL;

  if (ctx == NULL) {
    return NULL;
  }
  copy = HMAC_CTX_new();
  if (copy == NULL || !HMAC_CTX_copy_ex(copy, (const HMAC_CTX *)ctx)) {
    HMAC_CTX_free(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_be_hmac_init(void *ctx, const char *digest,
                            const unsigned char *key, size_t key_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  // HMAC_Init_ex takes a NULL key or digest to mean the previous one.
  if (ctx == NULL || md == NULL || key == NULL) {
    return 0;
  }
  return HMAC_Init_ex((HMAC_CTX *)ctx, key, key_len, md, NULL);
}

int awslc_prov_be_hmac_restart(void *ctx) {
  // Given a digest too, HMAC_Init_ex would not fail on a context without a key
  // but use the empty key.
  return ctx != NULL && HMAC_Init_ex((HMAC_CTX *)ctx, NULL, 0, NULL, NULL);
}

int awslc_prov_be_hmac_update(void *ctx, const unsigned char *data,
                              size_t len) {
  if (ctx == NULL || (data == NULL && len != 0)) {
    return 0;
  }
  return HMAC_Update((HMAC_CTX *)ctx, data, len);
}

int awslc_prov_be_hmac_final(void *ctx, unsigned char *out, size_t *out_len,
                             size_t out_size) {
  if (ctx == NULL || out == NULL || out_len == NULL) {
    return 0;
  }
  *out_len = awslc_prov_be_hmac_size(ctx);
  if (out_size < *out_len) {
    return 0;
  }
  return HMAC_Final((HMAC_CTX *)ctx, out, NULL);
}

int awslc_prov_be_hmac_tls_record(const char *digest, const unsigned char *key,
                                  size_t key_len, const unsigned char *header,
                                  const unsigned char *data, size_t data_len,
                                  size_t record_len, unsigned char *out,
                                  size_t *out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  if (md == NULL || data == NULL) {
    return 0;
  }
  return EVP_tls_cbc_digest_record(md, out, out_len, header, data, data_len,
                                   record_len, key, (unsigned)key_len);
}

size_t awslc_prov_be_hmac_size(const void *ctx) {
  const HMAC_CTX *hmac = (const HMAC_CTX *)ctx;

  // HMAC_size dereferences the digest, which only init sets.
  return hmac == NULL || HMAC_CTX_get_md(hmac) == NULL ? 0 : HMAC_size(hmac);
}

size_t awslc_prov_be_hmac_block_size(const char *digest) {
  const EVP_MD *md = awslc_prov_digest_md(digest);

  return md == NULL ? 0 : EVP_MD_block_size(md);
}
