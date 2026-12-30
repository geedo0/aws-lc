// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Back side: every fixed-length AWS-LC EVP_MD through one EVP_MD_CTX.

#include <openssl/digest.h>

#include "boundary/digests.h"

size_t awslc_prov_be_md_digest_size(const void *md) {
  return EVP_MD_size((const EVP_MD *)md);
}

size_t awslc_prov_be_md_block_size(const void *md) {
  return EVP_MD_block_size((const EVP_MD *)md);
}

void *awslc_prov_be_md_new(const void *md) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();

  if (ctx == NULL || !EVP_DigestInit_ex(ctx, (const EVP_MD *)md, NULL)) {
    EVP_MD_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

void awslc_prov_be_md_free(void *ctx) { EVP_MD_CTX_free((EVP_MD_CTX *)ctx); }

void *awslc_prov_be_md_dup(const void *ctx) {
  EVP_MD_CTX *copy = EVP_MD_CTX_new();

  if (copy == NULL || !EVP_MD_CTX_copy_ex(copy, (const EVP_MD_CTX *)ctx)) {
    EVP_MD_CTX_free(copy);
    return NULL;
  }
  return copy;
}

int awslc_prov_be_md_copy(void *dst, const void *src) {
  return EVP_MD_CTX_copy_ex((EVP_MD_CTX *)dst, (const EVP_MD_CTX *)src);
}

int awslc_prov_be_md_init(void *ctx) {
  // A NULL EVP_MD keeps the one awslc_prov_be_md_new set.
  return EVP_DigestInit_ex((EVP_MD_CTX *)ctx, NULL, NULL);
}

int awslc_prov_be_md_update(void *ctx, const void *data, size_t len) {
  return EVP_DigestUpdate((EVP_MD_CTX *)ctx, data, len);
}

int awslc_prov_be_md_final(void *ctx, unsigned char *out, size_t *out_len,
                           size_t out_size) {
  *out_len = EVP_MD_CTX_size((EVP_MD_CTX *)ctx);
  return out_size >= *out_len &&
         EVP_DigestFinal_ex((EVP_MD_CTX *)ctx, out, NULL);
}
