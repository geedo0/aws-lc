// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/mem.h>

#include "backend/utils.h"
#include "boundary/operations/ec.h"

static EVP_PKEY *awslc_prov_ecdh_pkey_new(void *ec) {
  EVP_PKEY *pkey = EVP_PKEY_new();

  if (pkey != NULL && !EVP_PKEY_set1_EC_KEY(pkey, (EC_KEY *)ec)) {
    EVP_PKEY_free(pkey);
    return NULL;
  }
  return pkey;
}

void *awslc_prov_be_ecdh_new(void *ec) {
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *ctx = NULL;

  if (ec == NULL || (pkey = awslc_prov_ecdh_pkey_new(ec)) == NULL) {
    return NULL;
  }
  ctx = EVP_PKEY_CTX_new(pkey, NULL);
  EVP_PKEY_free(pkey);
  if (ctx != NULL && !EVP_PKEY_derive_init(ctx)) {
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

void *awslc_prov_be_ecdh_dup(void *ecdh) {
  return ecdh == NULL ? NULL : EVP_PKEY_CTX_dup((EVP_PKEY_CTX *)ecdh);
}

void awslc_prov_be_ecdh_free(void *ecdh) {
  EVP_PKEY_CTX_free((EVP_PKEY_CTX *)ecdh);
}

int awslc_prov_be_ecdh_set_peer(void *ecdh, void *ec) {
  EVP_PKEY *peer = NULL;
  int ok = 0;

  if (ecdh == NULL || ec == NULL) {
    return 0;
  }
  peer = awslc_prov_ecdh_pkey_new(ec);
  ok = peer != NULL && EVP_PKEY_derive_set_peer((EVP_PKEY_CTX *)ecdh, peer);
  EVP_PKEY_free(peer);
  return ok;
}

int awslc_prov_be_ecdh_derive(void *ecdh, unsigned char *out, size_t *out_len) {
  return ecdh != NULL && EVP_PKEY_derive((EVP_PKEY_CTX *)ecdh, out, out_len);
}

int awslc_prov_be_ecdh_derive_x963(void *ecdh, const char *digest,
                                   const unsigned char *info, size_t info_len,
                                   unsigned char *out, size_t out_len) {
  const EVP_MD *md = awslc_prov_digest_md(digest);
  unsigned char shared[AWSLC_PROV_EC_MAX_SCALAR_LEN];
  size_t shared_len = sizeof(shared);
  const int ok = md != NULL &&
                 awslc_prov_be_ecdh_derive(ecdh, shared, &shared_len) &&
                 X963KDF(out, out_len, md, shared, shared_len, info, info_len);

  OPENSSL_cleanse(shared, sizeof(shared));
  return ok;
}
