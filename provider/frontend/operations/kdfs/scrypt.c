// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: scrypt.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <stdint.h>

#include "boundary.h"
#include "boundary/operations/scrypt.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"

#define AWSLC_PROV_SCRYPT_NAME "SCRYPT"

typedef struct {
  AWSLC_PROV_KDF_CTX base;
  uint64_t n;
  uint64_t r;
  uint64_t p;
  uint64_t max_mem;
} AWSLC_PROV_SCRYPT_CTX;

// OSSL_KDF_PARAM_PROPERTIES is accepted and ignored: the digest is AWS-LC's
// own, so there is nothing to fetch.
static const OSSL_PARAM awslc_prov_scrypt_settable[] = {
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_uint64(OSSL_KDF_PARAM_SCRYPT_N, NULL),
    OSSL_PARAM_uint32(OSSL_KDF_PARAM_SCRYPT_R, NULL),
    OSSL_PARAM_uint32(OSSL_KDF_PARAM_SCRYPT_P, NULL),
    OSSL_PARAM_uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, NULL),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END};

AWSLC_PROV_DECLARE_KDF_SLOTS(scrypt);
static OSSL_FUNC_kdf_reset_fn awslc_prov_scrypt_reset;

static void awslc_prov_scrypt_reset(void *vctx) {
  AWSLC_PROV_SCRYPT_CTX *ctx = (AWSLC_PROV_SCRYPT_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_kdf_reset(ctx);
  // OpenSSL's defaults. |max_mem| fits the default |n|, |r|, and |p|, which
  // AWS-LC's own limit does not.
  ctx->n = 1 << 20;
  ctx->r = 8;
  ctx->p = 1;
  ctx->max_mem = 1025 * 1024 * 1024;
  // AWS-LC has scrypt outside its FIPS module, so no derive can be approved.
  ctx->base.fips_approved = 0;
}

static void *awslc_prov_scrypt_newctx(void *provctx) {
  void *ctx = awslc_prov_kdf_newctx(provctx, AWSLC_PROV_SCRYPT_NAME,
                                    sizeof(AWSLC_PROV_SCRYPT_CTX));

  awslc_prov_scrypt_reset(ctx);
  return ctx;
}

static int awslc_prov_scrypt_get_uint64(const AWSLC_PROV_CTX *provctx,
                                        const OSSL_PARAM params[],
                                        const char *key, uint64_t *value) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  if (p != NULL && !OSSL_PARAM_get_uint64(p, value)) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  return 1;
}

static int awslc_prov_scrypt_set_ctx_params(void *vctx,
                                            const OSSL_PARAM params[]) {
  AWSLC_PROV_SCRYPT_CTX *ctx = (AWSLC_PROV_SCRYPT_CTX *)vctx;

  return ctx != NULL &&
         awslc_prov_scrypt_get_uint64(ctx->base.provctx, params,
                                      OSSL_KDF_PARAM_SCRYPT_N, &ctx->n) &&
         awslc_prov_scrypt_get_uint64(ctx->base.provctx, params,
                                      OSSL_KDF_PARAM_SCRYPT_R, &ctx->r) &&
         awslc_prov_scrypt_get_uint64(ctx->base.provctx, params,
                                      OSSL_KDF_PARAM_SCRYPT_P, &ctx->p) &&
         awslc_prov_scrypt_get_uint64(ctx->base.provctx, params,
                                      OSSL_KDF_PARAM_SCRYPT_MAXMEM,
                                      &ctx->max_mem) &&
         awslc_prov_kdf_input_set_or_empty(ctx->base.provctx, params,
                                           OSSL_KDF_PARAM_PASSWORD,
                                           &ctx->base.key) &&
         awslc_prov_kdf_input_set_or_empty(
             ctx->base.provctx, params, OSSL_KDF_PARAM_SALT, &ctx->base.salt);
}

static const OSSL_PARAM *awslc_prov_scrypt_settable_ctx_params(void *vctx,
                                                               void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_scrypt_settable;
}

static int awslc_prov_scrypt_derive(void *vctx, unsigned char *out,
                                    size_t outlen, const OSSL_PARAM params[]) {
  AWSLC_PROV_SCRYPT_CTX *ctx = (AWSLC_PROV_SCRYPT_CTX *)vctx;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_scrypt_set_ctx_params(ctx, params)) {
    return 0;
  }
  if (ctx->base.key.data == NULL || ctx->base.salt.data == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->base.provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->base.key.data == NULL ? OSSL_KDF_PARAM_PASSWORD
                                                      : OSSL_KDF_PARAM_SALT);
    return 0;
  }

  awslc_prov_call_begin(&call, ctx->base.provctx);
  ok = awslc_prov_be_scrypt(ctx->base.key.data, ctx->base.key.len,
                            ctx->base.salt.data, ctx->base.salt.len, ctx->n,
                            ctx->r, ctx->p, ctx->max_mem, out, outlen);
  // OpenSSL passes a NULL |out| to check N, r, and p before it stores them.
  // That derives nothing, so there is no operation to report.
  if (out == NULL) {
    return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_SCRYPT_NAME);
  }
  ok = AWSLC_PROV_CALL_END_UNAPPROVED(&call, ok, AWSLC_PROV_SCRYPT_NAME,
                                      AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION,
                                      &ctx->base.fips_approved);
  if (!ok) {
    awslc_prov_cleanse(out, outlen);
  }
  return ok;
}

AWSLC_PROV_KDF_DISPATCH_TABLE(scrypt, scrypt, kdf);
