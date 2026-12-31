// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: PBKDF2.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <stdint.h>

#include "boundary.h"
#include "boundary/operations/pbkdf2.h"
#include "boundary/utils.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_PBKDF2_NAME "PBKDF2"

typedef struct {
  AWSLC_PROV_KDF_CTX base;
  uint32_t iterations;
  // OSSL_KDF_PARAM_PKCS5. Zero asks that a derivation short of SP 800-132 fail.
  int pkcs5;
} AWSLC_PROV_PBKDF2_CTX;

// OSSL_KDF_PARAM_PROPERTIES is accepted and ignored: the digests are AWS-LC's
// own, so there is nothing to fetch.
static const OSSL_PARAM awslc_prov_pbkdf2_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_uint64(OSSL_KDF_PARAM_ITER, NULL),
    OSSL_PARAM_int(OSSL_KDF_PARAM_PKCS5, NULL),
    OSSL_PARAM_END};

AWSLC_PROV_DECLARE_KDF_SLOTS(pbkdf2);
static OSSL_FUNC_kdf_reset_fn awslc_prov_pbkdf2_reset;

static void awslc_prov_pbkdf2_reset(void *vctx) {
  AWSLC_PROV_PBKDF2_CTX *ctx = (AWSLC_PROV_PBKDF2_CTX *)vctx;

  if (ctx == NULL) {
    return;
  }
  awslc_prov_kdf_reset(ctx);
  // OpenSSL's defaults.
  ctx->base.digest = awslc_prov_digest_canonical_name("SHA1");
  ctx->iterations = 2048;
  ctx->pkcs5 = 1;
}

static void *awslc_prov_pbkdf2_newctx(void *provctx) {
  void *ctx = awslc_prov_kdf_newctx(provctx, AWSLC_PROV_PBKDF2_NAME,
                                    sizeof(AWSLC_PROV_PBKDF2_CTX));

  awslc_prov_pbkdf2_reset(ctx);
  return ctx;
}

static int awslc_prov_pbkdf2_set_ctx_params(void *vctx,
                                            const OSSL_PARAM params[]) {
  AWSLC_PROV_PBKDF2_CTX *ctx = (AWSLC_PROV_PBKDF2_CTX *)vctx;
  const OSSL_PARAM *p = NULL;

  if (ctx == NULL) {
    return 0;
  }
  // AWS-LC counts iterations in 32 bits. OSSL_PARAM_get_uint32 fails on a value
  // that does not fit instead of deriving with fewer.
  p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_ITER);
  if (p != NULL && !OSSL_PARAM_get_uint32(p, &ctx->iterations)) {
    AWSLC_PROV_ERROR_RAISE(ctx->base.provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_KDF_PARAM_ITER);
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_PKCS5);
  if (p != NULL && !OSSL_PARAM_get_int(p, &ctx->pkcs5)) {
    AWSLC_PROV_ERROR_RAISE(ctx->base.provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_KDF_PARAM_PKCS5);
    return 0;
  }
  return awslc_prov_param_get_digest(
             ctx->base.provctx,
             OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST),
             &ctx->base.digest) &&
         awslc_prov_kdf_input_set_or_empty(ctx->base.provctx, params,
                                           OSSL_KDF_PARAM_PASSWORD,
                                           &ctx->base.key) &&
         awslc_prov_kdf_input_set_or_empty(
             ctx->base.provctx, params, OSSL_KDF_PARAM_SALT, &ctx->base.salt);
}

static const OSSL_PARAM *awslc_prov_pbkdf2_settable_ctx_params(void *vctx,
                                                               void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_pbkdf2_settable;
}

static int awslc_prov_pbkdf2_derive(void *vctx, unsigned char *out,
                                    size_t outlen, const OSSL_PARAM params[]) {
  AWSLC_PROV_PBKDF2_CTX *ctx = (AWSLC_PROV_PBKDF2_CTX *)vctx;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_pbkdf2_set_ctx_params(ctx, params)) {
    return 0;
  }
  if (ctx->base.key.data == NULL || ctx->base.salt.data == NULL) {
    AWSLC_PROV_ERROR_RAISE(ctx->base.provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->base.key.data == NULL ? OSSL_KDF_PARAM_PASSWORD
                                                      : OSSL_KDF_PARAM_SALT);
    return 0;
  }

  ctx->base.fips_approved = awslc_prov_ctx_is_fips(ctx->base.provctx);
  awslc_prov_call_begin(&call, ctx->base.provctx);
  ok = awslc_prov_be_pbkdf2(ctx->base.digest, ctx->base.key.data,
                            ctx->base.key.len, ctx->base.salt.data,
                            ctx->base.salt.len, ctx->iterations, out, outlen);
  ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, AWSLC_PROV_PBKDF2_NAME,
      AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION, &ctx->base.fips_approved);
  // AWS-LC reports its SP 800-132 checks only through its approval, so without
  // FIPS nothing passes them. It does not check the output length.
  if (ok && ctx->pkcs5 == 0 && !ctx->base.fips_approved) {
    AWSLC_PROV_ERROR_RAISE(ctx->base.provctx, AWSLC_PROV_R_UNAPPROVED_OPERATION,
                           OSSL_KDF_PARAM_PKCS5);
    ok = 0;
  }
  if (!ok) {
    awslc_prov_cleanse(out, outlen);
  }
  return ok;
}

AWSLC_PROV_KDF_DISPATCH_TABLE(pbkdf2, pbkdf2, kdf);
