// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the TLS 1.0 through 1.2 PRF.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/operations/tls1_prf.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_TLS1_PRF_NAME "TLS1-PRF"

// OSSL_KDF_PARAM_PROPERTIES is accepted and ignored: the digests are AWS-LC's
// own, so there is nothing to fetch.
static const OSSL_PARAM awslc_prov_tls1_prf_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SECRET, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0), OSSL_PARAM_END};

AWSLC_PROV_DECLARE_KDF_SLOTS(tls1_prf);

static void *awslc_prov_tls1_prf_newctx(void *provctx) {
  return awslc_prov_kdf_newctx(provctx, AWSLC_PROV_TLS1_PRF_NAME,
                               sizeof(AWSLC_PROV_KDF_CTX));
}

static int awslc_prov_tls1_prf_set_ctx_params(void *vctx,
                                              const OSSL_PARAM params[]) {
  AWSLC_PROV_KDF_CTX *ctx = (AWSLC_PROV_KDF_CTX *)vctx;

  // Seeds append until reset, across calls too: OpenSSL's
  // EVP_PKEY_CTX_add1_tls1_prf_seed sets one per call.
  return ctx != NULL &&
         awslc_prov_param_get_digest(
             ctx->provctx,
             OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST),
             &ctx->digest) &&
         awslc_prov_kdf_input_set(ctx->provctx, params, OSSL_KDF_PARAM_SECRET,
                                  &ctx->key) &&
         awslc_prov_kdf_input_append(ctx->provctx, params, OSSL_KDF_PARAM_SEED,
                                     &ctx->info);
}

static const OSSL_PARAM *awslc_prov_tls1_prf_settable_ctx_params(
    void *vctx, void *provctx) {
  (void)vctx;
  (void)provctx;
  return awslc_prov_tls1_prf_settable;
}

static int awslc_prov_tls1_prf_derive(void *vctx, unsigned char *out,
                                      size_t outlen,
                                      const OSSL_PARAM params[]) {
  AWSLC_PROV_KDF_CTX *ctx = (AWSLC_PROV_KDF_CTX *)vctx;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_tls1_prf_set_ctx_params(ctx, params)) {
    return 0;
  }
  // Empty seeds add nothing, so a seed of no bytes is a missing one.
  if (ctx->digest == NULL || ctx->key.data == NULL || ctx->info.len == 0) {
    AWSLC_PROV_ERROR_RAISE(ctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           ctx->digest == NULL     ? OSSL_KDF_PARAM_DIGEST
                           : ctx->key.data == NULL ? OSSL_KDF_PARAM_SECRET
                                                   : OSSL_KDF_PARAM_SEED);
    return 0;
  }

  ctx->fips_approved = awslc_prov_ctx_is_fips(ctx->provctx);
  awslc_prov_call_begin(&call, ctx->provctx);
  ok = awslc_prov_be_tls1_prf(ctx->digest, ctx->key.data, ctx->key.len,
                              ctx->info.data, ctx->info.len, out, outlen);
  ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
      &call, ok, AWSLC_PROV_TLS1_PRF_NAME,
      AWSLC_PROV_DERIVE_OPERATION_DESCRIPTION, &ctx->fips_approved);
  if (!ok) {
    awslc_prov_cleanse(out, outlen);
  }
  return ok;
}

AWSLC_PROV_KDF_DISPATCH_TABLE(tls1_prf, kdf, kdf);
