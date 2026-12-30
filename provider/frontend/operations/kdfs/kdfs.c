// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the inputs a KDF context holds between set_ctx_params and derive,
// and the params KDFs answer alike.

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <stdint.h>
#include <string.h>

#include "boundary.h"
#include "frontend/operations/kdfs/kdfs.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

void *awslc_prov_kdf_zalloc(const AWSLC_PROV_CTX *provctx, size_t size,
                            const char *name) {
  void *ctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  ctx = awslc_prov_zalloc(size);
  return AWSLC_PROV_CALL_END(&call, ctx != NULL, name) ? ctx : NULL;
}

void awslc_prov_kdf_input_clear(AWSLC_PROV_KDF_INPUT *input) {
  awslc_prov_clear_free(input->data, input->len);
  input->data = NULL;
  input->len = 0;
}

// Appends |len| bytes at |data| to |input|, setting it when it was unset.
static int awslc_prov_kdf_input_extend(const AWSLC_PROV_CTX *provctx,
                                       AWSLC_PROV_KDF_INPUT *input,
                                       const void *data, size_t len,
                                       const char *key) {
  const size_t total = input->len + len;
  unsigned char *joined = NULL;
  AWSLC_PROV_CALL call;

  if ((data == NULL && len != 0) || total < len) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  if (input->data != NULL && len == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, provctx);
  joined = awslc_prov_zalloc(total == 0 ? 1 : total);
  if (!AWSLC_PROV_CALL_END(&call, joined != NULL, key)) {
    return 0;
  }
  if (input->len != 0) {
    memcpy(joined, input->data, input->len);
  }
  if (len != 0) {
    memcpy(joined + input->len, data, len);
  }
  awslc_prov_kdf_input_clear(input);
  input->data = joined;
  input->len = total;
  return 1;
}

static int awslc_prov_kdf_input_extend_param(const AWSLC_PROV_CTX *provctx,
                                             AWSLC_PROV_KDF_INPUT *input,
                                             const OSSL_PARAM *p) {
  // OSSL_PARAM_get_octet_string_ptr also takes an OSSL_PARAM_OCTET_PTR, and
  // crashes on one with NULL data.
  if (p->data_type != OSSL_PARAM_OCTET_STRING) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
    return 0;
  }
  return awslc_prov_kdf_input_extend(provctx, input, p->data, p->data_size,
                                     p->key);
}

int awslc_prov_kdf_input_dup(const AWSLC_PROV_CTX *provctx,
                             AWSLC_PROV_KDF_INPUT *dst,
                             const AWSLC_PROV_KDF_INPUT *src) {
  return src->data == NULL ||
         awslc_prov_kdf_input_extend(provctx, dst, src->data, src->len, NULL);
}

int awslc_prov_kdf_input_set_or_empty(const AWSLC_PROV_CTX *provctx,
                                      const OSSL_PARAM params[],
                                      const char *key,
                                      AWSLC_PROV_KDF_INPUT *input) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  if (p == NULL) {
    return 1;
  }
  awslc_prov_kdf_input_clear(input);
  return awslc_prov_kdf_input_extend_param(provctx, input, p);
}

int awslc_prov_kdf_input_set(const AWSLC_PROV_CTX *provctx,
                             const OSSL_PARAM params[], const char *key,
                             AWSLC_PROV_KDF_INPUT *input) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  // OpenSSL reads NULL data as a missing value, even at zero length.
  if (p != NULL && p->data == NULL) {
    awslc_prov_kdf_input_clear(input);
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  return awslc_prov_kdf_input_set_or_empty(provctx, params, key, input);
}

int awslc_prov_kdf_input_append(const AWSLC_PROV_CTX *provctx,
                                const OSSL_PARAM params[], const char *key,
                                AWSLC_PROV_KDF_INPUT *input) {
  for (const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key); p != NULL;
       p = OSSL_PARAM_locate_const(p + 1, key)) {
    if (!awslc_prov_kdf_input_extend_param(provctx, input, p)) {
      return 0;
    }
  }
  return 1;
}

const OSSL_PARAM awslc_prov_kdf_unbounded_gettable[] = {
    OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
    OSSL_PARAM_int(OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

int awslc_prov_kdf_get_unbounded_params(const AWSLC_PROV_CTX *provctx,
                                        OSSL_PARAM params[],
                                        int fips_approved) {
  return awslc_prov_param_set_size_t(provctx, params, OSSL_KDF_PARAM_SIZE,
                                     SIZE_MAX) &&
         awslc_prov_param_set_int(provctx, params,
                                  OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR,
                                  fips_approved);
}
