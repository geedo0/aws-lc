// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_KDFS_KDFS_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_KDFS_KDFS_H

// The frontend contract for the KDF operation. OpenSSL sets a KDF's inputs one
// call at a time, in any order, and AWS-LC takes them all in one. A context
// therefore only holds inputs, and derive makes the single AWS-LC call.

#include <stddef.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>

#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// A copy of one octet string input. |data| is NULL until the input is set and
// non-NULL from then on, even when |len| is zero.
typedef struct {
  unsigned char *data;
  size_t len;
} AWSLC_PROV_KDF_INPUT;

// A zeroed context of |size| bytes for the KDF |name|, or NULL.
void *awslc_prov_kdf_zalloc(const AWSLC_PROV_CTX *provctx, size_t size,
                            const char *name);

// Wipes |input| and returns it to unset.
void awslc_prov_kdf_input_clear(AWSLC_PROV_KDF_INPUT *input);

// Copies |src| into the unset |dst|.
int awslc_prov_kdf_input_dup(const AWSLC_PROV_CTX *provctx,
                             AWSLC_PROV_KDF_INPUT *dst,
                             const AWSLC_PROV_KDF_INPUT *src);

// Replaces |input| with the first |key| in |params|. Succeeds and keeps
// |input| when there is none. A failure raises naming |key| and leaves |input|
// unset.
int awslc_prov_kdf_input_set(const AWSLC_PROV_CTX *provctx,
                             const OSSL_PARAM params[], const char *key,
                             AWSLC_PROV_KDF_INPUT *input);

// As awslc_prov_kdf_input_set, but NULL data of zero length is an empty input.
// OpenSSL's PBKDF2 and scrypt take it so.
int awslc_prov_kdf_input_set_or_empty(const AWSLC_PROV_CTX *provctx,
                                      const OSSL_PARAM params[],
                                      const char *key,
                                      AWSLC_PROV_KDF_INPUT *input);

// Appends every |key| in |params| to |input|, in order. Unlike set, this takes
// NULL data of zero length as empty.
int awslc_prov_kdf_input_append(const AWSLC_PROV_CTX *provctx,
                                const OSSL_PARAM params[], const char *key,
                                AWSLC_PROV_KDF_INPUT *input);

// The gettable params, and the answers, of a KDF whose output has no fixed
// length: |size| is SIZE_MAX.
extern const OSSL_PARAM awslc_prov_kdf_unbounded_gettable[];
int awslc_prov_kdf_get_unbounded_params(const AWSLC_PROV_CTX *provctx,
                                        OSSL_PARAM params[], int fips_approved);

// Declare one KDF's slots at the exact types OpenSSL calls.
#define AWSLC_PROV_DECLARE_KDF_SLOTS(algorithm)                     \
  static OSSL_FUNC_kdf_newctx_fn awslc_prov_##algorithm##_newctx;   \
  static OSSL_FUNC_kdf_dupctx_fn awslc_prov_##algorithm##_dupctx;   \
  static OSSL_FUNC_kdf_freectx_fn awslc_prov_##algorithm##_freectx; \
  static OSSL_FUNC_kdf_reset_fn awslc_prov_##algorithm##_reset;     \
  static OSSL_FUNC_kdf_derive_fn awslc_prov_##algorithm##_derive;   \
  static OSSL_FUNC_kdf_get_ctx_params_fn                            \
      awslc_prov_##algorithm##_get_ctx_params;                      \
  static OSSL_FUNC_kdf_gettable_ctx_params_fn                       \
      awslc_prov_##algorithm##_gettable_ctx_params;                 \
  static OSSL_FUNC_kdf_set_ctx_params_fn                            \
      awslc_prov_##algorithm##_set_ctx_params;                      \
  static OSSL_FUNC_kdf_settable_ctx_params_fn                       \
      awslc_prov_##algorithm##_settable_ctx_params

// Emit the table only after the ordinary C slot bodies above it are defined.
#define AWSLC_PROV_KDF_DISPATCH_TABLE(algorithm)                               \
  const OSSL_DISPATCH awslc_prov_##algorithm##_functions[] = {                 \
      {OSSL_FUNC_KDF_NEWCTX, (void (*)(void))awslc_prov_##algorithm##_newctx}, \
      {OSSL_FUNC_KDF_DUPCTX, (void (*)(void))awslc_prov_##algorithm##_dupctx}, \
      {OSSL_FUNC_KDF_FREECTX,                                                  \
       (void (*)(void))awslc_prov_##algorithm##_freectx},                      \
      {OSSL_FUNC_KDF_RESET, (void (*)(void))awslc_prov_##algorithm##_reset},   \
      {OSSL_FUNC_KDF_DERIVE, (void (*)(void))awslc_prov_##algorithm##_derive}, \
      {OSSL_FUNC_KDF_GET_CTX_PARAMS,                                           \
       (void (*)(void))awslc_prov_##algorithm##_get_ctx_params},               \
      {OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS,                                      \
       (void (*)(void))awslc_prov_##algorithm##_gettable_ctx_params},          \
      {OSSL_FUNC_KDF_SET_CTX_PARAMS,                                           \
       (void (*)(void))awslc_prov_##algorithm##_set_ctx_params},               \
      {OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,                                      \
       (void (*)(void))awslc_prov_##algorithm##_settable_ctx_params},          \
      OSSL_DISPATCH_END}

#define AWSLC_PROV_DECLARE_KDF_TABLE(algorithm) \
  extern const OSSL_DISPATCH awslc_prov_##algorithm##_functions[]

// frontend/operations/kdfs/hkdf.c
AWSLC_PROV_DECLARE_KDF_TABLE(hkdf);
AWSLC_PROV_DECLARE_KDF_TABLE(tls13_kdf);

// frontend/operations/kdfs/pbkdf2.c
AWSLC_PROV_DECLARE_KDF_TABLE(pbkdf2);

// frontend/operations/kdfs/scrypt.c
AWSLC_PROV_DECLARE_KDF_TABLE(scrypt);

// frontend/operations/kdfs/tls1_prf.c
AWSLC_PROV_DECLARE_KDF_TABLE(tls1_prf);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_KDFS_KDFS_H
