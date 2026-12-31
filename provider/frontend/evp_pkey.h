// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_EVP_PKEY_H
#define AWSLC_PROVIDER_FRONTEND_EVP_PKEY_H

// Key management over boundary/evp_pkey.h, shared by its key types, and the
// contexts of the operations that use such a key. A family supplies an
// AWSLC_PROV_PKEY_INFO per type, its param tables, and the slots where
// OpenSSL's own key managers differ.

#include <stddef.h>

#include <openssl/core_dispatch.h>

#include "boundary/evp_pkey.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

#define AWSLC_PROV_PKEY_MAX_SEED_LEN 64

// One key type.
typedef struct {
  AWSLC_PROV_PKEY_TYPE type;
  // The canonical fetch name.
  const char *name;
  // What OpenSSL reports. |security_category| is NIST's, 0 for a type that has
  // none. |max_size| is the length of the operation's output.
  int bits;
  int security_bits;
  int security_category;
  int max_size;
  // Whether AWS-LC's service indicator covers key generation.
  int approves_keygen;
  // The param and length of the seed a private key expands from. NULL, which
  // OSSL_PARAM_locate never finds, for a type that has none.
  const char *seed_param;
  size_t seed_len;
} AWSLC_PROV_PKEY_INFO;

// The keydata. An operation reads it at init and takes its own reference to
// |pkey|.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_PKEY_INFO *info;
  // An AWS-LC EVP_PKEY, NULL until an import, generation, or set_params fills
  // it. set_params may replace it but never mutates it.
  void *pkey;
  int has_private;
} AWSLC_PROV_PKEY;

typedef struct {
  AWSLC_PROV_CTX *provctx;
  const AWSLC_PROV_PKEY_INFO *info;
  int selection;
  // A caller's seed. Without |has_seed| the key is random.
  unsigned char seed[AWSLC_PROV_PKEY_MAX_SEED_LEN];
  int has_seed;
  int fips_approved;
} AWSLC_PROV_PKEY_GEN_CTX;

void *awslc_prov_pkey_new(void *provctx, const AWSLC_PROV_PKEY_INFO *info);

OSSL_FUNC_keymgmt_free_fn awslc_prov_pkey_free;
OSSL_FUNC_keymgmt_has_fn awslc_prov_pkey_has;
OSSL_FUNC_keymgmt_match_fn awslc_prov_pkey_match;
OSSL_FUNC_keymgmt_validate_fn awslc_prov_pkey_validate;
OSSL_FUNC_keymgmt_import_fn awslc_prov_pkey_import;
OSSL_FUNC_keymgmt_export_fn awslc_prov_pkey_export;
OSSL_FUNC_keymgmt_dup_fn awslc_prov_pkey_dup;

// For a key an exchange or a KEM uses, which also answers encoded-pub-key, and
// for a signature key, whose empty mandatory-digest tells callers that would
// otherwise pick a digest, such as CMS and X.509, to sign without one.
OSSL_FUNC_keymgmt_get_params_fn awslc_prov_pkey_exchange_get_params;
OSSL_FUNC_keymgmt_get_params_fn awslc_prov_pkey_signature_get_params;

// Replace |key|'s key material, any private half included, with the public key
// in |p|.
int awslc_prov_pkey_set_public(AWSLC_PROV_PKEY *key, const OSSL_PARAM *p);

// Generation under |selection|: a key pair, or an empty key when it names no
// key material.
void *awslc_prov_pkey_gen_init(void *provctx, int selection,
                               const OSSL_PARAM params[],
                               const AWSLC_PROV_PKEY_INFO *info);
void awslc_prov_pkey_gen_clear_seed(AWSLC_PROV_PKEY_GEN_CTX *gctx);

// Takes the seed. Other params are ignored: libssl passes the group name.
OSSL_FUNC_keymgmt_gen_set_params_fn awslc_prov_pkey_gen_set_params;
OSSL_FUNC_keymgmt_gen_get_params_fn awslc_prov_pkey_gen_get_params;
OSSL_FUNC_keymgmt_gen_gettable_params_fn awslc_prov_pkey_gen_gettable_params;
OSSL_FUNC_keymgmt_gen_fn awslc_prov_pkey_gen;
OSSL_FUNC_keymgmt_gen_cleanup_fn awslc_prov_pkey_gen_cleanup;

// The first member of a signature, exchange, or KEM context, which may add only
// plain values.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  // The key's canonical algorithm name, or the family's before the first init.
  const char *name;
  // Of the family's whole context.
  size_t size;
  // An AWS-LC EVP_PKEY this context holds its own reference to, NULL before the
  // first init.
  void *pkey;
  // The same for an exchange's peer.
  void *peer;
} AWSLC_PROV_PKEY_CTX;

// A context of |size| bytes for the algorithm |name|, zero past the first three
// members, or NULL.
void *awslc_prov_pkey_newctx(void *provctx, const char *name, size_t size);
void awslc_prov_pkey_freectx(void *vctx);
void *awslc_prov_pkey_dupctx(void *vctx);

// Replace the reference |*held|, one of |ctx|'s two, with one to |keydata|'s
// key, and take its name. Raises when |keydata| has no key.
int awslc_prov_pkey_hold(AWSLC_PROV_PKEY_CTX *ctx, void **held,
                         const void *keydata);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_EVP_PKEY_H
