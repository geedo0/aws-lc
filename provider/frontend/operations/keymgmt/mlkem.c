// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ML-KEM key managers. AWS-LC validates every key, private or
// public, when it is imported or set.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "frontend/evp_pkey.h"
#include "frontend/operations/mlkem.h"
#include "frontend/param_names.h"
#include "frontend/provider.h"

static const OSSL_PARAM awslc_prov_mlkem_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mlkem_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mlkem_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mlkem_gen_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_END};

static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_mlkem_types;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_mlkem_gettable_params;
static OSSL_FUNC_keymgmt_set_params_fn awslc_prov_mlkem_set_params;
static OSSL_FUNC_keymgmt_settable_params_fn awslc_prov_mlkem_settable_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_mlkem_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_fn awslc_prov_mlkem_gen;

static const OSSL_PARAM *awslc_prov_mlkem_types(int selection) {
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0
             ? awslc_prov_mlkem_key_types
             : NULL;
}

static const OSSL_PARAM *awslc_prov_mlkem_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_mlkem_gettable;
}

// libssl's TLS server generates an empty key from the group's parameters and
// sets the client's public key on it.
static int awslc_prov_mlkem_set_params(void *keydata,
                                       const OSSL_PARAM params[]) {
  AWSLC_PROV_PKEY *key = (AWSLC_PROV_PKEY *)keydata;
  const OSSL_PARAM *p = NULL;

  if (key == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
  if (p == NULL) {
    return 1;
  }
  if (key->pkey != NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    return 0;
  }
  return awslc_prov_pkey_set_public(key, p);
}

static const OSSL_PARAM *awslc_prov_mlkem_settable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_mlkem_settable;
}

static const OSSL_PARAM *awslc_prov_mlkem_gen_settable_params(void *genctx,
                                                              void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_mlkem_gen_settable;
}

// As in OpenSSL's default provider, a seed makes one key.
static void *awslc_prov_mlkem_gen(void *genctx, OSSL_CALLBACK *callback,
                                  void *cbarg) {
  void *key = awslc_prov_pkey_gen(genctx, callback, cbarg);

  if (genctx != NULL) {
    awslc_prov_pkey_gen_clear_seed((AWSLC_PROV_PKEY_GEN_CTX *)genctx);
  }
  return key;
}

#define AWSLC_PROV_MLKEM_KEYMGMT_TABLE(bits)                                  \
  const OSSL_DISPATCH awslc_prov_mlkem_##bits##_keymgmt_functions[] = {       \
      {OSSL_FUNC_KEYMGMT_NEW,                                                 \
       (void (*)(void))awslc_prov_mlkem_##bits##_newdata},                    \
      {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_pkey_free},         \
      {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_pkey_has},           \
      {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_pkey_match},       \
      {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_pkey_validate}, \
      {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_pkey_import},     \
      {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                        \
       (void (*)(void))awslc_prov_mlkem_types},                               \
      {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_pkey_export},     \
      {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                        \
       (void (*)(void))awslc_prov_mlkem_types},                               \
      {OSSL_FUNC_KEYMGMT_GET_PARAMS,                                          \
       (void (*)(void))awslc_prov_pkey_exchange_get_params},                  \
      {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                     \
       (void (*)(void))awslc_prov_mlkem_gettable_params},                     \
      {OSSL_FUNC_KEYMGMT_SET_PARAMS,                                          \
       (void (*)(void))awslc_prov_mlkem_set_params},                          \
      {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                     \
       (void (*)(void))awslc_prov_mlkem_settable_params},                     \
      {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_pkey_dup},           \
      {OSSL_FUNC_KEYMGMT_GEN_INIT,                                            \
       (void (*)(void))awslc_prov_mlkem_##bits##_gen_init},                   \
      {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                      \
       (void (*)(void))awslc_prov_pkey_gen_set_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                 \
       (void (*)(void))awslc_prov_mlkem_gen_settable_params},                 \
      {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,                                      \
       (void (*)(void))awslc_prov_pkey_gen_get_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,                                 \
       (void (*)(void))awslc_prov_pkey_gen_gettable_params},                  \
      {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_mlkem_gen},          \
      {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,                                         \
       (void (*)(void))awslc_prov_pkey_gen_cleanup},                          \
      OSSL_DISPATCH_END}

// ML-KEM-512

static const AWSLC_PROV_PKEY_INFO awslc_prov_mlkem_512 = {
    .type = AWSLC_PROV_PKEY_MLKEM_512,
    .name = "ML-KEM-512",
    .bits = 512,
    .security_bits = 128,
    .security_category = 1,
    .max_size = 768,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED,
    .seed_len = 64,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mlkem_512_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mlkem_512_gen_init;

static void *awslc_prov_mlkem_512_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mlkem_512);
}

static void *awslc_prov_mlkem_512_gen_init(void *provctx, int selection,
                                           const OSSL_PARAM params[]) {
  return awslc_prov_pkey_gen_init(provctx, selection, params,
                                  &awslc_prov_mlkem_512);
}

AWSLC_PROV_MLKEM_KEYMGMT_TABLE(512);

// ML-KEM-768

static const AWSLC_PROV_PKEY_INFO awslc_prov_mlkem_768 = {
    .type = AWSLC_PROV_PKEY_MLKEM_768,
    .name = "ML-KEM-768",
    .bits = 768,
    .security_bits = 192,
    .security_category = 3,
    .max_size = 1088,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED,
    .seed_len = 64,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mlkem_768_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mlkem_768_gen_init;

static void *awslc_prov_mlkem_768_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mlkem_768);
}

static void *awslc_prov_mlkem_768_gen_init(void *provctx, int selection,
                                           const OSSL_PARAM params[]) {
  return awslc_prov_pkey_gen_init(provctx, selection, params,
                                  &awslc_prov_mlkem_768);
}

AWSLC_PROV_MLKEM_KEYMGMT_TABLE(768);

// ML-KEM-1024

static const AWSLC_PROV_PKEY_INFO awslc_prov_mlkem_1024 = {
    .type = AWSLC_PROV_PKEY_MLKEM_1024,
    .name = "ML-KEM-1024",
    .bits = 1024,
    .security_bits = 256,
    .security_category = 5,
    .max_size = 1568,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED,
    .seed_len = 64,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mlkem_1024_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mlkem_1024_gen_init;

static void *awslc_prov_mlkem_1024_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mlkem_1024);
}

static void *awslc_prov_mlkem_1024_gen_init(void *provctx, int selection,
                                            const OSSL_PARAM params[]) {
  return awslc_prov_pkey_gen_init(provctx, selection, params,
                                  &awslc_prov_mlkem_1024);
}

AWSLC_PROV_MLKEM_KEYMGMT_TABLE(1024);
