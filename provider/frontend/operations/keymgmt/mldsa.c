// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the ML-DSA key managers. AWS-LC validates every key when it is
// imported.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "frontend/evp_pkey.h"
#include "frontend/operations/mldsa.h"
#include "frontend/param_names.h"
#include "frontend/provider.h"

static const OSSL_PARAM awslc_prov_mldsa_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_mldsa_gen_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
    OSSL_PARAM_END};

static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_mldsa_types;
static OSSL_FUNC_keymgmt_export_fn awslc_prov_mldsa_export;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_mldsa_gettable_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_mldsa_gen_settable_params;

static const OSSL_PARAM *awslc_prov_mldsa_types(int selection) {
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0
             ? awslc_prov_mldsa_key_types
             : NULL;
}

// A private key the key lacks cannot be exported alone.
static int awslc_prov_mldsa_export(void *keydata, int selection,
                                   OSSL_CALLBACK *callback, void *cbarg) {
  const AWSLC_PROV_PKEY *key = (const AWSLC_PROV_PKEY *)keydata;

  if (key != NULL && !key->has_private &&
      (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           key->info->name);
    return 0;
  }
  return awslc_prov_pkey_export(keydata, selection, callback, cbarg);
}

static const OSSL_PARAM *awslc_prov_mldsa_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_mldsa_gettable;
}

static const OSSL_PARAM *awslc_prov_mldsa_gen_settable_params(void *genctx,
                                                              void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_mldsa_gen_settable;
}

#define AWSLC_PROV_MLDSA_KEYMGMT_TABLE(bits)                                  \
  const OSSL_DISPATCH awslc_prov_mldsa_##bits##_keymgmt_functions[] = {       \
      {OSSL_FUNC_KEYMGMT_NEW,                                                 \
       (void (*)(void))awslc_prov_mldsa_##bits##_newdata},                    \
      {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_pkey_free},         \
      {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_pkey_has},           \
      {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_pkey_match},       \
      {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_pkey_validate}, \
      {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_pkey_import},     \
      {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                        \
       (void (*)(void))awslc_prov_mldsa_types},                               \
      {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_mldsa_export},    \
      {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                        \
       (void (*)(void))awslc_prov_mldsa_types},                               \
      {OSSL_FUNC_KEYMGMT_GET_PARAMS,                                          \
       (void (*)(void))awslc_prov_pkey_signature_get_params},                 \
      {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                     \
       (void (*)(void))awslc_prov_mldsa_gettable_params},                     \
      {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_pkey_dup},           \
      {OSSL_FUNC_KEYMGMT_GEN_INIT,                                            \
       (void (*)(void))awslc_prov_mldsa_##bits##_gen_init},                   \
      {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                      \
       (void (*)(void))awslc_prov_pkey_gen_set_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                 \
       (void (*)(void))awslc_prov_mldsa_gen_settable_params},                 \
      {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,                                      \
       (void (*)(void))awslc_prov_pkey_gen_get_params},                       \
      {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,                                 \
       (void (*)(void))awslc_prov_pkey_gen_gettable_params},                  \
      {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_pkey_gen},           \
      {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,                                         \
       (void (*)(void))awslc_prov_pkey_gen_cleanup},                          \
      OSSL_DISPATCH_END}

// ML-DSA-44

static const AWSLC_PROV_PKEY_INFO awslc_prov_mldsa_44 = {
    .type = AWSLC_PROV_PKEY_MLDSA_44,
    .name = "ML-DSA-44",
    .bits = 10496,
    .security_bits = 128,
    .security_category = 2,
    .max_size = 2420,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED,
    .seed_len = 32,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_44_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_44_gen_init;

static void *awslc_prov_mldsa_44_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mldsa_44);
}

static void *awslc_prov_mldsa_44_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  (void)selection;
  return awslc_prov_pkey_gen_init(provctx, OSSL_KEYMGMT_SELECT_KEYPAIR, params,
                                  &awslc_prov_mldsa_44);
}

AWSLC_PROV_MLDSA_KEYMGMT_TABLE(44);

// ML-DSA-65

static const AWSLC_PROV_PKEY_INFO awslc_prov_mldsa_65 = {
    .type = AWSLC_PROV_PKEY_MLDSA_65,
    .name = "ML-DSA-65",
    .bits = 15616,
    .security_bits = 192,
    .security_category = 3,
    .max_size = 3309,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED,
    .seed_len = 32,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_65_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_65_gen_init;

static void *awslc_prov_mldsa_65_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mldsa_65);
}

static void *awslc_prov_mldsa_65_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  (void)selection;
  return awslc_prov_pkey_gen_init(provctx, OSSL_KEYMGMT_SELECT_KEYPAIR, params,
                                  &awslc_prov_mldsa_65);
}

AWSLC_PROV_MLDSA_KEYMGMT_TABLE(65);

// ML-DSA-87

static const AWSLC_PROV_PKEY_INFO awslc_prov_mldsa_87 = {
    .type = AWSLC_PROV_PKEY_MLDSA_87,
    .name = "ML-DSA-87",
    .bits = 20736,
    .security_bits = 256,
    .security_category = 5,
    .max_size = 4627,
    .approves_keygen = 1,
    .seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED,
    .seed_len = 32,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_mldsa_87_newdata;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_mldsa_87_gen_init;

static void *awslc_prov_mldsa_87_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_mldsa_87);
}

static void *awslc_prov_mldsa_87_gen_init(void *provctx, int selection,
                                          const OSSL_PARAM params[]) {
  (void)selection;
  return awslc_prov_pkey_gen_init(provctx, OSSL_KEYMGMT_SELECT_KEYPAIR, params,
                                  &awslc_prov_mldsa_87);
}

AWSLC_PROV_MLDSA_KEYMGMT_TABLE(87);
