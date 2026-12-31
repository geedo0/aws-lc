// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the X25519 and Ed25519 key managers. AWS-LC derives every key
// pair's public key, so a pair is consistent once built.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <strings.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "frontend/evp_pkey.h"
#include "frontend/operations/ecx.h"
#include "frontend/param_names.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

static const OSSL_PARAM awslc_prov_ecx_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_x25519_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ed25519_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_x25519_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_x25519_gen_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ed25519_gen_settable[] = {OSSL_PARAM_END};

static const AWSLC_PROV_PKEY_INFO awslc_prov_x25519 = {
    .type = AWSLC_PROV_PKEY_X25519,
    .name = AWSLC_PROV_X25519_NAME,
    .bits = 253,
    .security_bits = 128,
    .max_size = 32,
};

static const AWSLC_PROV_PKEY_INFO awslc_prov_ed25519 = {
    .type = AWSLC_PROV_PKEY_ED25519,
    .name = AWSLC_PROV_ED25519_NAME,
    .bits = 256,
    .security_bits = 128,
    .max_size = AWSLC_PROV_ED25519_SIG_LEN,
    .approves_keygen = 1,
};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_x25519_newdata;
static OSSL_FUNC_keymgmt_new_fn awslc_prov_ed25519_newdata;
static OSSL_FUNC_keymgmt_match_fn awslc_prov_ecx_match;
static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_ecx_types;
static OSSL_FUNC_keymgmt_export_fn awslc_prov_ecx_export;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_x25519_gettable_params;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_ed25519_gettable_params;
static OSSL_FUNC_keymgmt_set_params_fn awslc_prov_x25519_set_params;
static OSSL_FUNC_keymgmt_settable_params_fn awslc_prov_x25519_settable_params;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_x25519_gen_init;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_ed25519_gen_init;
static OSSL_FUNC_keymgmt_gen_set_params_fn awslc_prov_ecx_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_x25519_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_ed25519_gen_settable_params;

static void *awslc_prov_x25519_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_x25519);
}

static void *awslc_prov_ed25519_newdata(void *provctx) {
  return awslc_prov_pkey_new(provctx, &awslc_prov_ed25519);
}

// An empty key matches nothing, not even another empty key.
static int awslc_prov_ecx_match(const void *keydata1, const void *keydata2,
                                int selection) {
  const AWSLC_PROV_PKEY *key1 = (const AWSLC_PROV_PKEY *)keydata1;

  if (key1 != NULL && key1->pkey == NULL &&
      (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
    return 0;
  }
  return awslc_prov_pkey_match(keydata1, keydata2, selection);
}

static const OSSL_PARAM *awslc_prov_ecx_types(int selection) {
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0
             ? awslc_prov_ecx_key_types
             : NULL;
}

// The public key accompanies any selection of key material.
static int awslc_prov_ecx_export(void *keydata, int selection,
                                 OSSL_CALLBACK *callback, void *cbarg) {
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
    selection |= OSSL_KEYMGMT_SELECT_PUBLIC_KEY;
  }
  return awslc_prov_pkey_export(keydata, selection, callback, cbarg);
}

static const OSSL_PARAM *awslc_prov_x25519_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_x25519_gettable;
}

static const OSSL_PARAM *awslc_prov_ed25519_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_ed25519_gettable;
}

// libssl generates an empty key from the group's parameters and sets the peer's
// public key on it.
static int awslc_prov_x25519_set_params(void *keydata,
                                        const OSSL_PARAM params[]) {
  AWSLC_PROV_PKEY *key = (AWSLC_PROV_PKEY *)keydata;
  const OSSL_PARAM *p =
      OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);

  return key != NULL && (p == NULL || awslc_prov_pkey_set_public(key, p));
}

static const OSSL_PARAM *awslc_prov_x25519_settable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_x25519_settable;
}

// libssl names the group an X25519 key is for, which can only be its own.
static int awslc_prov_ecx_gen_set_params(void *genctx,
                                         const OSSL_PARAM params[]) {
  AWSLC_PROV_PKEY_GEN_CTX *gctx = (AWSLC_PROV_PKEY_GEN_CTX *)genctx;
  const OSSL_PARAM *p = NULL;
  char group[64];

  if (gctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
  if (p != NULL &&
      (!awslc_prov_param_get_utf8_string(p, group, sizeof(group)) ||
       gctx->info->type != AWSLC_PROV_PKEY_X25519 ||
       strcasecmp(group, AWSLC_PROV_X25519_NAME) != 0)) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_GROUP_NAME);
    return 0;
  }
  // Refused, not ignored: AWS-LC has no RFC 9180 DeriveKeyPair, and a random
  // key in its place would be the wrong key.
  if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_DHKEM_IKM) != NULL) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_DHKEM_IKM);
    return 0;
  }
  return 1;
}

static void *awslc_prov_ecx_gen_init(void *provctx, int selection,
                                     const OSSL_PARAM params[],
                                     const AWSLC_PROV_PKEY_INFO *info) {
  void *gctx = awslc_prov_pkey_gen_init(provctx, selection, params, info);

  if (gctx != NULL && !awslc_prov_ecx_gen_set_params(gctx, params)) {
    awslc_prov_pkey_gen_cleanup(gctx);
    return NULL;
  }
  return gctx;
}

static void *awslc_prov_x25519_gen_init(void *provctx, int selection,
                                        const OSSL_PARAM params[]) {
  return awslc_prov_ecx_gen_init(provctx, selection, params,
                                 &awslc_prov_x25519);
}

static void *awslc_prov_ed25519_gen_init(void *provctx, int selection,
                                         const OSSL_PARAM params[]) {
  return awslc_prov_ecx_gen_init(provctx, selection, params,
                                 &awslc_prov_ed25519);
}

static const OSSL_PARAM *awslc_prov_x25519_gen_settable_params(void *genctx,
                                                               void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_x25519_gen_settable;
}

static const OSSL_PARAM *awslc_prov_ed25519_gen_settable_params(void *genctx,
                                                                void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_ed25519_gen_settable;
}

const OSSL_DISPATCH awslc_prov_x25519_keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))awslc_prov_x25519_newdata},
    {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_pkey_free},
    {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_pkey_has},
    {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_ecx_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_pkey_validate},
    {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_pkey_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_ecx_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS,
     (void (*)(void))awslc_prov_pkey_exchange_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_gettable_params},
    {OSSL_FUNC_KEYMGMT_SET_PARAMS,
     (void (*)(void))awslc_prov_x25519_set_params},
    {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_settable_params},
    {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_pkey_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))awslc_prov_x25519_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_set_params},
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_gen_settable_params},
    {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,
     (void (*)(void))awslc_prov_pkey_gen_get_params},
    {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_pkey_gen_gettable_params},
    {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_pkey_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,
     (void (*)(void))awslc_prov_pkey_gen_cleanup},
    OSSL_DISPATCH_END};

const OSSL_DISPATCH awslc_prov_ed25519_keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))awslc_prov_ed25519_newdata},
    {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_pkey_free},
    {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_pkey_has},
    {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_ecx_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_pkey_validate},
    {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_pkey_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_ecx_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS,
     (void (*)(void))awslc_prov_pkey_signature_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ed25519_gettable_params},
    {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_pkey_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))awslc_prov_ed25519_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_set_params},
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ed25519_gen_settable_params},
    {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,
     (void (*)(void))awslc_prov_pkey_gen_get_params},
    {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_pkey_gen_gettable_params},
    {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_pkey_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP,
     (void (*)(void))awslc_prov_pkey_gen_cleanup},
    OSSL_DISPATCH_END};
