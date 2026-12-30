// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the X25519 and Ed25519 key managers' dispatch slots. AWS-LC
// derives every key pair's public key, so a pair is consistent once built.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <strings.h>

#include "boundary.h"
#include "boundary/evp_pkey.h"
#include "boundary/operations/ecx.h"
#include "boundary/utils.h"
#include "frontend/operations/ecx.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

// What OpenSSL reports for each key type. |max_size| is the length of the
// operation's output.
static const struct {
  const char *name;
  int bits;
  int security_bits;
  int max_size;
} awslc_prov_ecx_key_info[AWSLC_PROV_ECX_TYPE_COUNT] = {
    [AWSLC_PROV_ECX_X25519] = {AWSLC_PROV_X25519_NAME, 253, 128,
                               AWSLC_PROV_ECX_KEY_LEN},
    [AWSLC_PROV_ECX_ED25519] = {AWSLC_PROV_ED25519_NAME, 256, 128,
                                AWSLC_PROV_ED25519_SIG_LEN},
};

typedef struct {
  AWSLC_PROV_CTX *provctx;
  AWSLC_PROV_ECX_TYPE type;
  int selection;
  int fips_approved;
} AWSLC_PROV_ECX_GEN_CTX;

static const OSSL_PARAM awslc_prov_ecx_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_x25519_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ed25519_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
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

static const OSSL_PARAM awslc_prov_ecx_gen_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_x25519_newdata;
static OSSL_FUNC_keymgmt_new_fn awslc_prov_ed25519_newdata;
static OSSL_FUNC_keymgmt_free_fn awslc_prov_ecx_freedata;
static OSSL_FUNC_keymgmt_has_fn awslc_prov_ecx_has;
static OSSL_FUNC_keymgmt_match_fn awslc_prov_ecx_match;
static OSSL_FUNC_keymgmt_validate_fn awslc_prov_ecx_validate;
static OSSL_FUNC_keymgmt_import_fn awslc_prov_ecx_import;
static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_ecx_types;
static OSSL_FUNC_keymgmt_export_fn awslc_prov_ecx_export;
static OSSL_FUNC_keymgmt_get_params_fn awslc_prov_ecx_get_params;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_x25519_gettable_params;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_ed25519_gettable_params;
static OSSL_FUNC_keymgmt_set_params_fn awslc_prov_x25519_set_params;
static OSSL_FUNC_keymgmt_settable_params_fn awslc_prov_x25519_settable_params;
static OSSL_FUNC_keymgmt_dup_fn awslc_prov_ecx_dup;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_x25519_gen_init;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_ed25519_gen_init;
static OSSL_FUNC_keymgmt_gen_set_params_fn awslc_prov_ecx_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_x25519_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_ed25519_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_get_params_fn awslc_prov_ecx_gen_get_params;
static OSSL_FUNC_keymgmt_gen_gettable_params_fn
    awslc_prov_ecx_gen_gettable_params;
static OSSL_FUNC_keymgmt_gen_fn awslc_prov_ecx_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn awslc_prov_ecx_gen_cleanup;

static const char *awslc_prov_ecx_name(AWSLC_PROV_ECX_TYPE type) {
  return awslc_prov_ecx_key_info[type].name;
}

static AWSLC_PROV_ECX_KEY *awslc_prov_ecx_key_new(AWSLC_PROV_CTX *provctx,
                                                  AWSLC_PROV_ECX_TYPE type) {
  AWSLC_PROV_ECX_KEY *key = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, provctx);
  key = awslc_prov_zalloc(sizeof(*key));
  if (!AWSLC_PROV_CALL_END(&call, key != NULL, awslc_prov_ecx_name(type))) {
    return NULL;
  }
  key->provctx = provctx;
  key->type = type;
  return key;
}

static void *awslc_prov_x25519_newdata(void *provctx) {
  return awslc_prov_ecx_key_new((AWSLC_PROV_CTX *)provctx,
                                AWSLC_PROV_ECX_X25519);
}

static void *awslc_prov_ed25519_newdata(void *provctx) {
  return awslc_prov_ecx_key_new((AWSLC_PROV_CTX *)provctx,
                                AWSLC_PROV_ECX_ED25519);
}

static void awslc_prov_ecx_freedata(void *keydata) {
  AWSLC_PROV_ECX_KEY *key = (AWSLC_PROV_ECX_KEY *)keydata;

  if (key == NULL) {
    return;
  }
  awslc_prov_be_pkey_free(key->pkey);
  awslc_prov_clear_free(key, sizeof(*key));
}

static int awslc_prov_ecx_has(const void *keydata, int selection) {
  const AWSLC_PROV_ECX_KEY *key = (const AWSLC_PROV_ECX_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  switch (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
    case 0:
      return 1;
    case OSSL_KEYMGMT_SELECT_PUBLIC_KEY:
      return key->pkey != NULL;
    default:
      return key->has_private;
  }
}

static int awslc_prov_ecx_match(const void *keydata1, const void *keydata2,
                                int selection) {
  const AWSLC_PROV_ECX_KEY *key1 = (const AWSLC_PROV_ECX_KEY *)keydata1;
  const AWSLC_PROV_ECX_KEY *key2 = (const AWSLC_PROV_ECX_KEY *)keydata2;
  AWSLC_PROV_CALL call;

  if (key1 == NULL || key2 == NULL) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return 1;
  }
  // An empty key matches nothing.
  awslc_prov_call_begin(&call, key1->provctx);
  const int equal = awslc_prov_be_pkey_public_equal(key1->pkey, key2->pkey);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return equal;
}

static int awslc_prov_ecx_validate(const void *keydata, int selection,
                                   int checktype) {
  const AWSLC_PROV_ECX_KEY *key = (const AWSLC_PROV_ECX_KEY *)keydata;

  (void)checktype;
  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_ecx_has(key, selection)) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_ecx_name(key->type));
    return 0;
  }
  return 1;
}

// Read the raw key param |name| from |params| as a pointer into it, leaving
// |*data| NULL only when it is absent. A present param without data is refused:
// AWS-LC reads as many bytes as the length claims. The type is checked rather
// than left to OSSL_PARAM_get_octet_string_ptr, which also takes an
// OSSL_PARAM_OCTET_PTR and dereferences its NULL data.
static int awslc_prov_ecx_param_get_key(const AWSLC_PROV_CTX *provctx,
                                        const OSSL_PARAM params[],
                                        const char *name,
                                        const unsigned char **data,
                                        size_t *len) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, name);

  *data = NULL;
  if (p == NULL) {
    return 1;
  }
  if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data == NULL) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, name);
    return 0;
  }
  *data = (const unsigned char *)p->data;
  *len = p->data_size;
  return 1;
}

static int awslc_prov_ecx_import(void *keydata, int selection,
                                 const OSSL_PARAM params[]) {
  AWSLC_PROV_ECX_KEY *key = (AWSLC_PROV_ECX_KEY *)keydata;
  const unsigned char *priv = NULL;
  const unsigned char *pub = NULL;
  size_t priv_len = 0;
  size_t pub_len = 0;
  void *pkey = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  // Keys are never amended, and nothing but key material can be imported.
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->pkey != NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_ecx_name(key->type));
    return 0;
  }
  // A public key alone is accepted under a private selection: OpenSSL's hybrid
  // key managers import their X25519 halves that way.
  if (((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
       !awslc_prov_ecx_param_get_key(
           key->provctx, params, OSSL_PKEY_PARAM_PRIV_KEY, &priv, &priv_len)) ||
      !awslc_prov_ecx_param_get_key(key->provctx, params,
                                    OSSL_PKEY_PARAM_PUB_KEY, &pub, &pub_len)) {
    return 0;
  }
  if (priv == NULL && pub == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_ecx_name(key->type));
    return 0;
  }

  awslc_prov_call_begin(&call, key->provctx);
  pkey = priv != NULL ? awslc_prov_be_ecx_new_private(key->type, priv, priv_len)
                      : awslc_prov_be_ecx_new_public(key->type, pub, pub_len);
  if (!AWSLC_PROV_CALL_END(&call, pkey != NULL,
                           awslc_prov_ecx_name(key->type))) {
    return 0;
  }
  // AWS-LC takes no caller's public key to compare with the one it derives, so
  // the provider compares one supplied beside the private key.
  if (priv != NULL && pub != NULL) {
    awslc_prov_call_begin(&call, key->provctx);
    const int same = awslc_prov_be_pkey_public_key_matches(pkey, pub, pub_len);
    (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
    if (!same) {
      awslc_prov_be_pkey_free(pkey);
      AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_PKEY_PARAM_PUB_KEY);
      return 0;
    }
  }
  key->pkey = pkey;
  key->has_private = priv != NULL;
  return 1;
}

static const OSSL_PARAM *awslc_prov_ecx_types(int selection) {
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
    return awslc_prov_ecx_key_types;
  }
  return NULL;
}

// The public key accompanies any selection of key material.
static int awslc_prov_ecx_export(void *keydata, int selection,
                                 OSSL_CALLBACK *callback, void *cbarg) {
  const AWSLC_PROV_ECX_KEY *key = (const AWSLC_PROV_ECX_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->pkey == NULL ||
      callback == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           awslc_prov_ecx_name(key->type));
    return 0;
  }

  const AWSLC_PROV_PARAM_OCTETS pub = {
      OSSL_PKEY_PARAM_PUB_KEY, awslc_prov_be_pkey_get_public, key->pkey};
  const AWSLC_PROV_PARAM_OCTETS priv = {
      OSSL_PKEY_PARAM_PRIV_KEY, awslc_prov_be_pkey_get_private, key->pkey};
  unsigned char *pub_buf = NULL, *priv_buf = NULL;
  size_t pub_size = 0, priv_size = 0;
  OSSL_PARAM params[3];
  size_t count = 0;
  int ok = awslc_prov_param_encode_octets(key->provctx, &pub, &params[count++],
                                          &pub_buf, &pub_size);

  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_private) {
    ok =
        ok && awslc_prov_param_encode_octets(
                  key->provctx, &priv, &params[count++], &priv_buf, &priv_size);
  }
  params[count] = OSSL_PARAM_construct_end();

  ok = ok && callback(params, cbarg);
  awslc_prov_clear_free(pub_buf, pub_size);
  awslc_prov_clear_free(priv_buf, priv_size);
  return ok;
}

static int awslc_prov_ecx_get_params(void *keydata, OSSL_PARAM params[]) {
  const AWSLC_PROV_ECX_KEY *key = (const AWSLC_PROV_ECX_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_BITS,
                                awslc_prov_ecx_key_info[key->type].bits) ||
      !awslc_prov_param_set_int(
          key->provctx, params, OSSL_PKEY_PARAM_SECURITY_BITS,
          awslc_prov_ecx_key_info[key->type].security_bits) ||
      !awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_MAX_SIZE,
                                awslc_prov_ecx_key_info[key->type].max_size)) {
    return 0;
  }
  // An empty mandatory digest tells libcrypto that naming one is an error.
  if (key->type == AWSLC_PROV_ECX_ED25519 &&
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_MANDATORY_DIGEST, "")) {
    return 0;
  }
  // Key material the key lacks goes unanswered.
  if (key->pkey != NULL) {
    const AWSLC_PROV_PARAM_OCTETS pub = {
        OSSL_PKEY_PARAM_PUB_KEY, awslc_prov_be_pkey_get_public, key->pkey};
    const AWSLC_PROV_PARAM_OCTETS encoded = {OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                             awslc_prov_be_pkey_get_public,
                                             key->pkey};

    if (!awslc_prov_param_set_octets(key->provctx, params, &pub) ||
        (key->type == AWSLC_PROV_ECX_X25519 &&
         !awslc_prov_param_set_octets(key->provctx, params, &encoded))) {
      return 0;
    }
  }
  if (key->has_private) {
    const AWSLC_PROV_PARAM_OCTETS priv = {
        OSSL_PKEY_PARAM_PRIV_KEY, awslc_prov_be_pkey_get_private, key->pkey};

    if (!awslc_prov_param_set_octets(key->provctx, params, &priv)) {
      return 0;
    }
  }
  return 1;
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
// public key on it. Setting one replaces whatever key was there, private half
// included.
static int awslc_prov_x25519_set_params(void *keydata,
                                        const OSSL_PARAM params[]) {
  AWSLC_PROV_ECX_KEY *key = (AWSLC_PROV_ECX_KEY *)keydata;
  const unsigned char *pub = NULL;
  size_t pub_len = 0;
  void *pkey = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_ecx_param_get_key(key->provctx, params,
                                    OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, &pub,
                                    &pub_len)) {
    return 0;
  }
  if (pub == NULL) {
    return 1;
  }
  awslc_prov_call_begin(&call, key->provctx);
  pkey = awslc_prov_be_ecx_new_public(key->type, pub, pub_len);
  if (!AWSLC_PROV_CALL_END(&call, pkey != NULL, AWSLC_PROV_X25519_NAME)) {
    return 0;
  }
  awslc_prov_be_pkey_free(key->pkey);
  key->pkey = pkey;
  key->has_private = 0;
  return 1;
}

static const OSSL_PARAM *awslc_prov_x25519_settable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_x25519_settable;
}

static void *awslc_prov_ecx_dup(const void *keydata, int selection) {
  const AWSLC_PROV_ECX_KEY *key = (const AWSLC_PROV_ECX_KEY *)keydata;
  AWSLC_PROV_ECX_KEY *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return NULL;
  }
  duplicate = awslc_prov_ecx_key_new(key->provctx, key->type);
  if (duplicate == NULL || key->pkey == NULL ||
      (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return duplicate;
  }

  awslc_prov_call_begin(&call, key->provctx);
  // An AWS-LC key is never mutated, so a duplicate shares it unless that would
  // carry a private half the selection leaves out.
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 || !key->has_private) {
    duplicate->pkey = awslc_prov_be_pkey_up_ref(key->pkey) ? key->pkey : NULL;
    duplicate->has_private = key->has_private;
  } else {
    unsigned char pub[AWSLC_PROV_ECX_KEY_LEN];
    size_t pub_len = 0;

    if (awslc_prov_be_pkey_get_public(key->pkey, pub, sizeof(pub), &pub_len)) {
      duplicate->pkey = awslc_prov_be_ecx_new_public(key->type, pub, pub_len);
    }
  }
  if (!AWSLC_PROV_CALL_END(&call, duplicate->pkey != NULL,
                           awslc_prov_ecx_name(key->type))) {
    awslc_prov_ecx_freedata(duplicate);
    return NULL;
  }
  return duplicate;
}

// libssl names the group an X25519 key is for, which can only be its own.
static int awslc_prov_ecx_gen_set_params(void *genctx,
                                         const OSSL_PARAM params[]) {
  AWSLC_PROV_ECX_GEN_CTX *gctx = (AWSLC_PROV_ECX_GEN_CTX *)genctx;
  const OSSL_PARAM *p = NULL;
  char group[64];

  if (gctx == NULL) {
    return 0;
  }
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
  if (p != NULL &&
      (!awslc_prov_param_get_utf8_string(p, group, sizeof(group)) ||
       gctx->type != AWSLC_PROV_ECX_X25519 ||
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

static void awslc_prov_ecx_gen_cleanup(void *genctx) {
  AWSLC_PROV_ECX_GEN_CTX *gctx = (AWSLC_PROV_ECX_GEN_CTX *)genctx;

  awslc_prov_clear_free(gctx, sizeof(*gctx));
}

static void *awslc_prov_ecx_gen_init(void *provctx, int selection,
                                     const OSSL_PARAM params[],
                                     AWSLC_PROV_ECX_TYPE type) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_ECX_GEN_CTX *gctx = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, ctx);
  gctx = awslc_prov_zalloc(sizeof(*gctx));
  if (!AWSLC_PROV_CALL_END(&call, gctx != NULL, awslc_prov_ecx_name(type))) {
    return NULL;
  }
  gctx->provctx = ctx;
  gctx->type = type;
  gctx->selection = selection;
  // AWS-LC never approves an X25519 key generation.
  gctx->fips_approved =
      type != AWSLC_PROV_ECX_X25519 && awslc_prov_ctx_is_fips(ctx);
  if (!awslc_prov_ecx_gen_set_params(gctx, params)) {
    awslc_prov_ecx_gen_cleanup(gctx);
    return NULL;
  }
  return gctx;
}

static void *awslc_prov_x25519_gen_init(void *provctx, int selection,
                                        const OSSL_PARAM params[]) {
  return awslc_prov_ecx_gen_init(provctx, selection, params,
                                 AWSLC_PROV_ECX_X25519);
}

static void *awslc_prov_ed25519_gen_init(void *provctx, int selection,
                                         const OSSL_PARAM params[]) {
  return awslc_prov_ecx_gen_init(provctx, selection, params,
                                 AWSLC_PROV_ECX_ED25519);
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

static int awslc_prov_ecx_gen_get_params(void *genctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_ECX_GEN_CTX *gctx = (const AWSLC_PROV_ECX_GEN_CTX *)genctx;

  if (gctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(gctx->provctx, params,
                                  OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR,
                                  gctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_ecx_gen_gettable_params(void *genctx,
                                                            void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_ecx_gen_gettable;
}

// Generating parameters alone yields an empty key.
static void *awslc_prov_ecx_gen(void *genctx, OSSL_CALLBACK *callback,
                                void *cbarg) {
  AWSLC_PROV_ECX_GEN_CTX *gctx = (AWSLC_PROV_ECX_GEN_CTX *)genctx;
  AWSLC_PROV_ECX_KEY *key = NULL;
  AWSLC_PROV_CALL call;
  int ok = 0;

  (void)callback;
  (void)cbarg;
  if (gctx == NULL) {
    return NULL;
  }
  key = awslc_prov_ecx_key_new(gctx->provctx, gctx->type);
  if (key == NULL || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return key;
  }

  awslc_prov_call_begin(&call, gctx->provctx);
  key->pkey = awslc_prov_be_ecx_generate(gctx->type);
  key->has_private = key->pkey != NULL;
  if (gctx->type == AWSLC_PROV_ECX_X25519) {
    ok = AWSLC_PROV_CALL_END_UNAPPROVED(
        &call, key->pkey != NULL, awslc_prov_ecx_name(gctx->type),
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  } else {
    ok = AWSLC_PROV_CALL_END_CHECK_APPROVED(
        &call, key->pkey != NULL, awslc_prov_ecx_name(gctx->type),
        AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved);
  }
  if (!ok) {
    awslc_prov_ecx_freedata(key);
    return NULL;
  }
  return key;
}

const OSSL_DISPATCH awslc_prov_x25519_keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))awslc_prov_x25519_newdata},
    {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_ecx_freedata},
    {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_ecx_has},
    {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_ecx_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_ecx_validate},
    {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_ecx_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_ecx_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))awslc_prov_ecx_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_gettable_params},
    {OSSL_FUNC_KEYMGMT_SET_PARAMS,
     (void (*)(void))awslc_prov_x25519_set_params},
    {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_settable_params},
    {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_ecx_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))awslc_prov_x25519_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_set_params},
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_x25519_gen_settable_params},
    {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_get_params},
    {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_gettable_params},
    {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_ecx_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))awslc_prov_ecx_gen_cleanup},
    OSSL_DISPATCH_END};

const OSSL_DISPATCH awslc_prov_ed25519_keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))awslc_prov_ed25519_newdata},
    {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_ecx_freedata},
    {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_ecx_has},
    {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_ecx_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_ecx_validate},
    {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_ecx_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_ecx_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))awslc_prov_ecx_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))awslc_prov_ecx_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ed25519_gettable_params},
    {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_ecx_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))awslc_prov_ed25519_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_set_params},
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ed25519_gen_settable_params},
    {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_get_params},
    {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ecx_gen_gettable_params},
    {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_ecx_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))awslc_prov_ecx_gen_cleanup},
    OSSL_DISPATCH_END};
