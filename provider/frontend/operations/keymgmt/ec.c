// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: the EC key manager's dispatch slots. Selection handling follows
// OpenSSL's default EC key manager.

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include <string.h>
#include <strings.h>

#include "boundary.h"
#include "boundary/operations/ec.h"
#include "boundary/utils.h"
#include "frontend/operations/ec.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

#define AWSLC_PROV_EC_NAME "EC"
// The digest a signer uses when the caller names none, matching default.
#define AWSLC_PROV_EC_DEFAULT_DIGEST "SHA256"
#define AWSLC_PROV_EC_FIELD_TYPE "prime-field"
#define AWSLC_PROV_EC_POSSIBLE_SELECTIONS \
  (OSSL_KEYMGMT_SELECT_KEYPAIR | OSSL_KEYMGMT_SELECT_ALL_PARAMETERS)

typedef struct {
  AWSLC_PROV_CTX *provctx;
  int selection;
  AWSLC_PROV_EC_CURVE curve;
  AWSLC_PROV_EC_SETTINGS settings;
  int fips_approved;
} AWSLC_PROV_EC_GEN_CTX;

static const struct {
  // The name OpenSSL reports, then the NIST one it also accepts.
  const char *name;
  const char *nist_name;
} awslc_prov_ec_curves[AWSLC_PROV_EC_CURVE_COUNT] = {
    [AWSLC_PROV_EC_P224] = {"secp224r1", "P-224"},
    [AWSLC_PROV_EC_P256] = {"prime256v1", "P-256"},
    [AWSLC_PROV_EC_P384] = {"secp384r1", "P-384"},
    [AWSLC_PROV_EC_P521] = {"secp521r1", "P-521"},
    [AWSLC_PROV_EC_SECP256K1] = {"secp256k1", NULL},
};

static const struct {
  const char *name;
  AWSLC_PROV_EC_POINT_FORMAT format;
} awslc_prov_ec_point_formats[] = {
    {OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_UNCOMPRESSED,
     AWSLC_PROV_EC_UNCOMPRESSED},
    {OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_COMPRESSED, AWSLC_PROV_EC_COMPRESSED},
    {OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_HYBRID, AWSLC_PROV_EC_HYBRID},
};

static const char *const awslc_prov_ec_value_keys[AWSLC_PROV_EC_VALUE_COUNT] = {
    [AWSLC_PROV_EC_FIELD_P] = OSSL_PKEY_PARAM_EC_P,
    [AWSLC_PROV_EC_FIELD_A] = OSSL_PKEY_PARAM_EC_A,
    [AWSLC_PROV_EC_FIELD_B] = OSSL_PKEY_PARAM_EC_B,
    [AWSLC_PROV_EC_ORDER] = OSSL_PKEY_PARAM_EC_ORDER,
    [AWSLC_PROV_EC_COFACTOR] = OSSL_PKEY_PARAM_EC_COFACTOR,
    [AWSLC_PROV_EC_PUBLIC_X] = OSSL_PKEY_PARAM_EC_PUB_X,
    [AWSLC_PROV_EC_PUBLIC_Y] = OSSL_PKEY_PARAM_EC_PUB_Y,
};

#define AWSLC_PROV_EC_DOMAIN_TYPES                                             \
  OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),                 \
      OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, NULL, 0),            \
      OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, NULL, \
                             0)

#define AWSLC_PROV_EC_OTHER_TYPES                              \
  OSSL_PARAM_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, NULL),     \
      OSSL_PARAM_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, NULL), \
      OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_GROUP_CHECK_TYPE, NULL, 0)

#define AWSLC_PROV_EC_KEY_TYPES                              \
  OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0), \
      OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0)

static const OSSL_PARAM awslc_prov_ec_parameter_types[] = {
    AWSLC_PROV_EC_DOMAIN_TYPES, AWSLC_PROV_EC_OTHER_TYPES, OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ec_all_types[] = {
    AWSLC_PROV_EC_DOMAIN_TYPES, AWSLC_PROV_EC_OTHER_TYPES,
    AWSLC_PROV_EC_KEY_TYPES, OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ec_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
    AWSLC_PROV_EC_DOMAIN_TYPES,
    OSSL_PARAM_int(OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_FIELD_TYPE, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_P, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_A, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_B, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_EC_GENERATOR, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_ORDER, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_COFACTOR, NULL, 0),
    AWSLC_PROV_EC_OTHER_TYPES,
    AWSLC_PROV_EC_KEY_TYPES,
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ec_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, NULL, 0),
    AWSLC_PROV_EC_OTHER_TYPES, OSSL_PARAM_END};

static const OSSL_PARAM awslc_prov_ec_gen_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR, NULL),
    OSSL_PARAM_END};

static OSSL_FUNC_keymgmt_new_fn awslc_prov_ec_newdata;
static OSSL_FUNC_keymgmt_free_fn awslc_prov_ec_freedata;
static OSSL_FUNC_keymgmt_has_fn awslc_prov_ec_has;
static OSSL_FUNC_keymgmt_match_fn awslc_prov_ec_match;
static OSSL_FUNC_keymgmt_validate_fn awslc_prov_ec_validate;
static OSSL_FUNC_keymgmt_import_fn awslc_prov_ec_import;
static OSSL_FUNC_keymgmt_import_types_fn awslc_prov_ec_types;
static OSSL_FUNC_keymgmt_export_fn awslc_prov_ec_export;
static OSSL_FUNC_keymgmt_get_params_fn awslc_prov_ec_get_params;
static OSSL_FUNC_keymgmt_gettable_params_fn awslc_prov_ec_gettable_params;
static OSSL_FUNC_keymgmt_set_params_fn awslc_prov_ec_set_params;
static OSSL_FUNC_keymgmt_settable_params_fn awslc_prov_ec_settable_params;
static OSSL_FUNC_keymgmt_dup_fn awslc_prov_ec_dup;
static OSSL_FUNC_keymgmt_gen_init_fn awslc_prov_ec_gen_init;
static OSSL_FUNC_keymgmt_gen_set_template_fn awslc_prov_ec_gen_set_template;
static OSSL_FUNC_keymgmt_gen_set_params_fn awslc_prov_ec_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn
    awslc_prov_ec_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_get_params_fn awslc_prov_ec_gen_get_params;
static OSSL_FUNC_keymgmt_gen_gettable_params_fn
    awslc_prov_ec_gen_gettable_params;
static OSSL_FUNC_keymgmt_gen_fn awslc_prov_ec_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn awslc_prov_ec_gen_cleanup;
static OSSL_FUNC_keymgmt_query_operation_name_fn
    awslc_prov_ec_query_operation_name;

static void awslc_prov_ec_settings_init(AWSLC_PROV_EC_SETTINGS *settings) {
  settings->point_format = AWSLC_PROV_EC_UNCOMPRESSED;
  settings->include_public = 1;
  settings->group_check = OSSL_PKEY_EC_GROUP_CHECK_DEFAULT;
}

static void *awslc_prov_ec_newdata(void *provctx) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_EC_KEY *key = NULL;
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, ctx);
  key = awslc_prov_zalloc(sizeof(*key));
  if (!AWSLC_PROV_CALL_END(&call, key != NULL, AWSLC_PROV_EC_NAME)) {
    return NULL;
  }
  key->provctx = ctx;
  awslc_prov_ec_settings_init(&key->settings);
  return key;
}

static void awslc_prov_ec_freedata(void *keydata) {
  AWSLC_PROV_EC_KEY *key = (AWSLC_PROV_EC_KEY *)keydata;

  if (key == NULL) {
    return;
  }
  awslc_prov_be_ec_free(key->ec);
  awslc_prov_clear_free(key, sizeof(*key));
}

static int awslc_prov_ec_has(const void *keydata, int selection) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)keydata;
  int ok = 1;

  if (key == NULL) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) {
    ok = ok && key->curve != AWSLC_PROV_EC_CURVE_NONE;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
    ok = ok && key->ec != NULL;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    ok = ok && key->has_private;
  }
  return ok;
}

static int awslc_prov_ec_match(const void *keydata1, const void *keydata2,
                               int selection) {
  const AWSLC_PROV_EC_KEY *key1 = (const AWSLC_PROV_EC_KEY *)keydata1;
  const AWSLC_PROV_EC_KEY *key2 = (const AWSLC_PROV_EC_KEY *)keydata2;
  AWSLC_PROV_CALL call;

  if (key1 == NULL || key2 == NULL || key1->curve != key2->curve) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return 1;
  }
  // Equal public keys on one curve have equal private keys, so the private key
  // is never compared.
  if (key1->ec == NULL || key2->ec == NULL ||
      ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0 &&
       (!key1->has_private || !key2->has_private))) {
    return 0;
  }
  awslc_prov_call_begin(&call, key1->provctx);
  const int equal = awslc_prov_be_ec_public_equal(key1->ec, key2->ec);
  (void)AWSLC_PROV_CALL_END(&call, 1, NULL);
  return equal;
}

static int awslc_prov_ec_validate(const void *keydata, int selection,
                                  int checktype) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)keydata;
  AWSLC_PROV_CALL call;

  (void)checktype;
  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_ec_has(key, selection)) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_EC_NAME);
    return 0;
  }
  // The curves are AWS-LC's own constants, so they need no check.
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return 1;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int ok = awslc_prov_be_ec_check(key->ec);
  return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_EC_NAME);
}

// Read the curve |params| names into |*curve|, refusing one AWS-LC does not
// serve. Leaves |*curve| when |params| names none.
static int awslc_prov_ec_read_curve(const AWSLC_PROV_CTX *provctx,
                                    const OSSL_PARAM params[],
                                    AWSLC_PROV_EC_CURVE *curve) {
  const OSSL_PARAM *p =
      OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
  char name[64];

  if (p == NULL) {
    return 1;
  }
  if (awslc_prov_param_get_utf8_string(p, name, sizeof(name))) {
    for (int c = AWSLC_PROV_EC_CURVE_NONE + 1; c < AWSLC_PROV_EC_CURVE_COUNT;
         c++) {
      if (strcasecmp(name, awslc_prov_ec_curves[c].name) == 0 ||
          (awslc_prov_ec_curves[c].nist_name != NULL &&
           strcasecmp(name, awslc_prov_ec_curves[c].nist_name) == 0)) {
        *curve = (AWSLC_PROV_EC_CURVE)c;
        return 1;
      }
    }
  }
  AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
  return 0;
}

static int awslc_prov_ec_read_point_format(const OSSL_PARAM *p,
                                           AWSLC_PROV_EC_POINT_FORMAT *format) {
  char name[64];

  if (!awslc_prov_param_get_utf8_string(p, name, sizeof(name))) {
    return 0;
  }
  for (size_t i = 0; i < AWSLC_PROV_COUNT(awslc_prov_ec_point_formats); i++) {
    if (strcasecmp(name, awslc_prov_ec_point_formats[i].name) == 0) {
      *format = awslc_prov_ec_point_formats[i].format;
      return 1;
    }
  }
  return 0;
}

// OSSL_PKEY_EC_GROUP_CHECK_NAMED_NIST is refused: AWS-LC has no such check.
static int awslc_prov_ec_read_group_check(const OSSL_PARAM *p,
                                          const char **group_check) {
  char name[64];

  if (!awslc_prov_param_get_utf8_string(p, name, sizeof(name))) {
    return 0;
  }
  if (strcasecmp(name, OSSL_PKEY_EC_GROUP_CHECK_DEFAULT) == 0) {
    *group_check = OSSL_PKEY_EC_GROUP_CHECK_DEFAULT;
    return 1;
  }
  if (strcasecmp(name, OSSL_PKEY_EC_GROUP_CHECK_NAMED) == 0) {
    *group_check = OSSL_PKEY_EC_GROUP_CHECK_NAMED;
    return 1;
  }
  return 0;
}

// Read every setting |params| holds over |*out|. On failure |*out| does not
// change.
static int awslc_prov_ec_read_settings(const AWSLC_PROV_CTX *provctx,
                                       const OSSL_PARAM params[],
                                       AWSLC_PROV_EC_SETTINGS *out) {
  AWSLC_PROV_EC_SETTINGS settings = *out;

  for (const OSSL_PARAM *p = params; p != NULL && p->key != NULL; p++) {
    int value = 0;
    int ok = 1;

    if (strcmp(p->key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT) == 0) {
      ok = awslc_prov_ec_read_point_format(p, &settings.point_format);
    } else if (strcmp(p->key, OSSL_PKEY_PARAM_EC_GROUP_CHECK_TYPE) == 0) {
      ok = awslc_prov_ec_read_group_check(p, &settings.group_check);
    } else if (strcmp(p->key, OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC) == 0) {
      ok = OSSL_PARAM_get_int(p, &value);
      settings.include_public = value != 0;
    } else if (strcmp(p->key, OSSL_PKEY_PARAM_USE_COFACTOR_ECDH) == 0) {
      // Either mode is the same operation on curves of cofactor one, so
      // OpenSSL does not record it and it always reads back as 0.
      ok = OSSL_PARAM_get_int(p, &value) && (value == 0 || value == 1);
    } else if (strcmp(p->key, OSSL_PKEY_PARAM_EC_ENCODING) == 0) {
      char name[64];

      // AWS-LC encodes a curve by its name only.
      ok = awslc_prov_param_get_utf8_string(p, name, sizeof(name)) &&
           strcasecmp(name, OSSL_PKEY_EC_ENCODING_GROUP) == 0;
    } else if (strcmp(p->key,
                      OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS) == 0) {
      ok = OSSL_PARAM_get_int(p, &value) && value == 0;
    }
    if (!ok) {
      AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
      return 0;
    }
  }
  *out = settings;
  return 1;
}

// Read the encoded point |key| names into |*pub| and |*pub_len|. An absent one
// leaves |*pub| NULL.
static int awslc_prov_ec_read_point(const AWSLC_PROV_CTX *provctx,
                                    const OSSL_PARAM params[], const char *key,
                                    const unsigned char **pub,
                                    size_t *pub_len) {
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);

  *pub = NULL;
  *pub_len = 0;
  if (p == NULL) {
    return 1;
  }
  // OSSL_PARAM_get_octet_string_ptr also takes an OSSL_PARAM_OCTET_PTR, and
  // dereferences its |data| to find the caller's pointer.
  if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data == NULL ||
      p->data_size == 0) {
    AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, key);
    return 0;
  }
  *pub = (const unsigned char *)p->data;
  *pub_len = p->data_size;
  return 1;
}

static int awslc_prov_ec_import(void *keydata, int selection,
                                const OSSL_PARAM params[]) {
  AWSLC_PROV_EC_KEY *key = (AWSLC_PROV_EC_KEY *)keydata;
  AWSLC_PROV_EC_CURVE curve = AWSLC_PROV_EC_CURVE_NONE;
  AWSLC_PROV_EC_SETTINGS settings;
  AWSLC_PROV_BN_BYTES priv = {NULL, 0, 0};
  const unsigned char *pub = NULL;
  size_t pub_len = 0;
  void *ec = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  // Every key needs a curve, and keys are never amended.
  if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0 ||
      key->curve != AWSLC_PROV_EC_CURVE_NONE) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_EC_NAME);
    return 0;
  }
  settings = key->settings;
  if (!awslc_prov_ec_read_curve(key->provctx, params, &curve) ||
      !awslc_prov_ec_read_settings(key->provctx, params, &settings)) {
    return 0;
  }
  // A curve given by explicit parameters alone has no name.
  if (curve == AWSLC_PROV_EC_CURVE_NONE) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_GROUP_NAME);
    return 0;
  }
  if (((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 &&
       !awslc_prov_ec_read_point(key->provctx, params, OSSL_PKEY_PARAM_PUB_KEY,
                                 &pub, &pub_len)) ||
      ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
       !awslc_prov_param_get_bn(key->provctx, params, OSSL_PKEY_PARAM_PRIV_KEY,
                                &priv))) {
    return 0;
  }
  // OpenSSL imports a key that is only its curve under any selection.
  if (pub != NULL || priv.data != NULL) {
    awslc_prov_call_begin(&call, key->provctx);
    ec = awslc_prov_be_ec_new(curve, pub, pub_len, &priv);
    if (!AWSLC_PROV_CALL_END(&call, ec != NULL, AWSLC_PROV_EC_NAME)) {
      return 0;
    }
  }
  key->curve = curve;
  key->ec = ec;
  key->has_private = priv.data != NULL;
  key->settings = settings;
  return 1;
}

static const OSSL_PARAM *awslc_prov_ec_types(int selection) {
  if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0) {
    return NULL;
  }
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0
             ? awslc_prov_ec_all_types
             : awslc_prov_ec_parameter_types;
}

static const char *awslc_prov_ec_point_format_name(
    AWSLC_PROV_EC_POINT_FORMAT format) {
  for (size_t i = 0; i < AWSLC_PROV_COUNT(awslc_prov_ec_point_formats); i++) {
    if (awslc_prov_ec_point_formats[i].format == format) {
      return awslc_prov_ec_point_formats[i].name;
    }
  }
  return NULL;
}

static int awslc_prov_ec_encode_point(
    const AWSLC_PROV_EC_KEY *key, const void *ec,
    AWSLC_PROV_EC_POINT_FORMAT format,
    unsigned char out[AWSLC_PROV_EC_MAX_POINT_LEN], size_t *out_len) {
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, key->provctx);
  const int ok =
      awslc_prov_be_ec_encode_point(key->curve, ec, format, out, out_len);
  return AWSLC_PROV_CALL_END(&call, ok, AWSLC_PROV_EC_NAME);
}

static int awslc_prov_ec_order_bits(const AWSLC_PROV_EC_KEY *key, int *bits) {
  AWSLC_PROV_CALL call;

  awslc_prov_call_begin(&call, key->provctx);
  *bits = awslc_prov_be_ec_order_bits(key->curve);
  return AWSLC_PROV_CALL_END(&call, *bits != 0, AWSLC_PROV_EC_NAME);
}

// Encode |key|'s private key in OSSL_PARAM's integer form, padded to the length
// of the curve's order so that its own length does not leak.
static int awslc_prov_ec_encode_private(
    const AWSLC_PROV_EC_KEY *key,
    unsigned char out[AWSLC_PROV_EC_MAX_SCALAR_LEN], size_t *out_len) {
  int order_bits = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_ec_order_bits(key, &order_bits)) {
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  const int ok =
      awslc_prov_bn_to_bytes(awslc_prov_be_ec_get0_private(key->ec), 0, out,
                             ((size_t)order_bits + 7) / 8, out_len);
  return AWSLC_PROV_CALL_END(&call, ok, OSSL_PKEY_PARAM_PRIV_KEY);
}

static int awslc_prov_ec_export(void *keydata, int selection,
                                OSSL_CALLBACK *callback, void *cbarg) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)keydata;
  unsigned char pub[AWSLC_PROV_EC_MAX_POINT_LEN];
  unsigned char priv[AWSLC_PROV_EC_MAX_SCALAR_LEN];
  int include_public = 0;
  int cofactor_mode = 0;
  // Three domain parameters, three others, the two halves, and the end.
  OSSL_PARAM params[9];
  size_t count = 0;
  int ok = 1;

  if (key == NULL) {
    return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0 ||
      key->curve == AWSLC_PROV_EC_CURVE_NONE || callback == NULL) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_EC_NAME);
    return 0;
  }
  params[count++] = OSSL_PARAM_construct_utf8_string(
      OSSL_PKEY_PARAM_GROUP_NAME, (char *)awslc_prov_ec_curves[key->curve].name,
      0);
  params[count++] = OSSL_PARAM_construct_utf8_string(
      OSSL_PKEY_PARAM_EC_ENCODING, (char *)OSSL_PKEY_EC_ENCODING_GROUP, 0);
  params[count++] = OSSL_PARAM_construct_utf8_string(
      OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
      (char *)awslc_prov_ec_point_format_name(key->settings.point_format), 0);

  if ((selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0) {
    params[count++] = OSSL_PARAM_construct_int(
        OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, &cofactor_mode);
    params[count++] =
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_GROUP_CHECK_TYPE,
                                         (char *)key->settings.group_check, 0);
    if (!key->settings.include_public) {
      params[count++] = OSSL_PARAM_construct_int(
          OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, &include_public);
    }
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->ec != NULL) {
    size_t pub_len = 0;

    ok = awslc_prov_ec_encode_point(key, key->ec, key->settings.point_format,
                                    pub, &pub_len);
    params[count++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                        pub, pub_len);
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_private) {
    size_t priv_len = 0;

    ok = ok && awslc_prov_ec_encode_private(key, priv, &priv_len);
    params[count++] =
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, priv, priv_len);
  }
  params[count] = OSSL_PARAM_construct_end();

  ok = ok && callback(params, cbarg);
  awslc_prov_cleanse(priv, sizeof(priv));
  return ok;
}

// SP 800-57 Part 1 rev 5, Table 2, which OpenSSL applies to every curve.
static int awslc_prov_ec_security_bits(int order_bits) {
  if (order_bits >= 512) {
    return 256;
  }
  if (order_bits >= 384) {
    return 192;
  }
  if (order_bits >= 256) {
    return 128;
  }
  return 112;
}

// Answer a request for |value|. One the key lacks goes unanswered.
static int awslc_prov_ec_set_value(const AWSLC_PROV_EC_KEY *key,
                                   OSSL_PARAM params[],
                                   AWSLC_PROV_EC_VALUE value) {
  const char *name = awslc_prov_ec_value_keys[value];
  void *bn = NULL;
  int ok = 0;
  AWSLC_PROV_CALL call;

  if (OSSL_PARAM_locate(params, name) == NULL ||
      (value >= AWSLC_PROV_EC_PUBLIC_X && key->ec == NULL)) {
    return 1;
  }
  awslc_prov_call_begin(&call, key->provctx);
  bn = awslc_prov_be_ec_value_new(key->curve, key->ec, value);
  ok = AWSLC_PROV_CALL_END(&call, bn != NULL, name) &&
       awslc_prov_param_set_bn(key->provctx, params, name, bn);
  awslc_prov_be_ec_value_free(bn);
  return ok;
}

// Answer a request for |name| with |ec|'s public key, or the curve's generator
// when |ec| is NULL.
static int awslc_prov_ec_set_point(const AWSLC_PROV_EC_KEY *key,
                                   OSSL_PARAM params[], const char *name,
                                   const void *ec,
                                   AWSLC_PROV_EC_POINT_FORMAT format) {
  unsigned char point[AWSLC_PROV_EC_MAX_POINT_LEN];
  size_t len = 0;

  return OSSL_PARAM_locate(params, name) == NULL ||
         (awslc_prov_ec_encode_point(key, ec, format, point, &len) &&
          awslc_prov_param_set_octet_string(key->provctx, params, name, point,
                                            len));
}

// Answer a request for the private key, sized by the curve's order as in
// awslc_prov_ec_encode_private.
static int awslc_prov_ec_set_private(const AWSLC_PROV_EC_KEY *key,
                                     OSSL_PARAM params[]) {
  OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
  int order_bits = 0;

  if (p == NULL) {
    return 1;
  }
  if (!awslc_prov_ec_order_bits(key, &order_bits)) {
    return 0;
  }
  const size_t size = ((size_t)order_bits + 7) / 8;

  if (p->data == NULL || p->data_size < size) {
    p->return_size = size;
    if (p->data == NULL) {
      return 1;
    }
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                           p->key);
    return 0;
  }
  return awslc_prov_param_set_bn(key->provctx, params, OSSL_PKEY_PARAM_PRIV_KEY,
                                 awslc_prov_be_ec_get0_private(key->ec));
}

static int awslc_prov_ec_set_sizes(const AWSLC_PROV_EC_KEY *key,
                                   OSSL_PARAM params[]) {
  int bits = 0;
  size_t max_size = 0;
  AWSLC_PROV_CALL call;

  if (!awslc_prov_ec_order_bits(key, &bits)) {
    return 0;
  }
  awslc_prov_call_begin(&call, key->provctx);
  max_size = awslc_prov_be_ec_max_signature_len(key->curve);
  return AWSLC_PROV_CALL_END(&call, max_size != 0, AWSLC_PROV_EC_NAME) &&
         awslc_prov_param_set_int(key->provctx, params, OSSL_PKEY_PARAM_BITS,
                                  bits) &&
         awslc_prov_param_set_int(key->provctx, params,
                                  OSSL_PKEY_PARAM_SECURITY_BITS,
                                  awslc_prov_ec_security_bits(bits)) &&
         awslc_prov_param_set_int(key->provctx, params,
                                  OSSL_PKEY_PARAM_MAX_SIZE, (int)max_size);
}

static int awslc_prov_ec_get_params(void *keydata, OSSL_PARAM params[]) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)keydata;

  if (key == NULL) {
    return 0;
  }
  if (key->curve == AWSLC_PROV_EC_CURVE_NONE) {
    AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_EC_NAME);
    return 0;
  }
  const AWSLC_PROV_EC_SETTINGS *settings = &key->settings;

  if (!awslc_prov_ec_set_sizes(key, params) ||
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_DEFAULT_DIGEST,
                                        AWSLC_PROV_EC_DEFAULT_DIGEST) ||
      !awslc_prov_param_set_utf8_string(
          key->provctx, params, OSSL_PKEY_PARAM_GROUP_NAME,
          awslc_prov_ec_curves[key->curve].name) ||
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_EC_ENCODING,
                                        OSSL_PKEY_EC_ENCODING_GROUP) ||
      !awslc_prov_param_set_utf8_string(
          key->provctx, params, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
          awslc_prov_ec_point_format_name(settings->point_format)) ||
      !awslc_prov_param_set_int(key->provctx, params,
                                OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS,
                                0) ||
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_EC_FIELD_TYPE,
                                        AWSLC_PROV_EC_FIELD_TYPE) ||
      !awslc_prov_param_set_int(key->provctx, params,
                                OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, 0) ||
      !awslc_prov_param_set_utf8_string(key->provctx, params,
                                        OSSL_PKEY_PARAM_EC_GROUP_CHECK_TYPE,
                                        settings->group_check) ||
      // Like OpenSSL's export, answered only when the public key is left out.
      (!settings->include_public &&
       !awslc_prov_param_set_int(key->provctx, params,
                                 OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, 0))) {
    return 0;
  }
  for (int v = 0; v < AWSLC_PROV_EC_VALUE_COUNT; v++) {
    if (!awslc_prov_ec_set_value(key, params, (AWSLC_PROV_EC_VALUE)v)) {
      return 0;
    }
  }
  if (!awslc_prov_ec_set_point(key, params, OSSL_PKEY_PARAM_EC_GENERATOR, NULL,
                               settings->point_format)) {
    return 0;
  }
  if (key->ec != NULL &&
      (!awslc_prov_ec_set_point(key, params, OSSL_PKEY_PARAM_PUB_KEY, key->ec,
                                settings->point_format) ||
       !awslc_prov_ec_set_point(key, params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                key->ec, AWSLC_PROV_EC_UNCOMPRESSED))) {
    return 0;
  }
  return !key->has_private || awslc_prov_ec_set_private(key, params);
}

static const OSSL_PARAM *awslc_prov_ec_gettable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_ec_gettable;
}

static int awslc_prov_ec_set_params(void *keydata, const OSSL_PARAM params[]) {
  AWSLC_PROV_EC_KEY *key = (AWSLC_PROV_EC_KEY *)keydata;
  const AWSLC_PROV_BN_BYTES no_priv = {NULL, 0, 0};
  AWSLC_PROV_EC_SETTINGS settings;
  const unsigned char *pub = NULL;
  size_t pub_len = 0;
  void *ec = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return 0;
  }
  if (!awslc_prov_ec_read_point(key->provctx, params,
                                OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, &pub,
                                &pub_len)) {
    return 0;
  }
  settings = key->settings;
  // A key keeps the format its public key arrives in unless |params| sets one.
  if (pub != NULL && pub_len != 0) {
    settings.point_format = (AWSLC_PROV_EC_POINT_FORMAT)(pub[0] & ~1u);
  }
  if (!awslc_prov_ec_read_settings(key->provctx, params, &settings)) {
    return 0;
  }
  // libssl gives a peer key its curve first and its public key here.
  if (pub != NULL) {
    // A new public key would no longer match the private one.
    if (key->has_private) {
      AWSLC_PROV_ERROR_RAISE(key->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                             OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
      return 0;
    }
    awslc_prov_call_begin(&call, key->provctx);
    ec = awslc_prov_be_ec_new(key->curve, pub, pub_len, &no_priv);
    if (!AWSLC_PROV_CALL_END(&call, ec != NULL,
                             OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
      return 0;
    }
    awslc_prov_be_ec_free(key->ec);
    key->ec = ec;
  }
  key->settings = settings;
  return 1;
}

static const OSSL_PARAM *awslc_prov_ec_settable_params(void *provctx) {
  (void)provctx;
  return awslc_prov_ec_settable;
}

static void *awslc_prov_ec_dup(const void *keydata, int selection) {
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)keydata;
  AWSLC_PROV_EC_KEY *duplicate = NULL;
  AWSLC_PROV_CALL call;

  if (key == NULL) {
    return NULL;
  }
  duplicate = awslc_prov_ec_newdata(key->provctx);
  if (duplicate == NULL) {
    return NULL;
  }
  duplicate->curve = key->curve;
  duplicate->settings = key->settings;
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || key->ec == NULL) {
    return duplicate;
  }
  duplicate->has_private =
      key->has_private && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;

  awslc_prov_call_begin(&call, key->provctx);
  if (duplicate->has_private == key->has_private) {
    duplicate->ec = awslc_prov_be_ec_up_ref(key->ec) ? key->ec : NULL;
  } else {
    duplicate->ec = awslc_prov_be_ec_new_public_copy(key->ec);
  }
  if (!AWSLC_PROV_CALL_END(&call, duplicate->ec != NULL, AWSLC_PROV_EC_NAME)) {
    awslc_prov_ec_freedata(duplicate);
    return NULL;
  }
  return duplicate;
}

static int awslc_prov_ec_gen_set_params(void *genctx,
                                        const OSSL_PARAM params[]) {
  AWSLC_PROV_EC_GEN_CTX *gctx = (AWSLC_PROV_EC_GEN_CTX *)genctx;
  const OSSL_PARAM *ikm = NULL;
  AWSLC_PROV_EC_CURVE curve = AWSLC_PROV_EC_CURVE_NONE;

  if (gctx == NULL) {
    return 0;
  }
  // AWS-LC has no RFC 9180 DeriveKeyPair, and a random key in place of the
  // derived one would be wrong without an error.
  ikm = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_DHKEM_IKM);
  if (ikm != NULL && ikm->data_size != 0) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_DHKEM_IKM);
    return 0;
  }
  curve = gctx->curve;
  if (!awslc_prov_ec_read_curve(gctx->provctx, params, &curve) ||
      !awslc_prov_ec_read_settings(gctx->provctx, params, &gctx->settings)) {
    return 0;
  }
  gctx->curve = curve;
  return 1;
}

static void awslc_prov_ec_gen_cleanup(void *genctx) {
  AWSLC_PROV_EC_GEN_CTX *gctx = (AWSLC_PROV_EC_GEN_CTX *)genctx;

  if (gctx == NULL) {
    return;
  }
  awslc_prov_clear_free(gctx, sizeof(*gctx));
}

static void *awslc_prov_ec_gen_init(void *provctx, int selection,
                                    const OSSL_PARAM params[]) {
  AWSLC_PROV_CTX *ctx = (AWSLC_PROV_CTX *)provctx;
  AWSLC_PROV_EC_GEN_CTX *gctx = NULL;
  AWSLC_PROV_CALL call;

  if ((selection & AWSLC_PROV_EC_POSSIBLE_SELECTIONS) == 0) {
    AWSLC_PROV_ERROR_RAISE(ctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           AWSLC_PROV_EC_NAME);
    return NULL;
  }
  awslc_prov_call_begin(&call, ctx);
  gctx = awslc_prov_zalloc(sizeof(*gctx));
  if (!AWSLC_PROV_CALL_END(&call, gctx != NULL, AWSLC_PROV_EC_NAME)) {
    return NULL;
  }
  gctx->provctx = ctx;
  gctx->selection = selection;
  gctx->fips_approved = awslc_prov_ctx_is_fips(ctx);
  awslc_prov_ec_settings_init(&gctx->settings);
  if (!awslc_prov_ec_gen_set_params(gctx, params)) {
    awslc_prov_ec_gen_cleanup(gctx);
    return NULL;
  }
  return gctx;
}

static int awslc_prov_ec_gen_set_template(void *genctx, void *templ) {
  AWSLC_PROV_EC_GEN_CTX *gctx = (AWSLC_PROV_EC_GEN_CTX *)genctx;
  const AWSLC_PROV_EC_KEY *key = (const AWSLC_PROV_EC_KEY *)templ;

  if (gctx == NULL || key == NULL) {
    return 0;
  }
  if (key->curve == AWSLC_PROV_EC_CURVE_NONE) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_GROUP_NAME);
    return 0;
  }
  gctx->curve = key->curve;
  return 1;
}

static const OSSL_PARAM *awslc_prov_ec_gen_settable_params(void *genctx,
                                                           void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_ec_parameter_types;
}

static int awslc_prov_ec_gen_get_params(void *genctx, OSSL_PARAM params[]) {
  const AWSLC_PROV_EC_GEN_CTX *gctx = (const AWSLC_PROV_EC_GEN_CTX *)genctx;

  if (gctx == NULL) {
    return 0;
  }
  return awslc_prov_param_set_int(gctx->provctx, params,
                                  OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR,
                                  gctx->fips_approved);
}

static const OSSL_PARAM *awslc_prov_ec_gen_gettable_params(void *genctx,
                                                           void *provctx) {
  (void)genctx;
  (void)provctx;
  return awslc_prov_ec_gen_gettable;
}

static void *awslc_prov_ec_gen(void *genctx, OSSL_CALLBACK *callback,
                               void *cbarg) {
  AWSLC_PROV_EC_GEN_CTX *gctx = (AWSLC_PROV_EC_GEN_CTX *)genctx;
  AWSLC_PROV_EC_KEY *key = NULL;
  AWSLC_PROV_CALL call;

  (void)callback;
  (void)cbarg;
  if (gctx == NULL) {
    return NULL;
  }
  if (gctx->curve == AWSLC_PROV_EC_CURVE_NONE) {
    AWSLC_PROV_ERROR_RAISE(gctx->provctx, AWSLC_PROV_R_INVALID_PARAMETER,
                           OSSL_PKEY_PARAM_GROUP_NAME);
    return NULL;
  }
  key = awslc_prov_ec_newdata(gctx->provctx);
  if (key == NULL) {
    return NULL;
  }
  key->curve = gctx->curve;
  key->settings = gctx->settings;
  // OpenSSL gives a generation's point format to the curve, not to the key.
  key->settings.point_format = AWSLC_PROV_EC_UNCOMPRESSED;
  // Parameter generation makes a key that is only its curve.
  if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
    return key;
  }

  awslc_prov_call_begin(&call, gctx->provctx);
  key->ec = awslc_prov_be_ec_generate(gctx->curve);
  key->has_private = key->ec != NULL;
  gctx->fips_approved =
      key->ec != NULL && awslc_prov_ctx_is_fips(gctx->provctx);
  if (!AWSLC_PROV_CALL_END_CHECK_APPROVED(
          &call, key->ec != NULL, AWSLC_PROV_EC_NAME,
          AWSLC_PROV_KEYGEN_OPERATION_DESCRIPTION, &gctx->fips_approved)) {
    awslc_prov_ec_freedata(key);
    return NULL;
  }
  return key;
}

static const char *awslc_prov_ec_query_operation_name(int operation_id) {
  switch (operation_id) {
    case OSSL_OP_KEYEXCH:
      return "ECDH";
    case OSSL_OP_SIGNATURE:
      return "ECDSA";
    default:
      return NULL;
  }
}

const OSSL_DISPATCH awslc_prov_ec_keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))awslc_prov_ec_newdata},
    {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))awslc_prov_ec_freedata},
    {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))awslc_prov_ec_has},
    {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))awslc_prov_ec_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))awslc_prov_ec_validate},
    {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))awslc_prov_ec_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))awslc_prov_ec_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))awslc_prov_ec_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))awslc_prov_ec_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))awslc_prov_ec_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ec_gettable_params},
    {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))awslc_prov_ec_set_params},
    {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ec_settable_params},
    {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))awslc_prov_ec_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))awslc_prov_ec_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE,
     (void (*)(void))awslc_prov_ec_gen_set_template},
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
     (void (*)(void))awslc_prov_ec_gen_set_params},
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ec_gen_settable_params},
    {OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS,
     (void (*)(void))awslc_prov_ec_gen_get_params},
    {OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS,
     (void (*)(void))awslc_prov_ec_gen_gettable_params},
    {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))awslc_prov_ec_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))awslc_prov_ec_gen_cleanup},
    {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
     (void (*)(void))awslc_prov_ec_query_operation_name},
    OSSL_DISPATCH_END};
