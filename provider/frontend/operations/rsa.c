// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Front side: RSA parameter handling shared across operation classes.

#include <openssl/params.h>

#include <string.h>

#include "boundary.h"
#include "boundary/operations/rsa.h"
#include "frontend/operations/rsa.h"
#include "frontend/provider.h"
#include "frontend/utils.h"

int awslc_prov_rsa_param_get_padding(const OSSL_PARAM *p,
                                     const AWSLC_PROV_RSA_PAD_MODE *modes,
                                     size_t count,
                                     AWSLC_PROV_RSA_PADDING *out) {
  int number = 0;
  char name[64];
  const int by_number = p->data_type == OSSL_PARAM_INTEGER;

  if (by_number ? !OSSL_PARAM_get_int(p, &number)
                : !awslc_prov_param_get_utf8_string(p, name, sizeof(name))) {
    return 0;
  }
  for (size_t i = 0; i < count; i++) {
    if (by_number ? modes[i].openssl_padding == number
                  : modes[i].name != NULL && strcmp(modes[i].name, name) == 0) {
      *out = modes[i].awslc_padding;
      return 1;
    }
  }
  return 0;
}

int awslc_prov_rsa_param_set_padding(const AWSLC_PROV_CTX *provctx,
                                     OSSL_PARAM *p,
                                     const AWSLC_PROV_RSA_PAD_MODE *modes,
                                     size_t count, int padding) {
  for (size_t i = 0; i < count; i++) {
    if ((int)modes[i].awslc_padding != padding) {
      continue;
    }
    if (p->data_type == OSSL_PARAM_INTEGER
            ? OSSL_PARAM_set_int(p, modes[i].openssl_padding)
            : modes[i].name != NULL &&
                  OSSL_PARAM_set_utf8_string(p, modes[i].name)) {
      return 1;
    }
    break;
  }
  AWSLC_PROV_ERROR_RAISE(provctx, AWSLC_PROV_R_INVALID_PARAMETER, p->key);
  return 0;
}
