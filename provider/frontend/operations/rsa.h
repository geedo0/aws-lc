// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_RSA_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_RSA_H

#include <openssl/core.h>

#include "boundary/operations/rsa.h"
#include "frontend/provider.h"

#if defined(__cplusplus)
extern "C" {
#endif

// The keydata of both RSA key managers. An operation reads it at init and takes
// its own reference to |rsa|, which is never mutated once set.
typedef struct {
  AWSLC_PROV_CTX *provctx;
  // An AWS-LC RSA *, NULL until an import or generation fills it.
  void *rsa;
  // An RSA-PSS key, which signs with PSS padding only.
  int pss;
  // Whether AWS-LC enforces |restrictions| on |rsa|.
  int restricted;
  AWSLC_PROV_RSA_PSS_PARAMS restrictions;
} AWSLC_PROV_RSA_KEY;

// A padding mode by OpenSSL's number and by its name, which is NULL for a mode
// OpenSSL only numbers.
typedef struct {
  int openssl_padding;
  const char *name;
  AWSLC_PROV_RSA_PADDING awslc_padding;
} AWSLC_PROV_RSA_PAD_MODE;

// Read the pad-mode param |p|, a number or a name, as one of |modes|. Fails,
// for the caller to raise, when it is none of them.
int awslc_prov_rsa_param_get_padding(const OSSL_PARAM *p,
                                     const AWSLC_PROV_RSA_PAD_MODE *modes,
                                     size_t count, AWSLC_PROV_RSA_PADDING *out);

// Answer the pad-mode param |p| with the first of |modes| that is |padding|, as
// the number or name |p| asks for, or raise AWSLC_PROV_R_INVALID_PARAMETER.
int awslc_prov_rsa_param_set_padding(const AWSLC_PROV_CTX *provctx,
                                     OSSL_PARAM *p,
                                     const AWSLC_PROV_RSA_PAD_MODE *modes,
                                     size_t count, int padding);

// frontend/operations/asymciphers/rsa.c
extern const OSSL_DISPATCH awslc_prov_rsa_asym_cipher_functions[];

// frontend/operations/keymgmt/rsa.c
extern const OSSL_DISPATCH awslc_prov_rsa_keymgmt_functions[];
extern const OSSL_DISPATCH awslc_prov_rsa_pss_keymgmt_functions[];

// frontend/operations/signature/rsa.c
extern const OSSL_DISPATCH awslc_prov_rsa_signature_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_RSA_H
