// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_CIPHERS_AEAD_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_CIPHERS_AEAD_H

// The AEAD half of the cipher operation: slots over boundary/aead.h, for the
// AWSLC_PROV_CIPHER rows that set |aead|.

#include <openssl/core_dispatch.h>

#include "frontend/operations/ciphers/ciphers.h"

#if defined(__cplusplus)
extern "C" {
#endif

void *awslc_prov_aead_newctx(void *provctx, const AWSLC_PROV_CIPHER *cipher);

OSSL_FUNC_cipher_freectx_fn awslc_prov_aead_freectx;
OSSL_FUNC_cipher_dupctx_fn awslc_prov_aead_dupctx;
OSSL_FUNC_cipher_encrypt_init_fn awslc_prov_aead_encrypt_init;
OSSL_FUNC_cipher_decrypt_init_fn awslc_prov_aead_decrypt_init;
OSSL_FUNC_cipher_update_fn awslc_prov_aead_update_op;
OSSL_FUNC_cipher_final_fn awslc_prov_aead_final_op;
OSSL_FUNC_cipher_cipher_fn awslc_prov_aead_cipher_op;
OSSL_FUNC_cipher_get_ctx_params_fn awslc_prov_aead_get_ctx_params;
OSSL_FUNC_cipher_set_ctx_params_fn awslc_prov_aead_set_ctx_params;

// The context parameters GCM honors, and those the other AEADs do.
OSSL_FUNC_cipher_gettable_ctx_params_fn awslc_prov_gcm_gettable_ctx_params;
OSSL_FUNC_cipher_settable_ctx_params_fn awslc_prov_gcm_settable_ctx_params;
OSSL_FUNC_cipher_gettable_ctx_params_fn awslc_prov_aead_gettable_ctx_params;
OSSL_FUNC_cipher_settable_ctx_params_fn awslc_prov_aead_settable_ctx_params;

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_CIPHERS_AEAD_H
