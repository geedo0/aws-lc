// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_OPERATIONS_HMAC_H
#define AWSLC_PROVIDER_FRONTEND_OPERATIONS_HMAC_H

#include <openssl/core.h>

#if defined(__cplusplus)
extern "C" {
#endif

// frontend/operations/macs/hmac.c
extern const OSSL_DISPATCH awslc_prov_hmac_functions[];

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_OPERATIONS_HMAC_H
