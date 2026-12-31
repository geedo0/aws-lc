// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_CHACHA20_POLY1305_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_CHACHA20_POLY1305_H

#include "boundary/ciphers.h"

#if defined(__cplusplus)
extern "C" {
#endif

// ChaCha20-Poly1305, from backend/operations/ciphers/chacha20_poly1305.c.
AWSLC_PROV_DECLARE_CIPHER_BACKEND(chacha20_poly1305);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_CHACHA20_POLY1305_H
