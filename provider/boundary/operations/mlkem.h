// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLKEM_H
#define AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLKEM_H

// The ML-KEM encapsulation entry points the back side implements. A key is an
// AWS-LC EVP_PKEY from boundary/evp_pkey.h.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// Encapsulate to |key|. NULL |ciphertext| and |shared_secret| set both
// lengths. Otherwise each length is the buffer's size on input and the bytes
// written on output.
int awslc_prov_be_mlkem_encapsulate(const void *key, unsigned char *ciphertext,
                                    size_t *ciphertext_len,
                                    unsigned char *shared_secret,
                                    size_t *shared_secret_len);

// Decapsulate |ciphertext| with |key|. A NULL |shared_secret| sets
// |*shared_secret_len|; otherwise it is the buffer's size on input and the
// bytes written on output.
int awslc_prov_be_mlkem_decapsulate(const void *key,
                                    unsigned char *shared_secret,
                                    size_t *shared_secret_len,
                                    const unsigned char *ciphertext,
                                    size_t ciphertext_len);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_OPERATIONS_MLKEM_H
