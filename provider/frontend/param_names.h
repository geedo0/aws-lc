// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_FRONTEND_PARAM_NAMES_H
#define AWSLC_PROVIDER_FRONTEND_PARAM_NAMES_H

// The params the provider answers that <openssl/core_names.h> gained after
// OpenSSL 3.5. They are answered whichever version is running, because one that
// does not know a param never asks for it.

#include <openssl/core_names.h>

// OpenSSL 3.6

#ifndef OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC
#define OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC "encrypt-then-mac"
#endif

#ifndef OSSL_PKEY_PARAM_SECURITY_CATEGORY
#define OSSL_PKEY_PARAM_SECURITY_CATEGORY "security-category"
#endif

#endif  // AWSLC_PROVIDER_FRONTEND_PARAM_NAMES_H
