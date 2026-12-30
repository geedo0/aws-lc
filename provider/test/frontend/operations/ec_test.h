// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_EC_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_EC_TEST_H

// Helpers shared by the EC suites.

#include "test/test_fixture.h"

#include <openssl/ec.h>
#include <openssl/evp.h>

namespace awslc_provider_test {

class EcTest : public ProviderTest {
 protected:
  PkeyPtr Generate(const char *propq, const char *group = "P-256") {
    return PkeyPtr(EVP_PKEY_Q_keygen(libctx(), propq, "EC", group));
  }

  // |src| as a key of the key manager |propq| selects.
  PkeyPtr CopyTo(const EVP_PKEY *src, const char *propq,
                 int selection = EVP_PKEY_KEYPAIR) {
    return CopyInto(src, "EC", propq, selection);
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_EC_TEST_H
