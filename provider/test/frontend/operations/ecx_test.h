// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H

// Helpers shared by the X25519 and Ed25519 suites.

#include "test/test_fixture.h"

namespace awslc_provider_test {

constexpr char kX25519[] = "X25519";
constexpr char kEd25519[] = "ED25519";

class EcxTest : public ProviderTest {
 protected:
  PkeyPtr Generate(const char *propq, int *fips_indicator = nullptr,
                   const char *type = kX25519) {
    return Keygen(type, propq, nullptr, fips_indicator);
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H
