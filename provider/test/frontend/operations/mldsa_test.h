// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H

// Helpers shared by the ML-DSA key management and signature suites.

#include "test/test_fixture.h"

#include <openssl/core_names.h>

namespace awslc_provider_test {

// The variant used unless a test is about the variants.
constexpr char kMlDsa[] = "ML-DSA-65";

class MlDsaTest : public ProviderTest {
 protected:
  PkeyPtr Generate(const char *propq, const Bytes *seed = nullptr,
                   const char *name = kMlDsa, int *fips_indicator = nullptr) {
    ParamsPtr params;
    if (seed != nullptr) {
      params = OctetParams({{OSSL_PKEY_PARAM_ML_DSA_SEED, *seed}});
    }
    return Keygen(name, propq, params.get(), fips_indicator);
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H
