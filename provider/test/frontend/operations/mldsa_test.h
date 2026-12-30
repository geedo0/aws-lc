// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H

// Helpers shared by the ML-DSA key management and signature suites.

#include "test/test_fixture.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

namespace awslc_provider_test {

// The variant used unless a test is about the variants.
constexpr char kMlDsa[] = "ML-DSA-65";

class MlDsaTest : public ProviderTest {
 protected:
  PkeyPtr Generate(const char *propq, const Bytes *seed = nullptr,
                   const char *name = kMlDsa, int *fips_indicator = nullptr) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), name, propq));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
      return nullptr;
    }
    if (seed != nullptr) {
      OSSL_PARAM params[] = {
          OSSL_PARAM_construct_octet_string(
              OSSL_PKEY_PARAM_ML_DSA_SEED,
              const_cast<unsigned char *>(seed->data()), seed->size()),
          OSSL_PARAM_construct_end()};
      if (!EVP_PKEY_CTX_set_params(ctx.get(), params)) {
        return nullptr;
      }
    }
    if (EVP_PKEY_generate(ctx.get(), &pkey) <= 0) {
      return nullptr;
    }
    if (fips_indicator != nullptr) {
      *fips_indicator = FipsIndicator(ctx.get());
    }
    return PkeyPtr(pkey);
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_MLDSA_TEST_H
