// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H

// Helpers shared by the X25519 and Ed25519 suites.

#include "test/test_fixture.h"

#include <openssl/evp.h>

#include <string>

namespace awslc_provider_test {

constexpr char kX25519[] = "X25519";
constexpr char kEd25519[] = "ED25519";

class EcxTest : public ProviderTest {
 protected:
  PkeyPtr Generate(const char *propq, int *fips_indicator = nullptr,
                   const char *type = kX25519) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), type, propq));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        EVP_PKEY_generate(ctx.get(), &pkey) <= 0) {
      return nullptr;
    }
    if (fips_indicator != nullptr) {
      *fips_indicator = FipsIndicator(ctx.get());
    }
    return PkeyPtr(pkey);
  }

  // A key exchange between |key| and |peer|, ready to derive.
  PkeyCtxPtr DeriveCtx(EVP_PKEY *key, EVP_PKEY *peer, const char *propq) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), key, propq));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0) {
      return nullptr;
    }
    return ctx;
  }

  // The secret the key exchange |propq| selects derives, or empty. |provider|
  // names who derived it.
  Bytes Derive(EVP_PKEY *key, EVP_PKEY *peer, const char *propq,
               std::string *provider = nullptr) {
    PkeyCtxPtr ctx = DeriveCtx(key, peer, propq);
    Bytes secret(32);
    size_t len = secret.size();
    if (!ctx || EVP_PKEY_derive(ctx.get(), secret.data(), &len) <= 0) {
      return {};
    }
    secret.resize(len);
    if (provider != nullptr) {
      *provider = ProviderOf(ctx.get());
    }
    return secret;
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_ECX_TEST_H
