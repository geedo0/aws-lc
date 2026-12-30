// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_RSA_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_RSA_TEST_H

// Helpers shared by the RSA suites.

#include "test/test_fixture.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include <map>
#include <string>

#include "test/rsa_test_key.h"

namespace awslc_provider_test {

class RsaTest : public ProviderTest {
 protected:
  // kRsa2048Pem as a default-origin key, as every loaded key is.
  PkeyPtr Decode() {
    BioPtr bio(BIO_new_mem_buf(kRsa2048Pem, -1));
    if (!bio) {
      return nullptr;
    }
    return PkeyPtr(PEM_read_bio_PrivateKey_ex(
        bio.get(), nullptr, nullptr, nullptr, libctx(), kRequireDefault));
  }

  // |src|'s key pair plus |digests| and a non-negative |saltlen|, imported
  // into |type|'s key manager under |propq|.
  PkeyPtr CopyIntoType(const EVP_PKEY *src, const char *type, const char *propq,
                       const std::map<std::string, std::string> &digests = {},
                       int saltlen = -1) {
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld) {
      return nullptr;
    }
    for (const auto &d : digests) {
      OSSL_PARAM_BLD_push_utf8_string(bld.get(), d.first.c_str(),
                                      d.second.c_str(), 0);
    }
    if (saltlen >= 0) {
      OSSL_PARAM_BLD_push_int(bld.get(), OSSL_PKEY_PARAM_RSA_PSS_SALTLEN,
                              saltlen);
    }
    ParamsPtr extra(OSSL_PARAM_BLD_to_param(bld.get()));
    return extra ? CopyInto(src, type, propq, EVP_PKEY_KEYPAIR, extra.get())
                 : nullptr;
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_RSA_TEST_H
