// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_KDFS_KDFS_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_KDFS_KDFS_TEST_H

#include "test/test_fixture.h"

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <stdint.h>
#include <string.h>

#include <memory>
#include <string>
#include <vector>

namespace awslc_provider_test {

struct KdfDeleter {
  void operator()(EVP_KDF *kdf) const { EVP_KDF_free(kdf); }
};
struct KdfCtxDeleter {
  void operator()(EVP_KDF_CTX *ctx) const { EVP_KDF_CTX_free(ctx); }
};
using KdfPtr = std::unique_ptr<EVP_KDF, KdfDeleter>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, KdfCtxDeleter>;

inline int FipsIndicator(EVP_KDF_CTX *ctx) {
  int approved = -1;
  OSSL_PARAM params[] = {OSSL_PARAM_construct_int(
                             OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR, &approved),
                         OSSL_PARAM_construct_end()};
  return EVP_KDF_CTX_get_params(ctx, params) ? approved : -1;
}

// An OSSL_PARAM array that owns its values, in the order they are added. An
// empty octet string has non-NULL data.
class KdfParams {
 public:
  KdfParams &Octets(const char *key, const Bytes &value) {
    void *data = Own(value.data(), value.size());
    params_.push_back(
        OSSL_PARAM_construct_octet_string(key, data, value.size()));
    return *this;
  }
  KdfParams &Octets(const char *key, const char *value) {
    return Octets(key, Bytes(value, value + strlen(value)));
  }
  KdfParams &Null(const char *key) {
    params_.push_back(OSSL_PARAM_construct_octet_string(key, nullptr, 0));
    return *this;
  }
  KdfParams &Utf8(const char *key, const char *value) {
    char *data = static_cast<char *>(Own(value, strlen(value) + 1));
    params_.push_back(OSSL_PARAM_construct_utf8_string(key, data, 0));
    return *this;
  }
  KdfParams &Int(const char *key, int value) {
    void *data = Own(&value, sizeof(value));
    params_.push_back(OSSL_PARAM_construct_int(key, static_cast<int *>(data)));
    return *this;
  }
  KdfParams &Uint64(const char *key, uint64_t value) {
    void *data = Own(&value, sizeof(value));
    params_.push_back(
        OSSL_PARAM_construct_uint64(key, static_cast<uint64_t *>(data)));
    return *this;
  }

  // Valid until the next change.
  const OSSL_PARAM *get() {
    terminated_ = params_;
    terminated_.push_back(OSSL_PARAM_construct_end());
    return terminated_.data();
  }

 private:
  void *Own(const void *data, size_t len) {
    std::shared_ptr<Bytes> value = std::make_shared<Bytes>(len + 1);
    if (len != 0) {
      memcpy(value->data(), data, len);
    }
    values_.push_back(value);
    return value->data();
  }

  std::vector<std::shared_ptr<Bytes>> values_;
  std::vector<OSSL_PARAM> params_, terminated_;
};

class KdfTest : public ProviderTest {
 protected:
  KdfPtr Fetch(const char *name, const char *propq) {
    return KdfPtr(EVP_KDF_fetch(libctx(), name, propq));
  }
  KdfCtxPtr NewCtx(const char *name, const char *propq) {
    KdfPtr kdf = Fetch(name, propq);
    return KdfCtxPtr(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr);
  }

  // |len| bytes derived from |params| by a new context, or empty on failure.
  Bytes Derive(const char *name, const char *propq, KdfParams params,
               size_t len) {
    KdfCtxPtr ctx = NewCtx(name, propq);
    return ctx ? Derive(ctx.get(), params.get(), len) : Bytes();
  }
  static Bytes Derive(EVP_KDF_CTX *ctx, const OSSL_PARAM *params, size_t len) {
    Bytes out(len);
    if (EVP_KDF_derive(ctx, out.data(), len, params) <= 0) {
      out.clear();
    }
    return out;
  }
};

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_KDFS_KDFS_TEST_H
