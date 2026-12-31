// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_CIPHERS_CIPHERS_TEST_H
#define AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_CIPHERS_CIPHERS_TEST_H

#include "test/test_fixture.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <stdint.h>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

namespace awslc_provider_test {

// AWS-LC's reason for a tag or padding that does not check.
constexpr int kAwslcCipherBadDecrypt = 101;

// Streams |in| through an initialized |ctx| in pieces of |chunks| bytes, then
// the rest, then final.
inline bool Stream(EVP_CIPHER_CTX *ctx, const Bytes &in,
                   const std::vector<size_t> &chunks, Bytes *out) {
  const int block = EVP_CIPHER_CTX_get_block_size(ctx);
  out->assign(in.size() + block, 0);
  size_t done = 0;
  size_t written = 0;
  std::vector<size_t> pieces = chunks;
  pieces.push_back(SIZE_MAX);
  for (size_t piece : pieces) {
    const size_t len = std::min(piece, in.size() - done);
    int n = 0;
    if (!EVP_CipherUpdate(ctx, out->data() + written, &n, in.data() + done,
                          static_cast<int>(len))) {
      return false;
    }
    done += len;
    written += n;
  }
  int n = 0;
  if (!EVP_CipherFinal_ex(ctx, out->data() + written, &n)) {
    return false;
  }
  out->resize(written + n);
  return true;
}

// One whole encryption or decryption of |in| through |cipher|.
inline bool Crypt(EVP_CIPHER *cipher, int encrypt, const Bytes &key,
                  const Bytes &iv, const Bytes &in, unsigned int padding,
                  Bytes *out, const std::vector<size_t> &chunks = {}) {
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_PADDING, &padding),
      OSSL_PARAM_construct_end()};
  return ctx &&
         EVP_CipherInit_ex2(ctx.get(), cipher, DataOrNull(key), DataOrNull(iv),
                            encrypt, params) &&
         Stream(ctx.get(), in, chunks, out);
}

// Everything libcrypto copies into a fetched EVP_CIPHER, which consumers read
// without asking the provider again.
inline void ExpectReportsLike(EVP_CIPHER *theirs, EVP_CIPHER *ours) {
  struct Report {
    unsigned int mode = 0;
    size_t keylen = 0, ivlen = 0, blocksize = 0;
    int aead = -1, custom_iv = -1, cts = -1, multiblock = -1, rand_key = -1;
    int etm = -1;
  };
  auto report = [](EVP_CIPHER *cipher, Report *out) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_MODE, &out->mode),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &out->keylen),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_IVLEN, &out->ivlen),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE,
                                    &out->blocksize),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_AEAD, &out->aead),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_CUSTOM_IV, &out->custom_iv),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_CTS, &out->cts),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK,
                                 &out->multiblock),
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY,
                                 &out->rand_key),
        OSSL_PARAM_construct_int(kEncryptThenMac, &out->etm),
        OSSL_PARAM_construct_end()};
    return EVP_CIPHER_get_params(cipher, params);
  };
  Report mine, default_report;
  ASSERT_TRUE(report(ours, &mine));
  ASSERT_TRUE(report(theirs, &default_report));
  EXPECT_EQ(default_report.mode, mine.mode);
  EXPECT_EQ(default_report.keylen, mine.keylen);
  EXPECT_EQ(default_report.ivlen, mine.ivlen);
  EXPECT_EQ(default_report.blocksize, mine.blocksize);
  EXPECT_EQ(default_report.aead, mine.aead);
  EXPECT_EQ(default_report.custom_iv, mine.custom_iv);
  EXPECT_EQ(default_report.cts, mine.cts);
  EXPECT_EQ(default_report.multiblock, mine.multiblock);
  EXPECT_EQ(default_report.rand_key, mine.rand_key);
  EXPECT_EQ(0, mine.etm);
  EXPECT_EQ(EVP_CIPHER_get_flags(theirs), EVP_CIPHER_get_flags(ours));
  std::set<std::string> gettable = Names(EVP_CIPHER_gettable_params(theirs));
  gettable.insert(kEncryptThenMac);
  EXPECT_EQ(gettable, Names(EVP_CIPHER_gettable_params(ours)));
}

}  // namespace awslc_provider_test

#endif  // AWSLC_PROVIDER_TEST_FRONTEND_OPERATIONS_CIPHERS_CIPHERS_TEST_H
