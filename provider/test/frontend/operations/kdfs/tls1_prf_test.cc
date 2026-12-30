// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/kdfs/kdfs_test.h"

#include <openssl/core_names.h>
#include <openssl/kdf.h>

#include <set>
#include <string>
#include <vector>

namespace awslc_provider_test {
namespace {

constexpr char kTls1Prf[] = "TLS1-PRF";

using Tls1PrfTest = KdfTest;

KdfParams Inputs(const char *digest, const char *label) {
  return KdfParams()
      .Utf8(OSSL_KDF_PARAM_DIGEST, digest)
      .Octets(OSSL_KDF_PARAM_SECRET, "secret")
      .Octets(OSSL_KDF_PARAM_SEED, label);
}

TEST_F(Tls1PrfTest, DeclaresParams) {
  KdfPtr kdf = Fetch(kTls1Prf, kRequireAwslc);
  ASSERT_TRUE(kdf);
  EXPECT_EQ((std::set<std::string>{OSSL_KDF_PARAM_SIZE,
                                   OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_KDF_gettable_ctx_params(kdf.get())));
  EXPECT_EQ(
      (std::set<std::string>{OSSL_KDF_PARAM_PROPERTIES, OSSL_KDF_PARAM_DIGEST,
                             OSSL_KDF_PARAM_SECRET, OSSL_KDF_PARAM_SEED}),
      Names(EVP_KDF_settable_ctx_params(kdf.get())));
  KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()));
  EXPECT_EQ(SIZE_MAX, EVP_KDF_CTX_get_kdf_size(ctx.get()));
}

// libssl always passes five seeds, NULL and empty when it needs fewer.
TEST_F(Tls1PrfTest, MatchesDefault) {
  for (const char *digest : {"SHA2-256", "MD5-SHA1"}) {
    SCOPED_TRACE(digest);
    const KdfParams params = Inputs(digest, "key expansion")
                                 .Octets(OSSL_KDF_PARAM_SEED, "server random")
                                 .Null(OSSL_KDF_PARAM_SEED)
                                 .Octets(OSSL_KDF_PARAM_SEED, "client random")
                                 .Null(OSSL_KDF_PARAM_SEED);
    const Bytes expected = Derive(kTls1Prf, kRequireDefault, params, 104);
    ASSERT_FALSE(expected.empty());
    EXPECT_EQ(expected, Derive(kTls1Prf, kRequireAwslc, params, 104));
    EXPECT_EQ(0ul, ERR_peek_error());
  }
}

// Seeds append across sets and derives until reset.
TEST_F(Tls1PrfTest, AccumulatesSeedsLikeDefault) {
  const auto run = [&](const char *propq) -> std::vector<Bytes> {
    KdfCtxPtr ctx = NewCtx(kTls1Prf, propq);
    if (!ctx ||
        !EVP_KDF_CTX_set_params(ctx.get(), Inputs("SHA2-256", "label").get())) {
      return {};
    }
    KdfCtxPtr copy(EVP_KDF_CTX_dup(ctx.get()));
    if (!copy) {
      return {};
    }
    KdfParams seed = KdfParams().Octets(OSSL_KDF_PARAM_SEED, "seed");
    std::vector<Bytes> out;
    out.push_back(Derive(copy.get(), nullptr, 32));
    out.push_back(Derive(ctx.get(), seed.get(), 32));
    out.push_back(Derive(ctx.get(), seed.get(), 32));
    EVP_KDF_CTX_reset(ctx.get());
    out.push_back(Derive(ctx.get(), Inputs("SHA2-256", "new").get(), 32));
    return out;
  };
  const std::vector<Bytes> expected = run(kRequireDefault);
  ASSERT_EQ(4u, expected.size());
  EXPECT_EQ(4u, std::set<Bytes>(expected.begin(), expected.end()).size());
  EXPECT_EQ(expected, run(kRequireAwslc));
}

// AWS-LC reads the label to decide, so the label must reach it as one.
TEST_F(Tls1PrfTest, ReportsFipsIndicatorByLabel) {
  const struct {
    const char *digest;
    const char *label;
    int approved;
  } kCases[] = {
      {"SHA2-256", "extended master secret", 1},
      {"SHA2-256", "master secret", 0},
      {"SHA2-256", "key expansion", 0},
      {"MD5-SHA1", "master secret", 1},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(std::string(test.digest) + ", " + test.label);
    KdfCtxPtr ctx = NewCtx(kTls1Prf, kRequireAwslc);
    ASSERT_TRUE(ctx);
    UnapprovedCallCounter unapproved(libctx());
    KdfParams params = Inputs(test.digest, test.label)
                           .Octets(OSSL_KDF_PARAM_SEED, "session hash");
    ASSERT_FALSE(Derive(ctx.get(), params.get(), 48).empty());
    EXPECT_EQ(kFipsBuild && test.approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild && !test.approved, unapproved.count());
  }
}

}  // namespace
}  // namespace awslc_provider_test
