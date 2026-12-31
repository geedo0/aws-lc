// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/kdfs/kdfs_test.h"

#include <openssl/core_names.h>
#include <openssl/kdf.h>

#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

constexpr char kScrypt[] = "SCRYPT";

// How the provider tags AWS-LC's reasons.
constexpr int kAwslcLibEvp = 6;
constexpr int kAwslcEvpMemoryLimitExceeded = 132;

using ScryptTest = KdfTest;

// |n| and the inputs, with r, p, and maxmem_bytes left at their defaults.
KdfParams Inputs(uint64_t n) {
  return KdfParams()
      .Octets(OSSL_KDF_PARAM_PASSWORD, "password")
      .Octets(OSSL_KDF_PARAM_SALT, "salt")
      .Uint64(OSSL_KDF_PARAM_SCRYPT_N, n);
}

TEST_F(ScryptTest, DeclaresParams) {
  KdfPtr kdf = Fetch(kScrypt, kRequireAwslc);
  ASSERT_TRUE(kdf);
  EXPECT_EQ((std::set<std::string>{OSSL_KDF_PARAM_SIZE,
                                   OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_KDF_gettable_ctx_params(kdf.get())));
  EXPECT_EQ(
      (std::set<std::string>{
          OSSL_KDF_PARAM_PASSWORD, OSSL_KDF_PARAM_SALT, OSSL_KDF_PARAM_SCRYPT_N,
          OSSL_KDF_PARAM_SCRYPT_R, OSSL_KDF_PARAM_SCRYPT_P,
          OSSL_KDF_PARAM_SCRYPT_MAXMEM, OSSL_KDF_PARAM_PROPERTIES}),
      Names(EVP_KDF_settable_ctx_params(kdf.get())));
}

TEST_F(ScryptTest, MatchesDefault) {
  const struct {
    const char *description;
    KdfParams params;
  } kCases[] = {
      {"every cost", Inputs(16)
                         .Uint64(OSSL_KDF_PARAM_SCRYPT_R, 4)
                         .Uint64(OSSL_KDF_PARAM_SCRYPT_P, 3)
                         .Uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, 1 << 20)},
      // 64 MiB, twice AWS-LC's own limit.
      {"default r, p, and memory limit", Inputs(1 << 16)},
      {"empty password and salt", KdfParams()
                                      .Null(OSSL_KDF_PARAM_PASSWORD)
                                      .Null(OSSL_KDF_PARAM_SALT)
                                      .Uint64(OSSL_KDF_PARAM_SCRYPT_N, 16)},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.description);
    const Bytes expected = Derive(kScrypt, kRequireDefault, test.params, 40);
    ASSERT_FALSE(expected.empty());
    EXPECT_EQ(expected, Derive(kScrypt, kRequireAwslc, test.params, 40));
    EXPECT_EQ(0ul, ERR_peek_error());
  }
}

// Reset forgets the password and restores the default costs.
TEST_F(ScryptTest, HoldsInputsLikeDefault) {
  const auto run = [&](const char *propq) -> std::vector<Bytes> {
    KdfCtxPtr ctx = NewCtx(kScrypt, propq);
    if (!ctx ||
        !EVP_KDF_CTX_set_params(
            ctx.get(), Inputs(16).Uint64(OSSL_KDF_PARAM_SCRYPT_P, 2).get())) {
      return {};
    }
    KdfCtxPtr copy(EVP_KDF_CTX_dup(ctx.get()));
    if (!copy) {
      return {};
    }
    EVP_KDF_CTX_reset(ctx.get());
    KdfParams salt = KdfParams()
                         .Octets(OSSL_KDF_PARAM_SALT, "salt")
                         .Uint64(OSSL_KDF_PARAM_SCRYPT_N, 16);
    KdfParams pass = KdfParams().Octets(OSSL_KDF_PARAM_PASSWORD, "password");
    std::vector<Bytes> out;
    out.push_back(Derive(copy.get(), nullptr, 32));
    out.push_back(Derive(ctx.get(), salt.get(), 32));
    out.push_back(Derive(ctx.get(), pass.get(), 32));
    return out;
  };
  const std::vector<Bytes> expected = run(kRequireDefault);
  ASSERT_EQ(3u, expected.size());
  EXPECT_FALSE(expected[0].empty());
  EXPECT_TRUE(expected[1].empty());
  EXPECT_FALSE(expected[2].empty());
  EXPECT_NE(expected[0], expected[2]);
  EXPECT_EQ(expected, run(kRequireAwslc));
}

// AWS-LC needs N + p + 1 blocks of 128 * r bytes.
TEST_F(ScryptTest, MemoryLimitReachesAwslc) {
  const uint64_t needed = (16 + 1 + 1) * 128 * 8;
  KdfCtxPtr ctx = NewCtx(kScrypt, kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_FALSE(
      Derive(ctx.get(),
             Inputs(16).Uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, needed).get(), 32)
          .empty());
  EXPECT_TRUE(
      Derive(ctx.get(),
             KdfParams().Uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, needed - 1).get(),
             32)
          .empty());
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(
                kAwslcLibEvp, kAwslcEvpMemoryLimitExceeded),
            ours[0].reason());
}

// OpenSSL validates the costs of a PKCS#8 file by deriving into a NULL buffer.
// The application hears of no unapproved derivation, because there is none.
TEST_F(ScryptTest, NullOutputChecksCosts) {
  KdfCtxPtr ctx = NewCtx(kScrypt, kRequireAwslc);
  ASSERT_TRUE(ctx);
  UnapprovedCallCounter unapproved(libctx());
  EXPECT_EQ(1, EVP_KDF_derive(ctx.get(), nullptr, 0, Inputs(16).get()));
  EXPECT_EQ(0, EVP_KDF_derive(ctx.get(), nullptr, 0, Inputs(17).get()));
  EXPECT_EQ(0, unapproved.count());
}

TEST_F(ScryptTest, IsNeverApproved) {
  EXPECT_FALSE(Fetch(kScrypt, "provider=awslc,fips=yes"));
  KdfCtxPtr ctx = NewCtx(kScrypt, kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(0, FipsIndicator(ctx.get()));
  UnapprovedCallCounter unapproved(libctx());
  ASSERT_FALSE(Derive(ctx.get(), Inputs(16).get(), 32).empty());
  EXPECT_EQ(0, FipsIndicator(ctx.get()));
  EXPECT_EQ(kFipsBuild, unapproved.count());
}

}  // namespace
}  // namespace awslc_provider_test
