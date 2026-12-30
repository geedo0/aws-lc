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

constexpr char kPbkdf2[] = "PBKDF2";
// Long enough for AWS-LC to approve.
constexpr char kPass[] = "correct horse battery staple";
constexpr char kSalt[] = "0123456789abcdef";

using Pbkdf2Test = KdfTest;

KdfParams Inputs(const char *pass = kPass) {
  return KdfParams()
      .Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
      .Uint64(OSSL_KDF_PARAM_ITER, 1000)
      .Octets(OSSL_KDF_PARAM_PASSWORD, pass)
      .Octets(OSSL_KDF_PARAM_SALT, kSalt);
}

TEST_F(Pbkdf2Test, DeclaresParams) {
  KdfPtr kdf = Fetch(kPbkdf2, kRequireAwslc);
  ASSERT_TRUE(kdf);
  EXPECT_EQ((std::set<std::string>{OSSL_KDF_PARAM_SIZE,
                                   OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_KDF_gettable_ctx_params(kdf.get())));
  EXPECT_EQ(
      (std::set<std::string>{OSSL_KDF_PARAM_PROPERTIES, OSSL_KDF_PARAM_DIGEST,
                             OSSL_KDF_PARAM_PASSWORD, OSSL_KDF_PARAM_SALT,
                             OSSL_KDF_PARAM_ITER, OSSL_KDF_PARAM_PKCS5}),
      Names(EVP_KDF_settable_ctx_params(kdf.get())));
}

TEST_F(Pbkdf2Test, MatchesDefault) {
  const struct {
    const char *description;
    KdfParams params;
  } kCases[] = {
      {"every input", Inputs()},
      {"PKCS5_PBKDF2_HMAC's params", Inputs().Int(OSSL_KDF_PARAM_PKCS5, 1)},
      {"empty password and salt",
       KdfParams().Null(OSSL_KDF_PARAM_PASSWORD).Null(OSSL_KDF_PARAM_SALT)},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.description);
    const Bytes expected = Derive(kPbkdf2, kRequireDefault, test.params, 40);
    ASSERT_FALSE(expected.empty());
    EXPECT_EQ(expected, Derive(kPbkdf2, kRequireAwslc, test.params, 40));
    EXPECT_EQ(0ul, ERR_peek_error());
  }
}

// Reset forgets the password and restores OpenSSL's default digest and
// iteration count.
TEST_F(Pbkdf2Test, HoldsInputsLikeDefault) {
  const auto run = [&](const char *propq) -> std::vector<Bytes> {
    KdfCtxPtr ctx = NewCtx(kPbkdf2, propq);
    if (!ctx || !EVP_KDF_CTX_set_params(ctx.get(), Inputs().get())) {
      return {};
    }
    KdfCtxPtr copy(EVP_KDF_CTX_dup(ctx.get()));
    if (!copy) {
      return {};
    }
    EVP_KDF_CTX_reset(ctx.get());
    KdfParams pass = KdfParams().Octets(OSSL_KDF_PARAM_PASSWORD, kPass);
    KdfParams salt = KdfParams().Octets(OSSL_KDF_PARAM_SALT, kSalt);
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
  EXPECT_EQ(expected, run(kRequireAwslc));
}

// OpenSSL's iteration count has 64 bits and AWS-LC's has 32. This one truncates
// to 1000.
TEST_F(Pbkdf2Test, RefusesIterationsPast32Bits) {
  KdfCtxPtr ctx = NewCtx(kPbkdf2, kRequireAwslc);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_KDF_CTX_set_params(ctx.get(), Inputs().get()));
  EXPECT_FALSE(EVP_KDF_CTX_set_params(
      ctx.get(), KdfParams()
                     .Uint64(OSSL_KDF_PARAM_ITER, (UINT64_C(1) << 32) + 1000)
                     .get()));
}

// With pkcs5 zero a derivation AWS-LC does not approve fails. A build without
// FIPS approves none.
TEST_F(Pbkdf2Test, ReportsAndEnforcesAwslcApproval) {
  const struct {
    const char *pass;
    int approved;
  } kCases[] = {{kPass, 1}, {"short", 0}};
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.pass);
    const int approved = kFipsBuild && test.approved;
    KdfCtxPtr ctx = NewCtx(kPbkdf2, kRequireAwslc);
    ASSERT_TRUE(ctx);
    UnapprovedCallCounter unapproved(libctx());
    ASSERT_FALSE(Derive(ctx.get(), Inputs(test.pass).get(), 32).empty());
    EXPECT_EQ(approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild && !test.approved, unapproved.count());

    Bytes out(32, 0xa5);
    EXPECT_EQ(approved,
              EVP_KDF_derive(ctx.get(), out.data(), out.size(),
                             KdfParams().Int(OSSL_KDF_PARAM_PKCS5, 0).get()));
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    if (approved) {
      EXPECT_TRUE(ours.empty());
      continue;
    }
    EXPECT_EQ(Bytes(32), out);
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ((unsigned long)AWSLC_PROV_R_UNAPPROVED_OPERATION,
              ours[0].reason());
  }
}

}  // namespace
}  // namespace awslc_provider_test
