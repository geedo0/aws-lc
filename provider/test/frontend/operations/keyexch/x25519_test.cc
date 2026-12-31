// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ecx_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <set>
#include <string>
#include <vector>

namespace awslc_provider_test {
namespace {

class X25519KeyexchTest : public EcxTest {};

// Each provider derives with a private key the other generated.
TEST_F(X25519KeyexchTest, AgreesWithDefaultInBothDirections) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  std::string derived_by;
  const Bytes by_awslc =
      Derive(theirs.get(), ours.get(), kRequireAwslc, &derived_by);
  EXPECT_EQ(kProviderName, derived_by);
  const Bytes by_default =
      Derive(ours.get(), theirs.get(), kRequireDefault, &derived_by);
  EXPECT_EQ("default", derived_by);
  ASSERT_EQ(32u, by_awslc.size());
  EXPECT_EQ(by_default, by_awslc);
}

TEST_F(X25519KeyexchTest, AnswersSizeQueryAndRefusesShortBuffer) {
  PkeyPtr key = Generate(kRequireAwslc);
  PkeyPtr peer = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  ASSERT_TRUE(peer);
  PkeyCtxPtr ctx = DeriveCtx(key.get(), peer.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);

  size_t len = 0;
  EXPECT_EQ(1, EVP_PKEY_derive(ctx.get(), nullptr, &len));
  EXPECT_EQ(32u, len);

  Bytes secret(32, 0xa5);
  len = 31;
  ERR_clear_error();
  EXPECT_NE(1, EVP_PKEY_derive(ctx.get(), secret.data(), &len));
  EXPECT_EQ(Bytes(32, 0xa5), secret);
  EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
}

// AWS-LC, not the provider, rejects the all-zero shared secret a peer's share
// of small order produces.
TEST_F(X25519KeyexchTest, ReportsAwslcRejectionOfLowOrderPeer) {
  PkeyPtr key = Generate(kRequireAwslc);
  PkeyPtr peer(EVP_PKEY_new());
  ASSERT_TRUE(key);
  ASSERT_TRUE(peer);
  ASSERT_GT(EVP_PKEY_copy_parameters(peer.get(), key.get()), 0);
  const Bytes share(32, 0);
  ASSERT_TRUE(
      EVP_PKEY_set1_encoded_public_key(peer.get(), share.data(), share.size()));

  ERR_clear_error();
  EXPECT_TRUE(Derive(key.get(), peer.get(), kRequireAwslc).empty());
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_NE(std::string::npos, ours[0].data.find("INVALID_PEER_KEY"))
      << ours[0].data;
}

TEST_F(X25519KeyexchTest, DuplicatesCtx) {
  PkeyPtr key = Generate(kRequireAwslc);
  PkeyPtr peer = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  ASSERT_TRUE(peer);
  PkeyCtxPtr ctx = DeriveCtx(key.get(), peer.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);
  PkeyCtxPtr dup(EVP_PKEY_CTX_dup(ctx.get()));
  ASSERT_TRUE(dup);
  ctx.reset();

  Bytes secret(32);
  size_t len = secret.size();
  ASSERT_EQ(1, EVP_PKEY_derive(dup.get(), secret.data(), &len));
  EXPECT_EQ(Derive(peer.get(), key.get(), kRequireDefault), secret);
}

TEST_F(X25519KeyexchTest, ReportsKeygenAndDeriveUnapproved) {
  UnapprovedCallCounter unapproved(libctx());
  int indicator = -1;
  PkeyPtr key = Generate(kRequireAwslc, &indicator);
  ASSERT_TRUE(key);
  EXPECT_EQ(0, indicator);
  EXPECT_EQ(kFipsBuild, unapproved.count());

  PkeyCtxPtr ctx = DeriveCtx(key.get(), key.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(std::set<std::string>{OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR},
            Names(EVP_PKEY_CTX_gettable_params(ctx.get())));
  Bytes secret(32);
  size_t len = 0;
  ASSERT_EQ(1, EVP_PKEY_derive(ctx.get(), nullptr, &len));
  EXPECT_EQ(kFipsBuild, unapproved.count()) << "a size query was reported";
  ASSERT_EQ(1, EVP_PKEY_derive(ctx.get(), secret.data(), &len));
  EXPECT_EQ(0, FipsIndicator(ctx.get()));
  EXPECT_EQ(2 * kFipsBuild, unapproved.count());
}

// An application that vetoes the derive gets no secret.
TEST_F(X25519KeyexchTest, VetoWithholdsSecret) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS provider asks";
  }
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  PkeyCtxPtr ctx = DeriveCtx(key.get(), key.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);

  Bytes secret(32, 0xa5);
  size_t len = secret.size();
  {
    UnapprovedCallCounter vetoed(libctx(), 0);
    EXPECT_LE(EVP_PKEY_derive(ctx.get(), secret.data(), &len), 0);
  }
  EXPECT_EQ(Bytes(32, 0), secret);
}

}  // namespace
}  // namespace awslc_provider_test
