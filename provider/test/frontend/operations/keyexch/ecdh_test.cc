// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ec_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

class EcdhTest : public EcTest {
 protected:
  // A derive context over |key| with |peer| set, by the exchange |propq|
  // selects.
  PkeyCtxPtr DeriveCtx(EVP_PKEY *key, EVP_PKEY *peer, const char *propq) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), key, propq));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0) {
      return nullptr;
    }
    return ctx;
  }

  Bytes Derive(EVP_PKEY *key, EVP_PKEY *peer, const char *propq,
               std::string *by = nullptr) {
    PkeyCtxPtr ctx = DeriveCtx(key, peer, propq);
    size_t len = 0;
    if (!ctx || EVP_PKEY_derive(ctx.get(), nullptr, &len) <= 0) {
      return {};
    }
    if (by != nullptr) {
      *by = ProviderOf(ctx.get());
    }
    Bytes secret(len);
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &len) <= 0) {
      return {};
    }
    secret.resize(len);
    return secret;
  }
};

// Each provider derives with its own private key and the other's public one.
TEST_F(EcdhTest, AgreesWithDefaultInBothDirections) {
  for (const char *group : {"P-256", "P-521", "secp256k1"}) {
    SCOPED_TRACE(group);
    PkeyPtr ours = Generate(kRequireAwslc, group);
    PkeyPtr theirs = Generate(kRequireDefault, group);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    std::string by;

    const Bytes by_awslc = Derive(ours.get(), theirs.get(), kRequireAwslc, &by);
    EXPECT_EQ(kProviderName, by);
    const Bytes by_default =
        Derive(theirs.get(), ours.get(), kRequireDefault, &by);
    EXPECT_EQ("default", by);
    ASSERT_FALSE(by_awslc.empty());
    EXPECT_EQ(by_default, by_awslc);
  }
  EXPECT_EQ(0ul, ERR_peek_error()) << "a successful derive left the queue";
}

// The secret's length is default's answer, and a shorter buffer takes its
// leading bytes rather than failing, which is OpenSSL's ECDH contract. A
// duplicate of the context derives the same secret after the original is gone.
TEST_F(EcdhTest, AnswersSizeProbeAndDuplicatesLikeDefault) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  const unsigned char kCanary = 0xa5;

  PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
  PkeyCtxPtr peer_ctx = DeriveCtx(theirs.get(), ours.get(), kRequireDefault);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(peer_ctx);
  size_t len = 0;
  size_t theirs_len = 0;
  ASSERT_GT(EVP_PKEY_derive(ctx.get(), nullptr, &len), 0);
  ASSERT_GT(EVP_PKEY_derive(peer_ctx.get(), nullptr, &theirs_len), 0);
  EXPECT_EQ(theirs_len, len);

  Bytes whole(len, kCanary);
  Bytes truncated(len, kCanary);
  size_t half = len / 2;
  ASSERT_GT(EVP_PKEY_derive(ctx.get(), whole.data(), &len), 0);
  ASSERT_GT(EVP_PKEY_derive(ctx.get(), truncated.data(), &half), 0);
  EXPECT_EQ(len / 2, half);
  EXPECT_EQ(Bytes(whole.begin(), whole.begin() + half),
            Bytes(truncated.begin(), truncated.begin() + half));
  EXPECT_EQ(Bytes(len - half, kCanary),
            Bytes(truncated.begin() + half, truncated.end()));

  PkeyCtxPtr dup(EVP_PKEY_CTX_dup(ctx.get()));
  ASSERT_TRUE(dup);
  ctx.reset();
  Bytes again(len, kCanary);
  ASSERT_GT(EVP_PKEY_derive(dup.get(), again.data(), &len), 0);
  EXPECT_EQ(whole, again);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// The parameters read back as default reports them before a KDF is set, which
// is the state this exchange is permanently in, and every parameter of a key
// derivation function AWS-LC does not implement is refused rather than
// ignored, so no caller takes a raw shared secret for derived bytes.
TEST_F(EcdhTest, ReportsParametersLikeDefaultAndRefusesKdf) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  struct Report {
    int cofactor_mode = -9;
    size_t outlen = 99;
    std::string kdf_type = "<unset>";
    std::string kdf_digest = "<unset>";
  };
  // Every supported curve has cofactor 1, where the mode cannot change the
  // secret, so only what it reports is observable.
  auto report = [&](const char *propq, int set_mode) {
    const bool mine = propq == kRequireAwslc;
    Report out;
    PkeyCtxPtr ctx = DeriveCtx(mine ? ours.get() : theirs.get(),
                               mine ? theirs.get() : ours.get(), propq);
    char kdf_type[32] = {0};
    char kdf_digest[32] = {0};
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
                                 &out.cofactor_mode),
        OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, kdf_type,
                                         sizeof(kdf_type)),
        OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST,
                                         kdf_digest, sizeof(kdf_digest)),
        OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
                                    &out.outlen),
        OSSL_PARAM_construct_end()};
    if (!ctx || EVP_PKEY_CTX_set_ecdh_cofactor_mode(ctx.get(), set_mode) <= 0 ||
        EVP_PKEY_CTX_get_params(ctx.get(), params) <= 0) {
      return out;
    }
    out.kdf_type = kdf_type;
    out.kdf_digest = kdf_digest;
    return out;
  };
  for (int set_mode : {-1, 0, 1}) {
    SCOPED_TRACE(set_mode);
    const Report mine = report(kRequireAwslc, set_mode);
    const Report theirs_report = report(kRequireDefault, set_mode);
    EXPECT_EQ(theirs_report.cofactor_mode, mine.cofactor_mode);
    EXPECT_EQ(theirs_report.kdf_type, mine.kdf_type);
    EXPECT_EQ(theirs_report.kdf_digest, mine.kdf_digest);
    EXPECT_EQ(theirs_report.outlen, mine.outlen);
    EXPECT_NE(-9, mine.cofactor_mode);
  }

  PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_EQ((std::set<std::string>{OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
                                   OSSL_EXCHANGE_PARAM_KDF_TYPE}),
            Names(EVP_PKEY_CTX_settable_params(ctx.get())));
  EXPECT_EQ((std::set<std::string>{
                OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
                OSSL_EXCHANGE_PARAM_KDF_TYPE, OSSL_EXCHANGE_PARAM_KDF_DIGEST,
                OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
                OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_PKEY_CTX_gettable_params(ctx.get())));

  // The empty type, the raw shared secret, is the only one taken.
  char empty[] = "";
  OSSL_PARAM none[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, empty, 0),
      OSSL_PARAM_construct_end()};
  EXPECT_TRUE(EVP_PKEY_CTX_set_params(ctx.get(), none));

  size_t outlen = 32;
  Bytes ukm = {0x30, 0x04, 0x01, 0x02, 0x03, 0x04};
  const OSSL_PARAM kRefused[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE,
                                       const_cast<char *>("X963KDF"), 0),
      OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST,
                                       const_cast<char *>("SHA2-256"), 0),
      OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS,
                                       const_cast<char *>("provider=awslc"), 0),
      OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, &outlen),
      OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, ukm.data(),
                                        ukm.size())};
  for (const OSSL_PARAM &param : kRefused) {
    SCOPED_TRACE(param.key);
    OSSL_PARAM one[] = {param, OSSL_PARAM_construct_end()};
    EXPECT_FALSE(EVP_PKEY_CTX_set_params(ctx.get(), one));
    const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, refused.size());
    EXPECT_EQ(param.key, refused[0].data);
  }
}

// AWS-LC credits a derive on the curves it approves.
// The approved curve stays first: AWS-LC's first-use self-test, which its
// derive runs, would otherwise make the first unapproved one read approved.
TEST_F(EcdhTest, ReportsFipsIndicatorByCurve) {
  const struct {
    const char *group;
    int approved;
  } kCases[] = {{"P-256", kFipsBuild}, {"secp256k1", 0}};
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.group);
    PkeyPtr ours = Generate(kRequireDefault, c.group);
    PkeyPtr theirs = Generate(kRequireDefault, c.group);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    UnapprovedCallCounter unapproved(libctx());

    PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
    ASSERT_TRUE(ctx);
    size_t len = 0;
    ASSERT_GT(EVP_PKEY_derive(ctx.get(), nullptr, &len), 0);
    EXPECT_EQ(0, unapproved.count()) << "a size query was reported";
    Bytes secret(len);
    ASSERT_GT(EVP_PKEY_derive(ctx.get(), secret.data(), &len), 0);
    EXPECT_EQ(c.approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild - c.approved, unapproved.count());
  }
}

// AWS-LC, not the provider, compares the peer's curve with the key's.
TEST_F(EcdhTest, AwslcRefusesPeerOnAnotherCurve) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr other_curve = Generate(kRequireDefault, "P-384");
  ASSERT_TRUE(ours);
  ASSERT_TRUE(other_curve);

  PkeyCtxPtr ctx(
      EVP_PKEY_CTX_new_from_pkey(libctx(), ours.get(), kRequireAwslc));
  ASSERT_TRUE(ctx);
  ASSERT_GT(EVP_PKEY_derive_init(ctx.get()), 0);
  EXPECT_LE(EVP_PKEY_derive_set_peer(ctx.get(), other_curve.get()), 0);
  const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
  ASSERT_FALSE(refused.empty());
  EXPECT_NE(std::string::npos, refused[0].data.find("DIFFERENT_PARAMETERS"))
      << refused[0].data;
}

}  // namespace
}  // namespace awslc_provider_test
