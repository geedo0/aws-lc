// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/kdfs/kdfs_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

constexpr char kHkdf[] = "HKDF";
constexpr char kKey[] = "input keying material";
constexpr char kSalt[] = "salt";

// How the provider tags AWS-LC's reasons.
constexpr int kAwslcLibHkdf = 31;
constexpr int kAwslcHkdfOutputTooLarge = 100;

using HkdfTest = KdfTest;

KdfParams Inputs() {
  return KdfParams()
      .Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
      .Octets(OSSL_KDF_PARAM_KEY, kKey)
      .Octets(OSSL_KDF_PARAM_SALT, kSalt)
      .Octets(OSSL_KDF_PARAM_INFO, "in")
      .Octets(OSSL_KDF_PARAM_INFO, "fo");
}

TEST_F(HkdfTest, DeclaresParams) {
  KdfPtr kdf = Fetch(kHkdf, kRequireAwslc);
  ASSERT_TRUE(kdf);
  EXPECT_EQ((std::set<std::string>{OSSL_KDF_PARAM_SIZE, OSSL_KDF_PARAM_INFO,
                                   OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR}),
            Names(EVP_KDF_gettable_ctx_params(kdf.get())));
  EXPECT_EQ(
      (std::set<std::string>{OSSL_KDF_PARAM_MODE, OSSL_KDF_PARAM_PROPERTIES,
                             OSSL_KDF_PARAM_DIGEST, OSSL_KDF_PARAM_KEY,
                             OSSL_KDF_PARAM_SALT, OSSL_KDF_PARAM_INFO}),
      Names(EVP_KDF_settable_ctx_params(kdf.get())));
}

// Every mode in both of its spellings, and inputs that are absent or empty.
TEST_F(HkdfTest, MatchesDefault) {
  const struct {
    const char *description;
    KdfParams params;
  } kCases[] = {
      {"mode unset", Inputs()},
      {"extract and expand",
       Inputs().Utf8(OSSL_KDF_PARAM_MODE, "extract_and_expand")},
      {"extract", Inputs().Utf8(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY")},
      {"extract by number",
       Inputs().Int(OSSL_KDF_PARAM_MODE, EVP_KDF_HKDF_MODE_EXTRACT_ONLY)},
      {"expand", Inputs().Utf8(OSSL_KDF_PARAM_MODE, "EXPAND_ONLY")},
      {"expand by number",
       Inputs().Int(OSSL_KDF_PARAM_MODE, EVP_KDF_HKDF_MODE_EXPAND_ONLY)},
      {"no salt or info", KdfParams()
                              .Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
                              .Octets(OSSL_KDF_PARAM_KEY, kKey)},
      {"empty inputs", KdfParams()
                           .Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
                           .Octets(OSSL_KDF_PARAM_KEY, "")
                           .Octets(OSSL_KDF_PARAM_SALT, "")
                           .Octets(OSSL_KDF_PARAM_INFO, "")},
  };
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.description);
    const Bytes expected = Derive(kHkdf, kRequireDefault, test.params, 32);
    ASSERT_FALSE(expected.empty());
    EXPECT_EQ(expected, Derive(kHkdf, kRequireAwslc, test.params, 32));
    EXPECT_EQ(0ul, ERR_peek_error());
  }
}

// Inputs set one call at a time survive a dup and later derives, a second info
// replaces the first, and reset forgets them all.
TEST_F(HkdfTest, HoldsInputsUntilReset) {
  const Bytes expected = Derive(kHkdf, kRequireDefault, Inputs(), 42);
  ASSERT_FALSE(expected.empty());

  KdfCtxPtr ctx = NewCtx(kHkdf, kRequireAwslc);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_KDF_CTX_set_params(
      ctx.get(), KdfParams().Octets(OSSL_KDF_PARAM_INFO, "replaced").get()));
  for (KdfParams params :
       {KdfParams()
            .Octets(OSSL_KDF_PARAM_INFO, "in")
            .Octets(OSSL_KDF_PARAM_INFO, "fo"),
        KdfParams().Octets(OSSL_KDF_PARAM_SALT, kSalt),
        KdfParams().Octets(OSSL_KDF_PARAM_KEY, kKey),
        KdfParams().Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")}) {
    ASSERT_TRUE(EVP_KDF_CTX_set_params(ctx.get(), params.get()));
  }
  KdfCtxPtr copy(EVP_KDF_CTX_dup(ctx.get()));
  ASSERT_TRUE(copy);
  EXPECT_EQ(expected, Derive(ctx.get(), nullptr, expected.size()));
  EXPECT_EQ(expected, Derive(ctx.get(), nullptr, expected.size()));

  EVP_KDF_CTX_reset(ctx.get());
  EXPECT_TRUE(Derive(ctx.get(), nullptr, expected.size()).empty());
  EXPECT_EQ(expected, Derive(copy.get(), nullptr, expected.size()));
}

// Default's EVP_PKEY_HKDF drives whichever HKDF its library context prefers.
// EVP_PKEY_CTX_add1_hkdf_info reads the info back to extend it.
TEST_F(HkdfTest, ServesEvpPkeyDerive) {
  const Bytes expected = Derive(kHkdf, kRequireDefault, Inputs(), 42);
  ASSERT_FALSE(expected.empty());

  struct PreferAwslc {
    explicit PreferAwslc(OSSL_LIB_CTX *libctx) : libctx(libctx) {
      EVP_set_default_properties(libctx, kPreferAwslc);
    }
    ~PreferAwslc() { EVP_set_default_properties(libctx, ""); }
    OSSL_LIB_CTX *libctx;
  } prefer(libctx());
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), kHkdf, nullptr));
  ASSERT_TRUE(ctx);
  const auto *key = reinterpret_cast<const unsigned char *>(kKey);
  const auto *salt = reinterpret_cast<const unsigned char *>(kSalt);
  const auto *info = reinterpret_cast<const unsigned char *>("info");
  MdPtr md(EVP_MD_fetch(libctx(), "SHA2-256", nullptr));
  ASSERT_TRUE(md);
  ASSERT_GT(EVP_PKEY_derive_init(ctx.get()), 0);
  ASSERT_GT(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), md.get()), 0);
  ASSERT_GT(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), key, strlen(kKey)), 0);
  ASSERT_GT(EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt, strlen(kSalt)), 0);
  ASSERT_GT(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info, 2), 0);
  ASSERT_GT(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info + 2, 2), 0);
  Bytes out(expected.size());
  size_t len = out.size();
  ASSERT_GT(EVP_PKEY_derive(ctx.get(), out.data(), &len), 0);
  EXPECT_EQ(expected, out);
  // Default's HKDF has no indicator, so an answer attributes the derive.
  EXPECT_EQ(kFipsBuild, FipsIndicator(ctx.get()));
  EXPECT_EQ(0ul, ERR_peek_error());
}

// Extract's output is the whole digest, whatever length the caller gives.
TEST_F(HkdfTest, ExtractRequiresTheDigestLength) {
  KdfCtxPtr ctx = NewCtx(kHkdf, kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_EQ(SIZE_MAX, EVP_KDF_CTX_get_kdf_size(ctx.get()));
  ASSERT_TRUE(EVP_KDF_CTX_set_params(
      ctx.get(),
      Inputs().Int(OSSL_KDF_PARAM_MODE, EVP_KDF_HKDF_MODE_EXTRACT_ONLY).get()));
  EXPECT_EQ(32u, EVP_KDF_CTX_get_kdf_size(ctx.get()));

  const Bytes untouched(33, 0xa5);
  Bytes out = untouched;
  EXPECT_FALSE(EVP_KDF_derive(ctx.get(), out.data(), 31, nullptr));
  std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            ours[0].reason());
  EXPECT_FALSE(EVP_KDF_derive(ctx.get(), out.data(), 33, nullptr));
  EXPECT_EQ(untouched, out);
}

TEST_F(HkdfTest, OversizedOutputReportsAwslcReason) {
  KdfCtxPtr ctx = NewCtx(kHkdf, kRequireAwslc);
  ASSERT_TRUE(ctx);
  EXPECT_TRUE(Derive(ctx.get(), Inputs().get(), 255 * 32 + 1).empty());
  const std::vector<ErrorRecord> all = DrainErrors();
  const std::vector<ErrorRecord> ours = ProviderErrors(all);
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(kAwslcLibHkdf,
                                                   kAwslcHkdfOutputTooLarge),
            ours[0].reason());
  EXPECT_EQ(all.size(), ours.size()) << "a record escaped the private library";
}

// AWS-LC's verdict on each mode. An absent salt is approved and an empty one is
// not, so the two must reach AWS-LC as different values.
TEST_F(HkdfTest, ReportsFipsIndicatorByMode) {
  const KdfParams base = KdfParams()
                             .Utf8(OSSL_KDF_PARAM_DIGEST, "SHA2-256")
                             .Octets(OSSL_KDF_PARAM_KEY, kKey);
  const auto with = [&](int mode) {
    return KdfParams(base).Int(OSSL_KDF_PARAM_MODE, mode);
  };
  const struct {
    const char *description;
    KdfParams params;
    int approved;
  } kCases[] = {
      {"salt and info", Inputs(), 1},
      {"absent salt", KdfParams(base).Octets(OSSL_KDF_PARAM_INFO, "info"), 1},
      {"empty salt",
       KdfParams(base)
           .Octets(OSSL_KDF_PARAM_SALT, "")
           .Octets(OSSL_KDF_PARAM_INFO, "info"),
       0},
      {"absent info", KdfParams(base).Octets(OSSL_KDF_PARAM_SALT, kSalt), 0},
      {"expand", with(EVP_KDF_HKDF_MODE_EXPAND_ONLY), 1},
      {"extract", with(EVP_KDF_HKDF_MODE_EXTRACT_ONLY), 0},
  };
  KdfCtxPtr ctx = NewCtx(kHkdf, kRequireAwslc);
  ASSERT_TRUE(ctx);
  for (const auto &test : kCases) {
    SCOPED_TRACE(test.description);
    EVP_KDF_CTX_reset(ctx.get());
    UnapprovedCallCounter unapproved(libctx());
    KdfParams params = test.params;
    ASSERT_FALSE(Derive(ctx.get(), params.get(), 32).empty());
    EXPECT_EQ(kFipsBuild && test.approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild && !test.approved, unapproved.count());
  }
}

}  // namespace
}  // namespace awslc_provider_test
