// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ec_test.h"

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <memory>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

constexpr unsigned char kCanary = 0xa5;

struct X509Deleter {
  void operator()(X509 *x509) const { X509_free(x509); }
};
struct CmsDeleter {
  void operator()(CMS_ContentInfo *cms) const { CMS_ContentInfo_free(cms); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using CmsPtr = std::unique_ptr<CMS_ContentInfo, CmsDeleter>;

// What a caller of the X9.63 KDF sets.
struct Kdf {
  const EVP_MD *md;
  size_t outlen;
  Bytes ukm;
};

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

  static bool SetUkm(EVP_PKEY_CTX *ctx, const Bytes &ukm) {
    void *owned = OPENSSL_memdup(ukm.data(), ukm.size());
    if (owned != nullptr &&
        EVP_PKEY_CTX_set0_ecdh_kdf_ukm(ctx, static_cast<unsigned char *>(owned),
                                       static_cast<int>(ukm.size())) > 0) {
      return true;
    }
    OPENSSL_free(owned);
    return false;
  }

  static bool SetKdf(EVP_PKEY_CTX *ctx, const Kdf &kdf) {
    return EVP_PKEY_CTX_set_ecdh_kdf_type(ctx, EVP_PKEY_ECDH_KDF_X9_63) > 0 &&
           EVP_PKEY_CTX_set_ecdh_kdf_md(ctx, kdf.md) > 0 &&
           EVP_PKEY_CTX_set_ecdh_kdf_outlen(ctx, static_cast<int>(kdf.outlen)) >
               0 &&
           (kdf.ukm.empty() || SetUkm(ctx, kdf.ukm));
  }
};

// Each provider derives with its own private key and the other's public one.
TEST_F(EcdhTest, AgreesWithDefaultInBothDirections) {
  for (const char *group : {"P-256", "P-521", "secp256k1", "brainpoolP320r1"}) {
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

// Every parameter reads back as default reports it, with and without a KDF.
TEST_F(EcdhTest, ReportsParametersLikeDefault) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  struct Report {
    int cofactor_mode = -9;
    size_t outlen = 99;
    std::string kdf_type = "<unset>";
    std::string kdf_digest = "<unset>";
    Bytes ukm;
  };
  // Every supported curve has cofactor 1, where the mode cannot change the
  // secret, so only what it reports is observable.
  auto report = [&](const char *propq, int set_mode, const Kdf *kdf) {
    const bool mine = propq == kRequireAwslc;
    Report out;
    PkeyCtxPtr ctx = DeriveCtx(mine ? ours.get() : theirs.get(),
                               mine ? theirs.get() : ours.get(), propq);
    char kdf_type[32] = {0};
    char kdf_digest[32] = {0};
    void *ukm = nullptr;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE,
                                 &out.cofactor_mode),
        OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, kdf_type,
                                         sizeof(kdf_type)),
        OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST,
                                         kdf_digest, sizeof(kdf_digest)),
        OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
                                    &out.outlen),
        OSSL_PARAM_construct_octet_ptr(OSSL_EXCHANGE_PARAM_KDF_UKM, &ukm, 0),
        OSSL_PARAM_construct_end()};
    if (!ctx || EVP_PKEY_CTX_set_ecdh_cofactor_mode(ctx.get(), set_mode) <= 0 ||
        (kdf != nullptr && !SetKdf(ctx.get(), *kdf)) ||
        EVP_PKEY_CTX_get_params(ctx.get(), params) <= 0) {
      return out;
    }
    out.kdf_type = kdf_type;
    out.kdf_digest = kdf_digest;
    const unsigned char *bytes = static_cast<const unsigned char *>(ukm);
    out.ukm.assign(bytes, bytes + params[4].return_size);
    return out;
  };
  const Kdf kdf = {EVP_sha384(), 40, {1, 2, 3}};
  const struct {
    int cofactor_mode;
    const Kdf *kdf;
  } kCases[] = {{-1, nullptr}, {0, nullptr}, {1, nullptr}, {1, &kdf}};
  for (const auto &c : kCases) {
    SCOPED_TRACE(std::to_string(c.cofactor_mode) +
                 (c.kdf != nullptr ? " with a KDF" : ""));
    const Report mine = report(kRequireAwslc, c.cofactor_mode, c.kdf);
    const Report theirs_report =
        report(kRequireDefault, c.cofactor_mode, c.kdf);
    EXPECT_EQ(theirs_report.cofactor_mode, mine.cofactor_mode);
    EXPECT_EQ(theirs_report.kdf_type, mine.kdf_type);
    EXPECT_EQ(theirs_report.kdf_digest, mine.kdf_digest);
    EXPECT_EQ(theirs_report.outlen, mine.outlen);
    EXPECT_EQ(theirs_report.ukm, mine.ukm);
    EXPECT_NE(-9, mine.cofactor_mode);
  }

  PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
  PkeyCtxPtr peer_ctx = DeriveCtx(theirs.get(), ours.get(), kRequireDefault);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(peer_ctx);
  EXPECT_EQ(Names(EVP_PKEY_CTX_settable_params(peer_ctx.get())),
            Names(EVP_PKEY_CTX_settable_params(ctx.get())));
  std::set<std::string> gettable =
      Names(EVP_PKEY_CTX_gettable_params(peer_ctx.get()));
  gettable.insert(OSSL_EXCHANGE_PARAM_FIPS_APPROVED_INDICATOR);
  EXPECT_EQ(gettable, Names(EVP_PKEY_CTX_gettable_params(ctx.get())));
}

// The KDF's inputs each reach AWS-LC, a second UKM replaces the first, and a
// duplicate keeps them all. Its output is never approved, although the ECDH
// inside it is.
TEST_F(EcdhTest, DerivesThroughX963KdfLikeDefault) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  const Bytes ukm = {0x30, 0x04, 0x01, 0x02, 0x03, 0x04};
  const Kdf kCases[] = {
      {EVP_sha1(), 20, ukm}, {EVP_sha256(), 100, ukm}, {EVP_sha512(), 16, {}}};
  for (const Kdf &kdf : kCases) {
    SCOPED_TRACE(EVP_MD_get0_name(kdf.md));
    PkeyCtxPtr theirs_ctx =
        DeriveCtx(theirs.get(), ours.get(), kRequireDefault);
    ASSERT_TRUE(theirs_ctx);
    ASSERT_TRUE(SetKdf(theirs_ctx.get(), kdf));
    Bytes expected(kdf.outlen);
    size_t len = expected.size();
    ASSERT_GT(EVP_PKEY_derive(theirs_ctx.get(), expected.data(), &len), 0);

    UnapprovedCallCounter unapproved(libctx());
    PkeyCtxPtr original = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
    ASSERT_TRUE(original);
    ASSERT_TRUE(SetKdf(original.get(), kdf));
    if (!kdf.ukm.empty()) {
      // A caller may trim a UKM through the pointer the context gave it.
      Bytes longer = kdf.ukm;
      longer.push_back(0x77);
      ASSERT_TRUE(SetUkm(original.get(), longer));
      void *held = nullptr;
      OSSL_PARAM get[] = {
          OSSL_PARAM_construct_octet_ptr(OSSL_EXCHANGE_PARAM_KDF_UKM, &held, 0),
          OSSL_PARAM_construct_end()};
      ASSERT_GT(EVP_PKEY_CTX_get_params(original.get(), get), 0);
      ASSERT_EQ(longer.size(), get[0].return_size);
      OSSL_PARAM trimmed[] = {
          OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, held,
                                            kdf.ukm.size()),
          OSSL_PARAM_construct_end()};
      ASSERT_GT(EVP_PKEY_CTX_set_params(original.get(), trimmed), 0);
    }
    PkeyCtxPtr ctx(EVP_PKEY_CTX_dup(original.get()));
    ASSERT_TRUE(ctx);
    original.reset();
    len = 0;
    ASSERT_GT(EVP_PKEY_derive(ctx.get(), nullptr, &len), 0);
    EXPECT_EQ(kdf.outlen, len);
    EXPECT_EQ(0, unapproved.count()) << "a size query was reported";
    Bytes derived(len + 8, kCanary);
    len = derived.size();
    ASSERT_GT(EVP_PKEY_derive(ctx.get(), derived.data(), &len), 0);
    EXPECT_EQ(kdf.outlen, len);
    expected.resize(derived.size(), kCanary);
    EXPECT_EQ(expected, derived);
    EXPECT_EQ(0, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild, unapproved.count());
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// A KDF this exchange cannot run yields nothing, never the raw shared secret.
TEST_F(EcdhTest, RefusesKdfWithoutItsInputs) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  size_t outlen = 32;
  const OSSL_PARAM type = OSSL_PARAM_construct_utf8_string(
      OSSL_EXCHANGE_PARAM_KDF_TYPE, const_cast<char *>("X963KDF"), 0);
  const OSSL_PARAM digest = OSSL_PARAM_construct_utf8_string(
      OSSL_EXCHANGE_PARAM_KDF_DIGEST, const_cast<char *>("SHA2-256"), 0);
  const OSSL_PARAM length =
      OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, &outlen);
  const OSSL_PARAM end = OSSL_PARAM_construct_end();
  const struct {
    std::vector<OSSL_PARAM> params;
    size_t out_size;
    // Zero for a refusal that is AWS-LC's own.
    unsigned long reason;
    const char *detail;
  } kCases[] = {
      {{type, length, end},
       32,
       AWSLC_PROV_R_INVALID_PARAMETER,
       OSSL_EXCHANGE_PARAM_KDF_DIGEST},
      {{type, digest, end}, 32, 0, "passed a null parameter"},
      {{type, digest, length, end},
       31,
       AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
       "ECDH"},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.detail);
    PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_PKEY_CTX_set_params(ctx.get(), c.params.data()), 0);
    Bytes out(c.out_size, kCanary);
    size_t len = out.size();
    EXPECT_LE(EVP_PKEY_derive(ctx.get(), out.data(), &len), 0);
    EXPECT_EQ(Bytes(c.out_size, kCanary), out);
    const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
    ASSERT_FALSE(refused.empty());
    if (c.reason != 0) {
      EXPECT_EQ(c.reason, refused[0].reason());
    }
    EXPECT_NE(std::string::npos, refused[0].data.find(c.detail))
        << refused[0].data;
  }

  const OSSL_PARAM kUnsettable[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE,
                                       const_cast<char *>("X942KDF-ASN1"), 0),
      OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, nullptr,
                                        8),
      OSSL_PARAM_construct_octet_ptr(OSSL_EXCHANGE_PARAM_KDF_UKM, nullptr, 8)};
  for (const OSSL_PARAM &param : kUnsettable) {
    SCOPED_TRACE(std::string(param.key) + "/" +
                 std::to_string(param.data_type));
    PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
    ASSERT_TRUE(ctx);
    OSSL_PARAM one[] = {param, end};
    EXPECT_LE(EVP_PKEY_CTX_set_params(ctx.get(), one), 0);
    const std::vector<ErrorRecord> refused = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, refused.size());
    EXPECT_EQ(param.key, refused[0].data);
  }
}

// An application that vetoes the unapproved KDF gets none of its output.
TEST_F(EcdhTest, VetoWithholdsKdfOutput) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS provider asks";
  }
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  PkeyCtxPtr ctx = DeriveCtx(ours.get(), theirs.get(), kRequireAwslc);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(SetKdf(ctx.get(), {EVP_sha256(), 32, {}}));

  Bytes out(32, kCanary);
  size_t len = out.size();
  OSSL_INDICATOR_set_callback(libctx(), [](const char *, const char *,
                                           const OSSL_PARAM[]) { return 0; });
  const int ret = EVP_PKEY_derive(ctx.get(), out.data(), &len);
  OSSL_INDICATOR_set_callback(libctx(), nullptr);
  EXPECT_LE(ret, 0);
  EXPECT_EQ(Bytes(32, 0), out);
}

// A CMS message to an EC recipient always asks the exchange for the X9.63 KDF.
// Each provider opens what the other sealed.
TEST_F(EcdhTest, CmsToEcRecipientCrossesProviders) {
  const Bytes kMessage = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
  PkeyPtr key = Generate(kRequireDefault, "P-384");
  ASSERT_TRUE(key);
  X509Ptr cert(X509_new_ex(libctx(), nullptr));
  ASSERT_TRUE(cert);
  ASSERT_TRUE(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1));
  ASSERT_TRUE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0));
  ASSERT_TRUE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600));
  ASSERT_TRUE(X509_set_pubkey(cert.get(), key.get()));
  ASSERT_GT(X509_sign(cert.get(), key.get(), EVP_sha256()), 0);
  std::unique_ptr<STACK_OF(X509), void (*)(STACK_OF(X509) *)> recipients(
      sk_X509_new_null(), [](STACK_OF(X509) *s) { sk_X509_free(s); });
  ASSERT_TRUE(recipients);
  ASSERT_TRUE(sk_X509_push(recipients.get(), cert.get()));

  const char *const kLegs[][2] = {{kRequireAwslc, kRequireDefault},
                                  {kRequireDefault, kRequireAwslc}};
  for (const auto &leg : kLegs) {
    SCOPED_TRACE(std::string("sealed with ") + leg[0]);
    BioPtr message(
        BIO_new_mem_buf(kMessage.data(), static_cast<int>(kMessage.size())));
    BioPtr wire(BIO_new(BIO_s_mem()));
    BioPtr opened(BIO_new(BIO_s_mem()));
    ASSERT_TRUE(message);
    ASSERT_TRUE(wire);
    ASSERT_TRUE(opened);
    CmsPtr sealed(CMS_encrypt_ex(recipients.get(), message.get(),
                                 EVP_aes_256_cbc(), CMS_BINARY, libctx(),
                                 leg[0]));
    ASSERT_TRUE(sealed);
    ASSERT_TRUE(i2d_CMS_bio(wire.get(), sealed.get()));

    CMS_ContentInfo *parsed = CMS_ContentInfo_new_ex(libctx(), leg[1]);
    ASSERT_NE(nullptr, parsed);
    ASSERT_NE(nullptr, d2i_CMS_bio(wire.get(), &parsed));
    CmsPtr received(parsed);
    ASSERT_TRUE(CMS_decrypt(received.get(), key.get(), cert.get(), nullptr,
                            opened.get(), CMS_BINARY));
    Bytes plaintext(kMessage.size() + 1);
    const int read = BIO_read(opened.get(), plaintext.data(),
                              static_cast<int>(plaintext.size()));
    ASSERT_GT(read, 0);
    plaintext.resize(static_cast<size_t>(read));
    EXPECT_EQ(kMessage, plaintext);
  }
}

// AWS-LC credits a derive on the curves it approves.
// The approved curve stays first: AWS-LC's first-use self-test, which its
// derive runs, would otherwise make the first unapproved one read approved.
TEST_F(EcdhTest, ReportsFipsIndicatorByCurve) {
  const struct {
    const char *group;
    int approved;
  } kCases[] = {
      {"P-256", kFipsBuild}, {"secp256k1", 0}, {"brainpoolP256r1", 0}};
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
