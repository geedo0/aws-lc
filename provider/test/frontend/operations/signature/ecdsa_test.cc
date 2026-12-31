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

constexpr unsigned char kMessage[] = "aws-lc-provider is really awesome";
// The digest every signature here is made over, unless a test names another.
constexpr const char *kDigest = "SHA2-256";
constexpr size_t kDigestSize = 32;

class EcdsaTest : public EcTest {
 protected:
  // EVP_DigestSign by the signer |propq| selects, which |signer| names, into a
  // buffer of exactly EVP_PKEY_get_size bytes.
  Bytes Sign(EVP_PKEY *pkey, const char *propq, const char *md = kDigest,
             std::string *signer = nullptr) {
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX *pctx = nullptr;
    Bytes sig(EVP_PKEY_get_size(pkey));
    size_t len = sig.size();
    if (!ctx ||
        !EVP_DigestSignInit_ex(ctx.get(), &pctx, md, libctx(), propq, pkey,
                               nullptr) ||
        !EVP_DigestSign(ctx.get(), sig.data(), &len, kMessage,
                        sizeof(kMessage))) {
      return {};
    }
    if (signer != nullptr) {
      *signer = ProviderOf(pctx);
    }
    sig.resize(len);
    return sig;
  }

  // EVP_DigestVerify's own return value, or -2 when init fails.
  int Verify(EVP_PKEY *pkey, const char *propq, const Bytes &sig,
             const char *md = kDigest, std::string *verifier = nullptr) {
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX *pctx = nullptr;
    if (!ctx || !EVP_DigestVerifyInit_ex(ctx.get(), &pctx, md, libctx(), propq,
                                         pkey, nullptr)) {
      return -2;
    }
    if (verifier != nullptr) {
      *verifier = ProviderOf(pctx);
    }
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), kMessage,
                            sizeof(kMessage));
  }

  // A prehash context for |init|, one of EVP_PKEY_sign_init and
  // EVP_PKEY_verify_init, with |md| set unless it is NULL.
  PkeyCtxPtr Prehash(EVP_PKEY *pkey, const char *propq,
                     int (*init)(EVP_PKEY_CTX *), const EVP_MD *md) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), pkey, propq));
    if (!ctx || init(ctx.get()) <= 0 ||
        (md != nullptr && EVP_PKEY_CTX_set_signature_md(ctx.get(), md) <= 0)) {
      return nullptr;
    }
    return ctx;
  }

  Bytes Digest() {
    Bytes out(kDigestSize);
    MdPtr md(EVP_MD_fetch(libctx(), kDigest, kRequireDefault));
    if (!md || !EVP_Digest(kMessage, sizeof(kMessage), out.data(), nullptr,
                           md.get(), nullptr)) {
      return {};
    }
    return out;
  }
};

// Every loaded key is default's. It is exported to awslc at init, and its
// EVP_PKEY_get_size, which is all the room a caller may give the signature, is
// default's too.
TEST_F(EcdsaTest, InteroperatesWithDefaultOnEachCurve) {
  for (const char *group : {"P-224", "P-256", "P-384", "P-521", "secp256k1",
                            "brainpoolP320r1", "brainpoolP512r1"}) {
    SCOPED_TRACE(group);
    PkeyPtr key = Generate(kRequireDefault, group);
    ASSERT_TRUE(key);
    std::string signer;
    std::string verifier;

    const Bytes ours = Sign(key.get(), kRequireAwslc, kDigest, &signer);
    ASSERT_FALSE(ours.empty());
    EXPECT_EQ(kProviderName, signer);
    EXPECT_EQ(1, Verify(key.get(), kRequireDefault, ours, kDigest, &verifier));
    EXPECT_EQ("default", verifier);

    const Bytes theirs = Sign(key.get(), kRequireDefault, kDigest, &signer);
    ASSERT_FALSE(theirs.empty());
    EXPECT_EQ("default", signer);
    EXPECT_EQ(1, Verify(key.get(), kRequireAwslc, theirs, kDigest, &verifier));
    EXPECT_EQ(kProviderName, verifier);
  }
  EXPECT_EQ(0ul, ERR_peek_error()) << "a successful signature left the queue";
}

// The prehash slots sign and verify a caller's digest, and hold it to the
// digest that was named, which AWS-LC would not.
TEST_F(EcdsaTest, SignsAndVerifiesPrehash) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  const Bytes digest = Digest();
  ASSERT_FALSE(digest.empty());

  for (const EVP_MD *md :
       {static_cast<const EVP_MD *>(nullptr), EVP_sha256()}) {
    SCOPED_TRACE(md == nullptr ? "no digest" : "SHA2-256");
    PkeyCtxPtr sign = Prehash(key.get(), kRequireAwslc, EVP_PKEY_sign_init, md);
    ASSERT_TRUE(sign);
    size_t len = 0;
    ASSERT_GT(
        EVP_PKEY_sign(sign.get(), nullptr, &len, digest.data(), digest.size()),
        0);
    EXPECT_EQ(static_cast<size_t>(EVP_PKEY_get_size(key.get())), len);
    Bytes sig(len);
    ASSERT_GT(EVP_PKEY_sign(sign.get(), sig.data(), &len, digest.data(),
                            digest.size()),
              0);
    sig.resize(len);
    EXPECT_EQ(1, Verify(key.get(), kRequireDefault, sig));

    PkeyCtxPtr verify =
        Prehash(key.get(), kRequireAwslc, EVP_PKEY_verify_init, md);
    ASSERT_TRUE(verify);
    EXPECT_EQ(1, EVP_PKEY_verify(verify.get(), sig.data(), sig.size(),
                                 digest.data(), digest.size()));
    EXPECT_EQ(0ul, ERR_peek_error());

    // ECDSA uses only as many leading bits as the order has, so a longer input
    // with the same start signs and verifies the same.
    Bytes longer = digest;
    longer.push_back(0);
    len = sig.size();
    EXPECT_EQ(md == nullptr, EVP_PKEY_verify(verify.get(), sig.data(), len,
                                             longer.data(), longer.size()) > 0);
    Bytes out(EVP_PKEY_get_size(key.get()));
    len = out.size();
    EXPECT_EQ(md == nullptr, EVP_PKEY_sign(sign.get(), out.data(), &len,
                                           longer.data(), longer.size()) > 0);
    ERR_clear_error();
  }
}

// Naming no key on a used context keeps its key, under the new digest.
TEST_F(EcdsaTest, ReinitWithoutKeyStartsAgainOnSameKey) {
  PkeyPtr key = Generate(kRequireDefault);
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(key);
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), nullptr, kDigest, libctx(),
                                    kRequireAwslc, key.get(), nullptr));
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA2-384", libctx(),
                                    kRequireAwslc, nullptr, nullptr));
  Bytes sig(EVP_PKEY_get_size(key.get()));
  size_t len = sig.size();
  ASSERT_TRUE(
      EVP_DigestSign(ctx.get(), sig.data(), &len, kMessage, sizeof(kMessage)));
  sig.resize(len);
  EXPECT_EQ(1, Verify(key.get(), kRequireDefault, sig, "SHA2-384"));
}

// With no digest named, a caller may still say how long its input is.
TEST_F(EcdsaTest, HoldsPrehashToItsDeclaredSize) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  PkeyCtxPtr sign =
      Prehash(key.get(), kRequireAwslc, EVP_PKEY_sign_init, nullptr);
  ASSERT_TRUE(sign);
  size_t size = 20;
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, &size),
      OSSL_PARAM_construct_end()};
  ASSERT_TRUE(EVP_PKEY_CTX_set_params(sign.get(), params));

  const Bytes input(size, 0x5c);
  Bytes sig(EVP_PKEY_get_size(key.get()));
  size_t len = sig.size();
  ASSERT_GT(
      EVP_PKEY_sign(sign.get(), sig.data(), &len, input.data(), input.size()),
      0);
  PkeyCtxPtr verify =
      Prehash(key.get(), kRequireDefault, EVP_PKEY_verify_init, nullptr);
  ASSERT_TRUE(verify);
  EXPECT_EQ(1, EVP_PKEY_verify(verify.get(), sig.data(), len, input.data(),
                               input.size()));

  const Bytes longer = Digest();
  len = sig.size();
  EXPECT_LE(
      EVP_PKEY_sign(sign.get(), sig.data(), &len, longer.data(), longer.size()),
      0);
  EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
}

// The parameters read back as default reports them, including the DER
// AlgorithmIdentifier that X.509 and CMS sign under.
TEST_F(EcdsaTest, ReportsParametersLikeDefault) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);

  struct Report {
    std::string digest;
    size_t digest_size = 0;
    unsigned int nonce_type = 99;
    Bytes algorithm_id;
  };
  auto report = [&](const char *propq, const char *md) {
    Report out;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX *pctx = nullptr;
    char digest[32] = {0};
    unsigned char aid[32];
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
                                          aid, sizeof(aid)),
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest,
                                         sizeof(digest)),
        OSSL_PARAM_construct_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE,
                                    &out.digest_size),
        OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE,
                                  &out.nonce_type),
        OSSL_PARAM_construct_end()};
    if (ctx &&
        EVP_DigestSignInit_ex(ctx.get(), &pctx, md, libctx(), propq, key.get(),
                              nullptr) &&
        EVP_PKEY_CTX_get_params(pctx, params)) {
      out.digest = digest;
      out.algorithm_id.assign(aid, aid + params[0].return_size);
    }
    return out;
  };

  // A NULL digest takes the one the key manager names. SHA-1 and SHA-3 sit
  // outside SHA-2's OID arc.
  for (const char *md :
       {static_cast<const char *>(nullptr), "SHA1", "SHA2-384", "SHA3-256"}) {
    SCOPED_TRACE(md == nullptr ? "default digest" : md);
    const Report ours = report(kRequireAwslc, md);
    const Report theirs = report(kRequireDefault, md);
    ASSERT_FALSE(theirs.algorithm_id.empty());
    EXPECT_EQ(theirs.algorithm_id, ours.algorithm_id);
    EXPECT_EQ(theirs.digest, ours.digest);
    EXPECT_EQ(theirs.digest_size, ours.digest_size);
    EXPECT_EQ(theirs.nonce_type, ours.nonce_type);
  }
}

TEST_F(EcdsaTest, DeclaresParamsByOperation) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);

  PkeyCtxPtr prehash =
      Prehash(key.get(), kRequireAwslc, EVP_PKEY_sign_init, nullptr);
  ASSERT_TRUE(prehash);
  EXPECT_EQ((std::set<std::string>{OSSL_SIGNATURE_PARAM_DIGEST,
                                   OSSL_SIGNATURE_PARAM_DIGEST_SIZE,
                                   OSSL_SIGNATURE_PARAM_NONCE_TYPE}),
            Names(EVP_PKEY_CTX_settable_params(prehash.get())));
  EXPECT_EQ(
      (std::set<std::string>{
          OSSL_SIGNATURE_PARAM_ALGORITHM_ID, OSSL_SIGNATURE_PARAM_DIGEST,
          OSSL_SIGNATURE_PARAM_DIGEST_SIZE, OSSL_SIGNATURE_PARAM_NONCE_TYPE,
          OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR}),
      Names(EVP_PKEY_CTX_gettable_params(prehash.get())));

  MdCtxPtr ctx(EVP_MD_CTX_new());
  EVP_PKEY_CTX *pctx = nullptr;
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), &pctx, kDigest, libctx(),
                                    kRequireAwslc, key.get(), nullptr));
  EXPECT_EQ((std::set<std::string>{OSSL_SIGNATURE_PARAM_NONCE_TYPE}),
            Names(EVP_PKEY_CTX_settable_params(pctx)));

  // A digest operation's digest is fixed.
  OSSL_PARAM other[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST,
                                       const_cast<char *>("SHA2-384"), 0),
      OSSL_PARAM_construct_end()};
  EXPECT_FALSE(EVP_PKEY_CTX_set_params(pctx, other));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(OSSL_SIGNATURE_PARAM_DIGEST, ours[0].data);
}

// AWS-LC has no RFC 6979 signing. Ignoring the request would return a random
// signature in place of the reproducible one asked for.
TEST_F(EcdsaTest, RefusesDeterministicNonce) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  PkeyCtxPtr sign =
      Prehash(key.get(), kRequireAwslc, EVP_PKEY_sign_init, EVP_sha256());
  ASSERT_TRUE(sign);

  for (unsigned int nonce_type : {0u, 1u}) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
        OSSL_PARAM_construct_end()};
    EXPECT_EQ(nonce_type == 0, EVP_PKEY_CTX_set_params(sign.get(), params) > 0);
  }
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(OSSL_SIGNATURE_PARAM_NONCE_TYPE, ours[0].data);
}

// Whether a signature fits one byte less than the longest depends on its value,
// so that much room is refused every time.
TEST_F(EcdsaTest, RefusesUndersizedOutput) {
  PkeyPtr key = Generate(kRequireDefault, "P-521");
  ASSERT_TRUE(key);
  const size_t size = EVP_PKEY_get_size(key.get());
  const unsigned char kCanary = 0xa5;
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), nullptr, kDigest, libctx(),
                                    kRequireAwslc, key.get(), nullptr));
  Bytes out(size, kCanary);
  size_t len = size - 1;

  EXPECT_FALSE(
      EVP_DigestSign(ctx.get(), out.data(), &len, kMessage, sizeof(kMessage)));
  EXPECT_EQ(Bytes(size, kCanary), out);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            ours[0].reason());
}

// AWS-LC credits EVP_DigestSign and EVP_DigestVerify by curve and digest. The
// prehash slots report unapproved whatever its counter does.
TEST_F(EcdsaTest, ReportsFipsIndicatorByEntryPoint) {
  const struct {
    const char *group;
    const char *md;
    int sign;
    int verify;
  } kCases[] = {
      {"P-256", "SHA2-256", kFipsBuild, kFipsBuild},
      {"P-256", "SHA1", 0, kFipsBuild},
      {"secp256k1", "SHA2-256", 0, 0},
      {"brainpoolP256r1", "SHA2-256", 0, 0},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(std::string(c.group) + " " + c.md);
    PkeyPtr key = Generate(kRequireDefault, c.group);
    ASSERT_TRUE(key);
    UnapprovedCallCounter unapproved(libctx());

    MdCtxPtr sign(EVP_MD_CTX_new());
    EVP_PKEY_CTX *pctx = nullptr;
    ASSERT_TRUE(sign);
    ASSERT_TRUE(EVP_DigestSignInit_ex(sign.get(), &pctx, c.md, libctx(),
                                      kRequireAwslc, key.get(), nullptr));
    Bytes sig(EVP_PKEY_get_size(key.get()));
    size_t len = sig.size();
    ASSERT_TRUE(EVP_DigestSign(sign.get(), sig.data(), &len, kMessage,
                               sizeof(kMessage)));
    EXPECT_EQ(c.sign, FipsIndicator(pctx));
    EXPECT_EQ(kFipsBuild - c.sign, unapproved.count());

    MdCtxPtr verify(EVP_MD_CTX_new());
    ASSERT_TRUE(verify);
    ASSERT_TRUE(EVP_DigestVerifyInit_ex(verify.get(), &pctx, c.md, libctx(),
                                        kRequireAwslc, key.get(), nullptr));
    ASSERT_EQ(1, EVP_DigestVerify(verify.get(), sig.data(), len, kMessage,
                                  sizeof(kMessage)));
    EXPECT_EQ(c.verify, FipsIndicator(pctx));
    EXPECT_EQ(2 * kFipsBuild - c.sign - c.verify, unapproved.count());
  }

  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  const Bytes digest = Digest();
  ASSERT_FALSE(digest.empty());
  UnapprovedCallCounter unapproved(libctx());
  PkeyCtxPtr sign =
      Prehash(key.get(), kRequireAwslc, EVP_PKEY_sign_init, EVP_sha256());
  ASSERT_TRUE(sign);
  Bytes sig(EVP_PKEY_get_size(key.get()));
  size_t len = sig.size();
  ASSERT_GT(
      EVP_PKEY_sign(sign.get(), sig.data(), &len, digest.data(), digest.size()),
      0);
  EXPECT_EQ(0, FipsIndicator(sign.get()));
  EXPECT_EQ(kFipsBuild, unapproved.count());
  // A parameter change does not approve what already ran.
  ASSERT_GT(EVP_PKEY_CTX_set_signature_md(sign.get(), EVP_sha384()), 0);
  EXPECT_EQ(0, FipsIndicator(sign.get()));

  PkeyCtxPtr verify =
      Prehash(key.get(), kRequireAwslc, EVP_PKEY_verify_init, EVP_sha256());
  ASSERT_TRUE(verify);
  ASSERT_EQ(1, EVP_PKEY_verify(verify.get(), sig.data(), len, digest.data(),
                               digest.size()));
  EXPECT_EQ(0, FipsIndicator(verify.get()));
  EXPECT_EQ(2 * kFipsBuild, unapproved.count());
}

// A wrong signature is 0, not -1, and the reason is AWS-LC's, filed under the
// provider's private library.
TEST_F(EcdsaTest, MismatchReturnsZeroWithAwslcReason) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  const Bytes sig = Sign(key.get(), kRequireAwslc, "SHA2-384");
  ASSERT_FALSE(sig.empty());

  ERR_clear_error();
  EXPECT_EQ(0, Verify(key.get(), kRequireAwslc, sig));
  const std::vector<ErrorRecord> all = DrainErrors();
  ASSERT_EQ(1u, all.size());
  EXPECT_EQ(kProviderName, all[0].library_name());
  EXPECT_NE(std::string::npos, all[0].data.find("MISMATCHED_SIGNATURE"))
      << all[0].data;
}

// AWS-LC, not the provider, decides which digests ECDSA signs.
TEST_F(EcdsaTest, AwslcRefusesDigest) {
  PkeyPtr key = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  EXPECT_TRUE(Sign(key.get(), kRequireAwslc, "MD5").empty());
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_FALSE(ours.empty());
  EXPECT_NE(std::string::npos, ours[0].data.find("INVALID_DIGEST_TYPE"))
      << ours[0].data;
}

// The export of a key awslc cannot represent fails, and libcrypto then signs
// with the provider that made the key.
TEST_F(EcdsaTest, KeysAwslcRefusesAreStillSignedByDefault) {
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), "EC", kRequireDefault));
  EVP_PKEY *raw = nullptr;
  ASSERT_TRUE(ctx);
  ASSERT_GT(EVP_PKEY_keygen_init(ctx.get()), 0);
  ASSERT_GT(EVP_PKEY_CTX_set_group_name(ctx.get(), "P-256"), 0);
  ASSERT_GT(EVP_PKEY_CTX_set_ec_param_enc(ctx.get(), OPENSSL_EC_EXPLICIT_CURVE),
            0);
  ASSERT_GT(EVP_PKEY_generate(ctx.get(), &raw), 0);
  PkeyPtr key(raw);
  std::string signer;
  EXPECT_FALSE(Sign(key.get(), "?provider=awslc", kDigest, &signer).empty());
  EXPECT_EQ("default", signer);
}

}  // namespace
}  // namespace awslc_provider_test
