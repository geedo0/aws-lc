// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/mldsa_test.h"

#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// The reasons AWS-LC raises.
constexpr int kAwslcEvpInvalidSignature = 131;
constexpr int kAwslcEvpInvalidOperation = 114;

// The two ways an application drives an ML-DSA signature, each with its own
// dispatch slots: EVP_DigestSignInit_ex with no digest, and
// EVP_PKEY_sign_message_init.
enum class Entry { kDigest, kMessage };

// Who served an operation, and its FIPS indicator.
struct Served {
  std::string provider;
  int indicator = -1;
};

const Bytes kMessage(100, 'm');

class MlDsaSignatureTest : public MlDsaTest {
 protected:
  static ParamsPtr SigParams(const Bytes &context, bool mu = false) {
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        !OSSL_PARAM_BLD_push_octet_string(bld.get(),
                                          OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          context.data(), context.size()) ||
        (mu &&
         !OSSL_PARAM_BLD_push_int(bld.get(), OSSL_SIGNATURE_PARAM_MU, 1))) {
      return nullptr;
    }
    return ParamsPtr(OSSL_PARAM_BLD_to_param(bld.get()));
  }

  // |pkey|'s signature over |input| by the signature |propq| selects, or empty.
  Bytes Sign(Entry entry, EVP_PKEY *pkey, const char *propq, const Bytes &input,
             const OSSL_PARAM *params, Served *served = nullptr) {
    Bytes sig;
    size_t len = 0;
    if (entry == Entry::kDigest) {
      MdCtxPtr ctx(EVP_MD_CTX_new());
      EVP_PKEY_CTX *pctx = nullptr;
      if (!ctx ||
          !EVP_DigestSignInit_ex(ctx.get(), &pctx, nullptr, libctx(), propq,
                                 pkey, params) ||
          !EVP_DigestSign(ctx.get(), nullptr, &len, input.data(),
                          input.size())) {
        return {};
      }
      sig.resize(len);
      if (!EVP_DigestSign(ctx.get(), sig.data(), &len, input.data(),
                          input.size())) {
        return {};
      }
      Record(pctx, served);
    } else {
      PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), pkey, propq));
      SignaturePtr alg(EVP_SIGNATURE_fetch(libctx(), kMlDsa, propq));
      if (!ctx || !alg ||
          EVP_PKEY_sign_message_init(ctx.get(), alg.get(), params) <= 0 ||
          EVP_PKEY_sign(ctx.get(), nullptr, &len, input.data(), input.size()) <=
              0) {
        return {};
      }
      sig.resize(len);
      if (EVP_PKEY_sign(ctx.get(), sig.data(), &len, input.data(),
                        input.size()) <= 0) {
        return {};
      }
      Record(ctx.get(), served);
    }
    sig.resize(len);
    return sig;
  }

  // The verification result, or -1 when init fails.
  int Verify(Entry entry, EVP_PKEY *pkey, const char *propq, const Bytes &sig,
             const Bytes &input, const OSSL_PARAM *params,
             Served *served = nullptr) {
    int result = -1;
    if (entry == Entry::kDigest) {
      MdCtxPtr ctx(EVP_MD_CTX_new());
      EVP_PKEY_CTX *pctx = nullptr;
      if (!ctx || !EVP_DigestVerifyInit_ex(ctx.get(), &pctx, nullptr, libctx(),
                                           propq, pkey, params)) {
        return -1;
      }
      result = EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), input.data(),
                                input.size());
      Record(pctx, served);
    } else {
      PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx(), pkey, propq));
      SignaturePtr alg(EVP_SIGNATURE_fetch(libctx(), kMlDsa, propq));
      if (!ctx || !alg ||
          EVP_PKEY_verify_message_init(ctx.get(), alg.get(), params) <= 0) {
        return -1;
      }
      result = EVP_PKEY_verify(ctx.get(), sig.data(), sig.size(), input.data(),
                               input.size());
      Record(ctx.get(), served);
    }
    return result;
  }

  // The FIPS 204 message representative of |message| under |context|, computed
  // by default: SHAKE256(SHAKE256(pk, 64) || 0 || len(context) || context ||
  // message, 64).
  Bytes Mu(EVP_PKEY *pkey, const Bytes &context, const Bytes &message) {
    Bytes input = Shake256(Octets(pkey, OSSL_PKEY_PARAM_PUB_KEY));
    input.push_back(0);
    input.push_back(static_cast<unsigned char>(context.size()));
    input.insert(input.end(), context.begin(), context.end());
    input.insert(input.end(), message.begin(), message.end());
    return Shake256(input);
  }

 private:
  static void Record(EVP_PKEY_CTX *ctx, Served *served) {
    if (served != nullptr) {
      served->provider = ProviderOf(ctx);
      served->indicator = FipsIndicator(ctx);
    }
  }

  Bytes Shake256(const Bytes &input) {
    MdPtr md(EVP_MD_fetch(libctx(), "SHAKE256", kRequireDefault));
    MdCtxPtr ctx(EVP_MD_CTX_new());
    Bytes out(64);
    if (!md || !ctx || !EVP_DigestInit_ex2(ctx.get(), md.get(), nullptr) ||
        !EVP_DigestUpdate(ctx.get(), input.data(), input.size()) ||
        !EVP_DigestFinalXOF(ctx.get(), out.data(), out.size())) {
      return {};
    }
    return out;
  }
};

// Through both entry points and in both directions, with the longest context
// string. The peer verifies only under the same one, so a dropped or cut string
// fails.
TEST_F(MlDsaSignatureTest, InteroperatesWithContextString) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  ParamsPtr params = SigParams(Bytes(255, 'c'));
  ParamsPtr shorter = SigParams(Bytes(254, 'c'));
  ASSERT_TRUE(params);
  ASSERT_TRUE(shorter);

  const struct {
    const char *signer;
    const char *signer_name;
    const char *verifier;
    const char *verifier_name;
  } kDirections[] = {
      {kRequireAwslc, kProviderName, kRequireDefault, "default"},
      {kRequireDefault, "default", kRequireAwslc, kProviderName}};
  for (const auto &direction : kDirections) {
    SCOPED_TRACE(direction.signer);
    for (Entry entry : {Entry::kDigest, Entry::kMessage}) {
      SCOPED_TRACE(entry == Entry::kDigest ? "digest" : "message");
      Served served;
      const Bytes sig = Sign(entry, key.get(), direction.signer, kMessage,
                             params.get(), &served);
      ASSERT_FALSE(sig.empty());
      EXPECT_EQ(direction.signer_name, served.provider);
      EXPECT_EQ(1, Verify(entry, key.get(), direction.verifier, sig, kMessage,
                          params.get(), &served));
      EXPECT_EQ(direction.verifier_name, served.provider);
      EXPECT_EQ(0, Verify(entry, key.get(), direction.verifier, sig, kMessage,
                          shorter.get()));
    }
  }
}

// A signature over mu is one over the message mu was computed from, so each
// provider takes mu where the other takes the message.
TEST_F(MlDsaSignatureTest, ExternalMuStandsForTheMessage) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  const Bytes context(5, 'c');
  ParamsPtr as_message = SigParams(context);
  ParamsPtr as_mu = SigParams({}, /*mu=*/true);
  ASSERT_TRUE(as_message);
  ASSERT_TRUE(as_mu);
  const Bytes mu = Mu(key.get(), context, kMessage);
  ASSERT_EQ(64u, mu.size());

  const Bytes ours =
      Sign(Entry::kMessage, key.get(), kRequireAwslc, mu, as_mu.get());
  ASSERT_FALSE(ours.empty());
  EXPECT_EQ(1, Verify(Entry::kMessage, key.get(), kRequireDefault, ours,
                      kMessage, as_message.get()));

  const Bytes theirs = Sign(Entry::kMessage, key.get(), kRequireDefault,
                            kMessage, as_message.get());
  ASSERT_FALSE(theirs.empty());
  EXPECT_EQ(1, Verify(Entry::kMessage, key.get(), kRequireAwslc, theirs, mu,
                      as_mu.get()));
}

// AWS-LC, not the provider, refuses a context string beside mu, which already
// covers it.
TEST_F(MlDsaSignatureTest, AwslcRefusesContextStringBesideMu) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  ParamsPtr params = SigParams(Bytes(5, 'c'), /*mu=*/true);
  ASSERT_TRUE(params);

  ERR_clear_error();
  EXPECT_TRUE(Sign(Entry::kMessage, key.get(), kRequireAwslc, Bytes(64, 0),
                   params.get())
                  .empty());
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(kAwslcLibEvp,
                                                   kAwslcEvpInvalidOperation),
            ours[0].reason());
}

// AWS-LC always signs hedged and always encodes the message. A request for
// anything else fails instead of signing another way.
TEST_F(MlDsaSignatureTest, RefusesParamsAwslcCannotHonor) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  int zero = 0;
  int one = 1;
  Bytes bytes(256, 0x5a);
  const struct {
    OSSL_PARAM param;
    bool signs;
    bool verifies;
  } kCases[] = {
      {OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &one),
       false, true},
      {OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &zero),
       true, true},
      {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,
                                         bytes.data(), 32),
       false, true},
      {OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &zero),
       false, false},
      {OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &one),
       true, true},
      {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                         bytes.data(), 256),
       false, false},
      {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                         nullptr, 5),
       false, false},
      // OpenSSL's own getter would read the pointer this one holds without
      // checking for NULL.
      {OSSL_PARAM_construct_octet_ptr(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                      nullptr, 5),
       false, false},
  };
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.param.key);
    const OSSL_PARAM params[] = {c.param, OSSL_PARAM_construct_end()};
    for (bool signing : {true, false}) {
      SCOPED_TRACE(signing ? "sign" : "verify");
      MdCtxPtr ctx(EVP_MD_CTX_new());
      ASSERT_TRUE(ctx);
      ERR_clear_error();
      const int ok =
          signing
              ? EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, libctx(),
                                      kRequireAwslc, key.get(), params)
              : EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, libctx(),
                                        kRequireAwslc, key.get(), params);
      const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
      if (signing ? c.signs : c.verifies) {
        EXPECT_EQ(1, ok);
        continue;
      }
      EXPECT_EQ(0, ok);
      ASSERT_EQ(1u, ours.size());
      EXPECT_EQ(c.param.key, ours[0].data);
    }
  }

  // Nor can it sign over a digest.
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  EXPECT_FALSE(EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA2-256", libctx(),
                                     kRequireAwslc, key.get(), nullptr));
}

// A duplicate carries the key and params, and a further init with no key keeps
// the key and context string but goes back to signing messages. Default behaves
// the same way.
TEST_F(MlDsaSignatureTest, DuplicateAndReinitKeepWhatDefaultKeeps) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  const Bytes context(5, 'c');
  ParamsPtr with_mu = SigParams({}, /*mu=*/true);
  ParamsPtr with_context = SigParams(context);
  ASSERT_TRUE(with_mu);
  ASSERT_TRUE(with_context);
  const Bytes mu = Mu(key.get(), {}, kMessage);

  for (const char *signer : {kRequireAwslc, kRequireDefault}) {
    SCOPED_TRACE(signer);
    MdCtxPtr original(EVP_MD_CTX_new());
    MdCtxPtr copy(EVP_MD_CTX_new());
    ASSERT_TRUE(original);
    ASSERT_TRUE(copy);
    ASSERT_TRUE(EVP_DigestSignInit_ex(original.get(), nullptr, nullptr,
                                      libctx(), signer, key.get(),
                                      with_mu.get()));
    ASSERT_TRUE(EVP_MD_CTX_copy_ex(copy.get(), original.get()));
    original.reset();
    Bytes sig(EVP_PKEY_get_size(key.get()));
    size_t len = sig.size();
    ASSERT_TRUE(
        EVP_DigestSign(copy.get(), sig.data(), &len, mu.data(), mu.size()));
    EXPECT_EQ(1, Verify(Entry::kDigest, key.get(), kRequireDefault, sig,
                        kMessage, nullptr));

    ASSERT_TRUE(EVP_DigestSignInit_ex(copy.get(), nullptr, nullptr, libctx(),
                                      signer, nullptr, with_context.get()));
    ASSERT_TRUE(EVP_DigestSignInit_ex(copy.get(), nullptr, nullptr, libctx(),
                                      signer, nullptr, nullptr));
    len = sig.size();
    ASSERT_TRUE(EVP_DigestSign(copy.get(), sig.data(), &len, kMessage.data(),
                               kMessage.size()));
    EXPECT_EQ(1, Verify(Entry::kDigest, key.get(), kRequireDefault, sig,
                        kMessage, with_context.get()));
  }
}

TEST_F(MlDsaSignatureTest, DeclaresParams) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  MdCtxPtr ctx(EVP_MD_CTX_new());
  EVP_PKEY_CTX *pctx = nullptr;
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), &pctx, nullptr, libctx(),
                                    kRequireAwslc, key.get(), nullptr));
  EXPECT_EQ((std::set<std::string>{OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                   OSSL_SIGNATURE_PARAM_MU,
                                   OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,
                                   OSSL_SIGNATURE_PARAM_DETERMINISTIC}),
            Names(EVP_PKEY_CTX_settable_params(pctx)));
  // This route, the CLI's -pkeyopt, takes only a declared name.
  EXPECT_EQ(1, EVP_PKEY_CTX_ctrl_str(pctx, "message-encoding", "1"));
  EXPECT_EQ(1, EVP_PKEY_CTX_ctrl_str(pctx, "deterministic", "0"));
  EXPECT_NE(1, EVP_PKEY_CTX_ctrl_str(pctx, "deterministic", "1"));
  ERR_clear_error();
  EXPECT_EQ(
      (std::set<std::string>{OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
                             OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR}),
      Names(EVP_PKEY_CTX_gettable_params(pctx)));
}

// X.509 picks no digest, writes the algorithm identifier the signature reports,
// and signs in one call. Every parameter set crosses in both directions.
TEST_F(MlDsaSignatureTest, CertificatesCrossProviders) {
  for (const char *name : {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
    SCOPED_TRACE(name);
    X509_ALGOR *algorithms[2] = {nullptr, nullptr};
    const char *const kProviders[] = {kRequireAwslc, kRequireDefault};
    for (int i = 0; i < 2; i++) {
      SCOPED_TRACE(kProviders[i]);
      PkeyPtr key = Generate(kProviders[i], nullptr, name);
      ASSERT_TRUE(key);
      X509Ptr cert(X509_new_ex(libctx(), kProviders[i]));
      ASSERT_TRUE(cert);
      ASSERT_TRUE(X509_set_version(cert.get(), X509_VERSION_3));
      ASSERT_TRUE(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1));
      ASSERT_TRUE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0));
      ASSERT_TRUE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600));
      ASSERT_TRUE(X509_set_pubkey(cert.get(), key.get()));
      ASSERT_GT(X509_sign(cert.get(), key.get(), nullptr), 0);

      unsigned char *der = nullptr;
      const int der_len = i2d_X509(cert.get(), &der);
      ASSERT_GT(der_len, 0);
      X509 *parsed = X509_new_ex(libctx(), kProviders[1 - i]);
      const unsigned char *data = der;
      ASSERT_TRUE(d2i_X509(&parsed, &data, der_len));
      X509Ptr theirs(parsed);
      OPENSSL_free(der);
      EXPECT_EQ(1, X509_verify(theirs.get(), key.get()));

      const X509_ALGOR *algorithm = nullptr;
      X509_get0_signature(nullptr, &algorithm, theirs.get());
      algorithms[i] = X509_ALGOR_dup(algorithm);
    }
    // Equal down to the absent parameters.
    EXPECT_EQ(0, X509_ALGOR_cmp(algorithms[0], algorithms[1]));
    X509_ALGOR_free(algorithms[0]);
    X509_ALGOR_free(algorithms[1]);
  }
}

// The size probe answers without signing, and a short buffer fails and is left
// as it was.
TEST_F(MlDsaSignatureTest, RefusesUndersizedOutput) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  MdCtxPtr ctx(EVP_MD_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, libctx(),
                                    kRequireAwslc, key.get(), nullptr));
  size_t len = 0;
  ASSERT_TRUE(EVP_DigestSign(ctx.get(), nullptr, &len, kMessage.data(),
                             kMessage.size()));
  ASSERT_EQ(static_cast<size_t>(EVP_PKEY_get_size(key.get())), len);

  len--;
  Bytes out(len + 16, 0xa5);
  EXPECT_FALSE(EVP_DigestSign(ctx.get(), out.data(), &len, kMessage.data(),
                              kMessage.size()));
  EXPECT_EQ(Bytes(out.size(), 0xa5), out);
  EXPECT_FALSE(ProviderErrors(DrainErrors()).empty());
}

// AWS-LC approves ML-DSA over a message and over mu alike.
TEST_F(MlDsaSignatureTest, ReportsFipsIndicatorByEntryPoint) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  UnapprovedCallCounter unapproved(libctx());
  ParamsPtr with_mu = SigParams({}, /*mu=*/true);
  ASSERT_TRUE(with_mu);

  const struct {
    const char *name;
    Entry entry;
    const OSSL_PARAM *params;
    Bytes input;
  } kEntries[] = {
      {"digest", Entry::kDigest, nullptr, kMessage},
      {"message", Entry::kMessage, nullptr, kMessage},
      {"mu", Entry::kMessage, with_mu.get(), Bytes(64, 'u')},
  };
  for (const auto &e : kEntries) {
    SCOPED_TRACE(e.name);
    Served sign, verify;
    const Bytes sig =
        Sign(e.entry, key.get(), kRequireAwslc, e.input, e.params, &sign);
    ASSERT_FALSE(sig.empty());
    EXPECT_EQ(1, Verify(e.entry, key.get(), kRequireAwslc, sig, e.input,
                        e.params, &verify));
    EXPECT_EQ(kFipsBuild, sign.indicator);
    EXPECT_EQ(kFipsBuild, verify.indicator);
  }
  EXPECT_EQ(0, unapproved.count());
}

TEST_F(MlDsaSignatureTest, MismatchReturnsZeroWithAwslcReason) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  const Bytes sig =
      Sign(Entry::kDigest, key.get(), kRequireAwslc, kMessage, nullptr);
  ASSERT_FALSE(sig.empty());
  EXPECT_EQ(0ul, ERR_peek_error()) << "a successful sign left the queue dirty";

  EXPECT_EQ(0, Verify(Entry::kDigest, key.get(), kRequireAwslc, sig,
                      Bytes(99, 'm'), nullptr));
  const std::vector<ErrorRecord> all = DrainErrors();
  const std::vector<ErrorRecord> ours = ProviderErrors(all);
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(kAwslcLibEvp,
                                                   kAwslcEvpInvalidSignature),
            ours[0].reason());
  EXPECT_EQ(all.size(), ours.size()) << "a record escaped the private library";
}

}  // namespace
}  // namespace awslc_provider_test
