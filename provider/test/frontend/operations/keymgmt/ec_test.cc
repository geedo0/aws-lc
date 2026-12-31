// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ec_test.h"

#include <openssl/bn.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/encoder.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include <algorithm>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// Param values by name, printable.
using Values = std::map<std::string, std::string>;

std::string Printable(const OSSL_PARAM *p) {
  switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
    case OSSL_PARAM_UNSIGNED_INTEGER: {
      BIGNUM *bn = nullptr;
      if (!OSSL_PARAM_get_BN(p, &bn)) {
        return "<unreadable>";
      }
      char *hex = BN_bn2hex(bn);
      std::string out = hex;
      OPENSSL_free(hex);
      BN_free(bn);
      return out;
    }
    case OSSL_PARAM_UTF8_STRING:
      return static_cast<const char *>(p->data);
    default:
      return ToHex(static_cast<const uint8_t *>(p->data), p->return_size);
  }
}

// |pkey|'s answer to each param |names| lists. One it does not answer is left
// out.
Values Answers(const EVP_PKEY *pkey, const OSSL_PARAM *names) {
  Values out;
  for (const OSSL_PARAM *name = names; name->key != nullptr; name++) {
    unsigned char buf[256] = {0};
    OSSL_PARAM request[] = {*name, OSSL_PARAM_construct_end()};
    request[0].data = buf;
    request[0].data_size = name->data_size == 0 ? sizeof(buf) : name->data_size;
    request[0].return_size = OSSL_PARAM_UNMODIFIED;
    if (!EVP_PKEY_get_params(pkey, request)) {
      out[name->key] = "<failed>";
    } else if (OSSL_PARAM_modified(request)) {
      out[name->key] = Printable(request);
    }
  }
  return out;
}

std::set<std::string> Difference(const std::set<std::string> &a,
                                 const std::set<std::string> &b) {
  std::set<std::string> out;
  std::set_difference(a.begin(), a.end(), b.begin(), b.end(),
                      std::inserter(out, out.end()));
  return out;
}

// A provider serving awslc's algorithms with the EC key manager's import
// counted, which is the only sign of libcrypto translating a key.
int g_imports = 0;
OSSL_FUNC_keymgmt_import_fn *g_import = nullptr;

int CountingImport(void *keydata, int selection, const OSSL_PARAM params[]) {
  g_imports++;
  return g_import(keydata, selection, params);
}

const OSSL_ALGORITHM *CountingQuery(void *, int operation, int *no_cache) {
  static std::vector<OSSL_DISPATCH> functions;
  static OSSL_ALGORITHM keymgmts[2] = {};
  const OSSL_ALGORITHM *algorithms =
      OSSL_PROVIDER_query_operation(SharedAwslc(), operation, no_cache);
  if (operation != OSSL_OP_KEYMGMT || algorithms == nullptr) {
    return algorithms;
  }
  while (std::string(algorithms->algorithm_names).rfind("EC:", 0) != 0) {
    algorithms++;
  }
  functions.clear();
  for (const OSSL_DISPATCH *f = algorithms->implementation; f->function_id != 0;
       f++) {
    functions.push_back(*f);
    if (f->function_id == OSSL_FUNC_KEYMGMT_IMPORT) {
      g_import = OSSL_FUNC_keymgmt_import(f);
      functions.back().function = (void (*)(void))CountingImport;
    }
  }
  functions.push_back({0, nullptr});
  keymgmts[0] = *algorithms;
  keymgmts[0].implementation = functions.data();
  return keymgmts;
}

int CountingInit(const OSSL_CORE_HANDLE *, const OSSL_DISPATCH *,
                 const OSSL_DISPATCH **out, void **provctx) {
  static const OSSL_DISPATCH kFunctions[] = {
      {OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))CountingQuery},
      {0, nullptr}};
  *out = kFunctions;
  *provctx = OSSL_PROVIDER_get0_provider_ctx(SharedAwslc());
  return 1;
}

class EcKeymgmtTest : public EcTest {
 protected:
  PkeyCtxPtr GenCtx(const char *propq, const char *group) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), "EC", propq));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_group_name(ctx.get(), group) <= 0) {
      return nullptr;
    }
    return ctx;
  }

  // An awslc key holding only |group|, as libssl makes for a peer.
  PkeyPtr CurveOnly(const char *group) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), "EC", kRequireAwslc));
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_group_name(ctx.get(), group) <= 0 ||
        EVP_PKEY_paramgen(ctx.get(), &pkey) <= 0) {
      return nullptr;
    }
    return PkeyPtr(pkey);
  }

  // |pkey| as an ECPrivateKey from default's encoder.
  Bytes EncodeWithDefault(EVP_PKEY *pkey) {
    OSSL_ENCODER_CTX *ctx = OSSL_ENCODER_CTX_new_for_pkey(
        pkey, EVP_PKEY_KEYPAIR, "DER", "type-specific", kRequireDefault);
    unsigned char *der = nullptr;
    size_t der_len = 0;
    Bytes out;
    if (ctx != nullptr && OSSL_ENCODER_CTX_get_num_encoders(ctx) > 0 &&
        OSSL_ENCODER_to_data(ctx, &der, &der_len)) {
      out.assign(der, der + der_len);
    }
    OPENSSL_free(der);
    OSSL_ENCODER_CTX_free(ctx);
    return out;
  }

  // A P-256 key pair whose private key is 1, so its public key is the
  // generator. |pub| is optional.
  PkeyPtr FromScalarOne(const Bytes &pub) {
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                         "P-256", 0) ||
        !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY,
                                BN_value_one()) ||
        (!pub.empty() &&
         !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                           pub.data(), pub.size()))) {
      return nullptr;
    }
    ParamsPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    return params
               ? FromData("EC", kRequireAwslc, EVP_PKEY_KEYPAIR, params.get())
               : nullptr;
  }

  static std::string PointFormat(const EVP_PKEY *pkey) {
    char format[32] = "<none>";
    EVP_PKEY_get_utf8_string_param(pkey,
                                   OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                   format, sizeof(format), nullptr);
    return format;
  }

  static Bytes EncodedPublicKey(EVP_PKEY *pkey) {
    unsigned char *out = nullptr;
    const size_t len = EVP_PKEY_get1_encoded_public_key(pkey, &out);
    Bytes bytes(out, out + len);
    OPENSSL_free(out);
    return bytes;
  }
};

// default -> awslc -> default on each curve, where every answer we give is
// default's.
TEST_F(EcKeymgmtTest, KeysMatchDefaultOnEachCurve) {
  for (const char *group :
       {"P-224", "prime256v1", "secp384r1", "P-521", "secp256k1",
        "brainpoolP224r1", "brainpoolP256r1", "brainpoolP320r1",
        "brainpoolP384r1", "brainpoolP512r1"}) {
    SCOPED_TRACE(group);
    PkeyPtr original = Generate(kRequireDefault, group);
    // Amazon Linux's OpenSSL leaves this one curve out.
    if (!original && std::string(group) == "brainpoolP224r1") {
      EXPECT_TRUE(Generate(kRequireAwslc, group));
      continue;
    }
    ASSERT_TRUE(original);
    PkeyPtr imported = CopyTo(original.get(), kRequireAwslc);
    ASSERT_TRUE(imported);
    EXPECT_EQ(kProviderName, ProviderOf(imported.get()));

    const OSSL_PARAM *gettable = EVP_PKEY_gettable_params(imported.get());
    EXPECT_EQ(Answers(original.get(), gettable),
              Answers(imported.get(), gettable));

    PkeyPtr returned = CopyTo(imported.get(), kRequireDefault);
    ASSERT_TRUE(returned);
    EXPECT_EQ("default", ProviderOf(returned.get()));
    EXPECT_EQ(EncodeWithDefault(original.get()),
              EncodeWithDefault(returned.get()));
  }
}

// awslc -> default. Default encodes, signs with, and agrees with a key we
// generated, which also needs our names for its two operations.
TEST_F(EcKeymgmtTest, GeneratedKeyIsUsableByDefault) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  EXPECT_EQ(kProviderName, ProviderOf(key.get()));
  EXPECT_EQ(0ul, ERR_peek_error())
      << "a successful keygen left the queue dirty";

  BioPtr pem(BIO_new(BIO_s_mem()));
  ASSERT_TRUE(pem);
  ASSERT_TRUE(PEM_write_bio_PrivateKey_ex(pem.get(), key.get(), nullptr,
                                          nullptr, 0, nullptr, nullptr,
                                          libctx(), kRequireDefault));
  PkeyPtr decoded(PEM_read_bio_PrivateKey_ex(
      pem.get(), nullptr, nullptr, nullptr, libctx(), kRequireDefault));
  ASSERT_TRUE(decoded);
  EXPECT_EQ("default", ProviderOf(decoded.get()));
  EXPECT_EQ(1, EVP_PKEY_eq(key.get(), decoded.get()));

  for (EVP_PKEY *pkey : {key.get(), decoded.get()}) {
    PkeyCtxPtr sign(
        EVP_PKEY_CTX_new_from_pkey(libctx(), pkey, kRequireDefault));
    ASSERT_TRUE(sign);
    EXPECT_GT(EVP_PKEY_sign_init(sign.get()), 0);
    EXPECT_EQ("default", ProviderOf(sign.get()));
    PkeyCtxPtr derive(
        EVP_PKEY_CTX_new_from_pkey(libctx(), pkey, kRequireDefault));
    ASSERT_TRUE(derive);
    EXPECT_GT(EVP_PKEY_derive_init(derive.get()), 0);
    EXPECT_EQ("default", ProviderOf(derive.get()));
  }
}

// The settings AWS-LC has no use for still decide what default's encoder
// writes.
TEST_F(EcKeymgmtTest, SettingsReachDefaultsEncoder) {
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(theirs);
  PkeyPtr ours = CopyTo(theirs.get(), kRequireAwslc);
  ASSERT_TRUE(ours);
  const Bytes unset = EncodeWithDefault(ours.get());

  int include_public = 1;
  int cofactor_mode = 1;
  for (const char *format : {"compressed", "hybrid"}) {
    SCOPED_TRACE(format);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
            const_cast<char *>(format), 0),
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_GROUP_CHECK_TYPE,
                                         const_cast<char *>("named"), 0),
        OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
                                 &include_public),
        OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH,
                                 &cofactor_mode),
        OSSL_PARAM_construct_end()};
    ASSERT_TRUE(EVP_PKEY_set_params(theirs.get(), params));
    ASSERT_TRUE(EVP_PKEY_set_params(ours.get(), params));

    const OSSL_PARAM *gettable = EVP_PKEY_gettable_params(ours.get());
    EXPECT_EQ(Answers(theirs.get(), gettable), Answers(ours.get(), gettable));
    const Bytes encoded = EncodeWithDefault(ours.get());
    EXPECT_EQ(EncodeWithDefault(theirs.get()), encoded);
    EXPECT_NE(unset, encoded);
    // The second format is encoded without its public key.
    include_public = 0;
  }
}

// A generation's point format is the curve's, not the new key's. A peer's
// public key brings its own unless the caller sets one with it.
TEST_F(EcKeymgmtTest, PointFormatFollowsDefault) {
  char compressed[] = "compressed";
  Values formats[2];
  const char *const kPropqs[] = {kRequireAwslc, kRequireDefault};
  for (size_t i = 0; i < 2; i++) {
    PkeyCtxPtr ctx = GenCtx(kPropqs[i], "P-256");
    EVP_PKEY *raw = nullptr;
    OSSL_PARAM format[] = {
        OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, compressed, 0),
        OSSL_PARAM_construct_end()};
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(EVP_PKEY_CTX_set_params(ctx.get(), format));
    ASSERT_GT(EVP_PKEY_generate(ctx.get(), &raw), 0);
    PkeyPtr key(raw);
    formats[i]["generated"] = PointFormat(key.get());

    Bytes encoded = EncodedPublicKey(key.get());
    PkeyPtr peer(EVP_PKEY_new());
    ASSERT_TRUE(peer);
    ASSERT_TRUE(EVP_PKEY_copy_parameters(peer.get(), key.get()));
    OSSL_PARAM encoded_and_format[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                          encoded.data(), encoded.size()),
        format[0], OSSL_PARAM_construct_end()};
    ASSERT_TRUE(EVP_PKEY_set_params(peer.get(), encoded_and_format));
    formats[i]["set with a format"] = PointFormat(peer.get());
    ASSERT_TRUE(EVP_PKEY_set1_encoded_public_key(peer.get(), encoded.data(),
                                                 encoded.size()));
    formats[i]["set alone"] = PointFormat(peer.get());
  }
  EXPECT_EQ(formats[1], formats[0]);
}

// libssl's peer keys: a curve from paramgen or from its own key, then the
// peer's public key.
TEST_F(EcKeymgmtTest, CurveOnlyKeyTakesAPeersPublicKey) {
  PkeyPtr peer = Generate(kRequireDefault);
  ASSERT_TRUE(peer);
  const Bytes encoded = EncodedPublicKey(peer.get());
  ASSERT_FALSE(encoded.empty());

  PkeyPtr own = Generate(kRequireAwslc);
  PkeyPtr generated = CurveOnly("P-256");
  PkeyPtr copied(EVP_PKEY_new());
  ASSERT_TRUE(own);
  ASSERT_TRUE(generated);
  ASSERT_TRUE(copied);
  ASSERT_TRUE(EVP_PKEY_copy_parameters(copied.get(), own.get()));
  for (EVP_PKEY *key : {generated.get(), copied.get()}) {
    EXPECT_EQ(kProviderName, ProviderOf(key));
    EXPECT_FALSE(EVP_PKEY_missing_parameters(key));
    EXPECT_TRUE(EncodedPublicKey(key).empty());
    ASSERT_TRUE(
        EVP_PKEY_set1_encoded_public_key(key, encoded.data(), encoded.size()));
    EXPECT_EQ(encoded, EncodedPublicKey(key));
    EXPECT_EQ(1, EVP_PKEY_eq(key, peer.get()));
  }
  ERR_clear_error();

  // The key pair would no longer match.
  EXPECT_FALSE(EVP_PKEY_set1_encoded_public_key(own.get(), encoded.data(),
                                                encoded.size()));
  std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, ours[0].data);

  // A pointer-typed point is refused rather than read as a string.
  OSSL_PARAM pointer[] = {
      OSSL_PARAM_construct_octet_ptr(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                     nullptr, encoded.size()),
      OSSL_PARAM_construct_end()};
  EXPECT_FALSE(EVP_PKEY_set_params(generated.get(), pointer));
  ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, ours[0].data);
}

// A loaded key is translated at its first operation, and libcrypto keeps the
// translation for the rest.
TEST_F(EcKeymgmtTest, UnchangedKeyIsTranslatedOnce) {
  LibCtxPtr counted(OSSL_LIB_CTX_new());
  ASSERT_TRUE(counted);
  ASSERT_TRUE(
      OSSL_PROVIDER_add_builtin(counted.get(), "counting", CountingInit));
  ProviderPtr counting(OSSL_PROVIDER_load(counted.get(), "counting"));
  ProviderPtr fallback(OSSL_PROVIDER_load(counted.get(), "default"));
  ASSERT_TRUE(counting);
  ASSERT_TRUE(fallback);
  PkeyPtr key(EVP_PKEY_Q_keygen(counted.get(), kRequireDefault, "EC", "P-256"));
  ASSERT_TRUE(key);
  PkeyPtr other(EVP_PKEY_dup(key.get()));
  ASSERT_TRUE(other);

  g_imports = 0;
  for (EVP_PKEY *pkey : {key.get(), key.get(), key.get(), other.get()}) {
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX *signer = nullptr;
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(EVP_DigestSignInit_ex(ctx.get(), &signer, "SHA2-256",
                                      counted.get(), kRequireAwslc, pkey,
                                      nullptr));
    ASSERT_EQ("counting", ProviderOf(signer));
    EXPECT_EQ(pkey == key.get() ? 1 : 2, g_imports);
  }
}

// A key generated from another key, or from a bare curve, is on its curve.
TEST_F(EcKeymgmtTest, GeneratesFromATemplateKey) {
  PkeyPtr curve = CurveOnly("P-384");
  ASSERT_TRUE(curve);
  PkeyCtxPtr ctx(
      EVP_PKEY_CTX_new_from_pkey(libctx(), curve.get(), kRequireAwslc));
  EVP_PKEY *raw = nullptr;
  ASSERT_TRUE(ctx);
  ASSERT_GT(EVP_PKEY_keygen_init(ctx.get()), 0);
  ASSERT_GT(EVP_PKEY_generate(ctx.get(), &raw), 0);
  PkeyPtr key(raw);
  EXPECT_EQ(kProviderName, ProviderOf(key.get()));
  EXPECT_EQ(1, EVP_PKEY_parameters_eq(curve.get(), key.get()));
  EXPECT_FALSE(EncodedPublicKey(key.get()).empty());
}

TEST_F(EcKeymgmtTest, DuplicatesMatchesAndValidates) {
  PkeyPtr key = Generate(kRequireAwslc);
  PkeyPtr other = Generate(kRequireAwslc);
  PkeyPtr other_curve = Generate(kRequireAwslc, "secp256k1");
  ASSERT_TRUE(key);
  ASSERT_TRUE(other);
  ASSERT_TRUE(other_curve);

  PkeyPtr dup(EVP_PKEY_dup(key.get()));
  ASSERT_TRUE(dup);
  EXPECT_EQ(kProviderName, ProviderOf(dup.get()));
  EXPECT_EQ(EncodeWithDefault(key.get()), EncodeWithDefault(dup.get()));
  EXPECT_EQ(1, EVP_PKEY_eq(key.get(), dup.get()));
  EXPECT_EQ(0, EVP_PKEY_eq(key.get(), other.get()));
  EXPECT_EQ(1, EVP_PKEY_parameters_eq(key.get(), other.get()));
  EXPECT_EQ(0, EVP_PKEY_parameters_eq(key.get(), other_curve.get()));

  PkeyCtxPtr check(
      EVP_PKEY_CTX_new_from_pkey(libctx(), dup.get(), kRequireAwslc));
  ASSERT_TRUE(check);
  EXPECT_EQ(1, EVP_PKEY_check(check.get()));
  EXPECT_EQ(1, EVP_PKEY_param_check(check.get()));

  PkeyPtr pub = CopyTo(key.get(), kRequireAwslc, EVP_PKEY_PUBLIC_KEY);
  ASSERT_TRUE(pub);
  PkeyCtxPtr pub_check(
      EVP_PKEY_CTX_new_from_pkey(libctx(), pub.get(), kRequireAwslc));
  ASSERT_TRUE(pub_check);
  EXPECT_EQ(1, EVP_PKEY_public_check(pub_check.get()));
  EXPECT_NE(1, EVP_PKEY_private_check(pub_check.get()));
}

// AWS-LC derives an absent public key and refuses one that is not the private
// key's.
TEST_F(EcKeymgmtTest, PrivateKeyAlwaysHasItsOwnPublicKey) {
  PkeyPtr derived = FromScalarOne({});
  ASSERT_TRUE(derived);
  Bytes generator(65);
  size_t len = 0;
  ASSERT_TRUE(EVP_PKEY_get_octet_string_param(
      derived.get(), OSSL_PKEY_PARAM_EC_GENERATOR, generator.data(),
      generator.size(), &len));
  EXPECT_EQ(generator, EncodedPublicKey(derived.get()));

  // Exported at the order's length, however short the private key is.
  OSSL_PARAM *raw = nullptr;
  ASSERT_TRUE(EVP_PKEY_todata(derived.get(), EVP_PKEY_KEYPAIR, &raw));
  ParamsPtr exported(raw);
  const OSSL_PARAM *priv =
      OSSL_PARAM_locate_const(exported.get(), OSSL_PKEY_PARAM_PRIV_KEY);
  ASSERT_NE(nullptr, priv);
  EXPECT_EQ(32u, priv->data_size);
  OSSL_PARAM probe[] = {
      OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, nullptr, 0),
      OSSL_PARAM_construct_end()};
  ASSERT_TRUE(EVP_PKEY_get_params(derived.get(), probe));
  EXPECT_EQ(32u, probe[0].return_size);

  PkeyPtr other = Generate(kRequireDefault);
  ASSERT_TRUE(other);
  ERR_clear_error();
  EXPECT_FALSE(FromScalarOne(EncodedPublicKey(other.get())));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_FALSE(ours.empty());
  EXPECT_NE(std::string::npos, ours[0].data.find("INVALID_PRIVATE_KEY"))
      << ours[0].data;
}

// Curves and encodings AWS-LC does not serve are refused by name, at import and
// at key generation, rather than replaced by one it does.
TEST_F(EcKeymgmtTest, RefusesWhatAwslcCannotRepresent) {
  OSSL_PARAM twist[] = {
      OSSL_PARAM_construct_utf8_string(
          OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char *>("brainpoolP256t1"), 0),
      OSSL_PARAM_construct_end()};
  EXPECT_FALSE(FromData("EC", kRequireAwslc, EVP_PKEY_KEY_PARAMETERS, twist));
  EXPECT_FALSE(GenCtx(kRequireAwslc, "brainpoolP256t1"));
  std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(2u, ours.size());
  EXPECT_EQ(OSSL_PKEY_PARAM_GROUP_NAME, ours[0].data);
  EXPECT_EQ(OSSL_PKEY_PARAM_GROUP_NAME, ours[1].data);

  // P-256 spelled out as explicit parameters, which OpenSSL still names.
  PkeyCtxPtr ctx = GenCtx(kRequireDefault, "P-256");
  EVP_PKEY *raw = nullptr;
  ASSERT_TRUE(ctx);
  ASSERT_GT(EVP_PKEY_CTX_set_ec_param_enc(ctx.get(), OPENSSL_EC_EXPLICIT_CURVE),
            0);
  ASSERT_GT(EVP_PKEY_generate(ctx.get(), &raw), 0);
  PkeyPtr explicit_curve(raw);
  PkeyCtxPtr awslc_ctx = GenCtx(kRequireAwslc, "P-256");
  ASSERT_TRUE(awslc_ctx);
  ERR_clear_error();
  EXPECT_FALSE(CopyTo(explicit_curve.get(), kRequireAwslc));
  EXPECT_LE(
      EVP_PKEY_CTX_set_ec_param_enc(awslc_ctx.get(), OPENSSL_EC_EXPLICIT_CURVE),
      0);
  ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(2u, ours.size());
  EXPECT_EQ(OSSL_PKEY_PARAM_EC_ENCODING, ours[0].data);
  EXPECT_EQ(OSSL_PKEY_PARAM_EC_ENCODING, ours[1].data);
}

// Ignoring the seed would return a random key where the caller asked for a
// derived one.
TEST_F(EcKeymgmtTest, RefusesDhkemSeed) {
  PkeyCtxPtr ctx = GenCtx(kRequireAwslc, "P-256");
  ASSERT_TRUE(ctx);
  Bytes ikm(32, 0x5a);
  OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(
                             OSSL_PKEY_PARAM_DHKEM_IKM, ikm.data(), ikm.size()),
                         OSSL_PARAM_construct_end()};
  EXPECT_LE(EVP_PKEY_CTX_set_params(ctx.get(), params), 0);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ(OSSL_PKEY_PARAM_DHKEM_IKM, ours[0].data);
}

TEST_F(EcKeymgmtTest, ReportsKeygenFipsIndicator) {
  const struct {
    const char *group;
    int approved;
  } kCases[] = {{"P-256", 1}, {"secp256k1", 0}, {"brainpoolP256r1", 0}};
  for (const auto &c : kCases) {
    SCOPED_TRACE(c.group);
    UnapprovedCallCounter unapproved(libctx());
    PkeyCtxPtr ctx = GenCtx(kRequireAwslc, c.group);
    EVP_PKEY *raw = nullptr;
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_PKEY_generate(ctx.get(), &raw), 0);
    PkeyPtr key(raw);
    EXPECT_EQ(kFipsBuild && c.approved, FipsIndicator(ctx.get()));
    EXPECT_EQ(kFipsBuild && !c.approved, unapproved.count());
  }
}

// Each table is default's less what AWS-LC cannot honor.
TEST_F(EcKeymgmtTest, DeclaresParamsLikeDefault) {
  PkeyPtr ours = Generate(kRequireAwslc);
  PkeyPtr theirs = Generate(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  const std::set<std::string> kExplicitCurve = {
      OSSL_PKEY_PARAM_EC_A,         OSSL_PKEY_PARAM_EC_B,
      OSSL_PKEY_PARAM_EC_COFACTOR,  OSSL_PKEY_PARAM_EC_FIELD_TYPE,
      OSSL_PKEY_PARAM_EC_GENERATOR, OSSL_PKEY_PARAM_EC_ORDER,
      OSSL_PKEY_PARAM_EC_P,         OSSL_PKEY_PARAM_EC_SEED};

  EXPECT_EQ(std::set<std::string>{OSSL_PKEY_PARAM_EC_SEED},
            Difference(Names(EVP_PKEY_settable_params(theirs.get())),
                       Names(EVP_PKEY_settable_params(ours.get()))));
  std::set<std::string> gettable_missing = {OSSL_PKEY_PARAM_EC_SEED};
#if !defined(OPENSSL_NO_EC2M)
  gettable_missing.insert(
      {OSSL_PKEY_PARAM_EC_CHAR2_M, OSSL_PKEY_PARAM_EC_CHAR2_TYPE,
       OSSL_PKEY_PARAM_EC_CHAR2_TP_BASIS, OSSL_PKEY_PARAM_EC_CHAR2_PP_K1,
       OSSL_PKEY_PARAM_EC_CHAR2_PP_K2, OSSL_PKEY_PARAM_EC_CHAR2_PP_K3});
#endif
  EXPECT_EQ(gettable_missing,
            Difference(Names(EVP_PKEY_gettable_params(theirs.get())),
                       Names(EVP_PKEY_gettable_params(ours.get()))));

  std::set<std::string> gen[2], fromdata[2];
  const char *const kPropqs[] = {kRequireAwslc, kRequireDefault};
  for (size_t i = 0; i < 2; i++) {
    PkeyCtxPtr ctx = GenCtx(kPropqs[i], "P-256");
    ASSERT_TRUE(ctx);
    gen[i] = Names(EVP_PKEY_CTX_settable_params(ctx.get()));
    PkeyCtxPtr import(EVP_PKEY_CTX_new_from_name(libctx(), "EC", kPropqs[i]));
    ASSERT_TRUE(import);
    ASSERT_GT(EVP_PKEY_fromdata_init(import.get()), 0);
    fromdata[i] =
        Names(EVP_PKEY_fromdata_settable(import.get(), EVP_PKEY_KEYPAIR));
  }
  std::set<std::string> gen_missing = kExplicitCurve;
  gen_missing.insert(OSSL_PKEY_PARAM_DHKEM_IKM);
  EXPECT_EQ(gen_missing, Difference(gen[1], gen[0]));
  std::set<std::string> fromdata_missing = kExplicitCurve;
  fromdata_missing.insert(OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS);
  EXPECT_EQ(fromdata_missing, Difference(fromdata[1], fromdata[0]));
}

}  // namespace
}  // namespace awslc_provider_test
