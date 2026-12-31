// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include "test/frontend/operations/ecx_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <set>
#include <string>
#include <utility>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

class EcxKeymgmtTest : public EcxTest {};

// default -> awslc, for each shape the import branches on. OpenSSL's hybrid key
// managers import a public key alone under a key pair selection.
TEST_F(EcxKeymgmtTest, ImportsEachKeyShape) {
  PkeyPtr original = Generate(kRequireDefault);
  PkeyPtr peer = Generate(kRequireDefault);
  ASSERT_TRUE(original);
  ASSERT_TRUE(peer);
  const std::pair<const char *, Bytes> priv = {
      OSSL_PKEY_PARAM_PRIV_KEY,
      Octets(original.get(), OSSL_PKEY_PARAM_PRIV_KEY)};
  const std::pair<const char *, Bytes> pub = {
      OSSL_PKEY_PARAM_PUB_KEY, Octets(original.get(), OSSL_PKEY_PARAM_PUB_KEY)};

  const std::vector<std::vector<std::pair<const char *, Bytes>>> kPairs = {
      {priv}, {priv, pub}};
  for (const auto &octets : kPairs) {
    SCOPED_TRACE(octets.size());
    ParamsPtr params = OctetParams(octets);
    ASSERT_TRUE(params);
    PkeyPtr imported =
        FromData(kX25519, kRequireAwslc, EVP_PKEY_KEYPAIR, params.get());
    ASSERT_TRUE(imported);
    EXPECT_EQ(kProviderName, ProviderOf(imported.get()));
    EXPECT_EQ(1, EVP_PKEY_eq(original.get(), imported.get()));
    EXPECT_EQ(Derive(peer.get(), original.get(), kRequireDefault),
              Derive(imported.get(), peer.get(), kRequireAwslc));
  }

  ParamsPtr params = OctetParams({pub});
  ASSERT_TRUE(params);
  PkeyPtr imported =
      FromData(kX25519, kRequireAwslc, EVP_PKEY_KEYPAIR, params.get());
  ASSERT_TRUE(imported);
  EXPECT_EQ(1, EVP_PKEY_eq(original.get(), imported.get()));
  EXPECT_EQ(std::set<std::string>{OSSL_PKEY_PARAM_PUB_KEY},
            ExportedNames(imported.get(), EVP_PKEY_KEYPAIR));
}

// AWS-LC takes no caller's public key to compare with the one it derives, so
// the provider compares one supplied beside the private key.
TEST_F(EcxKeymgmtTest, RefusesPublicKeyNotMatchingPrivateKey) {
  PkeyPtr key = Generate(kRequireDefault);
  PkeyPtr other = Generate(kRequireDefault);
  ASSERT_TRUE(key);
  ASSERT_TRUE(other);
  ParamsPtr params = OctetParams(
      {{OSSL_PKEY_PARAM_PRIV_KEY, Octets(key.get(), OSSL_PKEY_PARAM_PRIV_KEY)},
       {OSSL_PKEY_PARAM_PUB_KEY,
        Octets(other.get(), OSSL_PKEY_PARAM_PUB_KEY)}});
  ASSERT_TRUE(params);

  ERR_clear_error();
  EXPECT_FALSE(
      FromData(kX25519, kRequireAwslc, EVP_PKEY_KEYPAIR, params.get()));
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, ours[0].reason());
  EXPECT_EQ(OSSL_PKEY_PARAM_PUB_KEY, ours[0].data);
}

// libssl's TLS server path, then OpenSSL's hybrid KEM's, which copies the
// parameters of a full key instead of generating them.
TEST_F(EcxKeymgmtTest, EmptyKeyTakesEncodedPublicKey) {
  PkeyPtr client = Generate(kRequireDefault);
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(client);
  ASSERT_TRUE(key);
  const Bytes client_pub = Octets(client.get(), OSSL_PKEY_PARAM_PUB_KEY);
  const Bytes secret = Derive(client.get(), key.get(), kRequireDefault);

  PkeyPtr generated = ParamGen(kX25519, "x25519");
  PkeyPtr copied(EVP_PKEY_new());
  ASSERT_TRUE(copied);
  ASSERT_GT(EVP_PKEY_copy_parameters(copied.get(), key.get()), 0);
  for (EVP_PKEY *peer : {generated.get(), copied.get()}) {
    ASSERT_NE(nullptr, peer);
    EXPECT_EQ(kProviderName, ProviderOf(peer));
    Bytes pub;
    EXPECT_FALSE(GetOctets(peer, OSSL_PKEY_PARAM_PUB_KEY, &pub));
    ASSERT_TRUE(EVP_PKEY_set1_encoded_public_key(peer, client_pub.data(),
                                                 client_pub.size()));
    EXPECT_EQ(secret, Derive(key.get(), peer, kRequireAwslc));
  }
}

// As default does, setting a public key on a key pair drops its private half.
TEST_F(EcxKeymgmtTest, EncodedPublicKeyReplacesKeyPair) {
  for (const char *propq : {kRequireAwslc, kRequireDefault}) {
    SCOPED_TRACE(propq);
    PkeyPtr key = Generate(propq);
    PkeyPtr other = Generate(kRequireDefault);
    ASSERT_TRUE(key);
    ASSERT_TRUE(other);
    const Bytes pub = Octets(other.get(), OSSL_PKEY_PARAM_PUB_KEY);
    ASSERT_TRUE(
        EVP_PKEY_set1_encoded_public_key(key.get(), pub.data(), pub.size()));
    EXPECT_EQ(1, EVP_PKEY_eq(other.get(), key.get()));
    EXPECT_EQ(std::set<std::string>{OSSL_PKEY_PARAM_PUB_KEY},
              ExportedNames(key.get(), EVP_PKEY_KEYPAIR));
  }
}

// AWS-LC, not the provider, decides that no operation can use a public key.
TEST_F(EcxKeymgmtTest, RefusesUnusablePublicKeyAtImport) {
  const struct {
    const char *type;
    Bytes pub;
  } kUnusable[] = {
      // The u-coordinates of a point of order 2 and one of order 8, whose
      // exchanges all give an all-zero secret.
      {kX25519, Bytes(32, 0)},
      {kX25519,
       {0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
        0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
        0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00}},
      // No point on the curve has y = 2.
      {kEd25519, Bytes(1, 2)},
  };
  for (const auto &unusable : kUnusable) {
    SCOPED_TRACE(unusable.type);
    Bytes pub = unusable.pub;
    pub.resize(32);
    ParamsPtr params = OctetParams({{OSSL_PKEY_PARAM_PUB_KEY, pub}});
    ASSERT_TRUE(params);
    ERR_clear_error();
    EXPECT_FALSE(
        FromData(unusable.type, kRequireAwslc, EVP_PKEY_KEYPAIR, params.get()));
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_NE(std::string::npos, ours[0].data.find("INVALID_PUBLIC_KEY"))
        << ours[0].data;
  }
}

// Two empty keys do not match, and the public key accompanies a private key
// exported alone.
TEST_F(EcxKeymgmtTest, MatchesAndExportsLikeDefault) {
  for (const char *propq : {kRequireAwslc, kRequireDefault}) {
    SCOPED_TRACE(propq);
    PkeyPtr key = Generate(propq);
    ASSERT_TRUE(key);
    PkeyPtr empty[] = {PkeyPtr(EVP_PKEY_new()), PkeyPtr(EVP_PKEY_new())};
    for (const auto &pkey : empty) {
      ASSERT_TRUE(pkey);
      ASSERT_GT(EVP_PKEY_copy_parameters(pkey.get(), key.get()), 0);
    }
    EXPECT_NE(1, EVP_PKEY_eq(empty[0].get(), empty[1].get()));
    EXPECT_EQ((std::set<std::string>{OSSL_PKEY_PARAM_PRIV_KEY,
                                     OSSL_PKEY_PARAM_PUB_KEY}),
              ExportedNames(key.get(), OSSL_KEYMGMT_SELECT_PRIVATE_KEY));
  }
}

// A present param that carries no key is refused, not read as absent. AWS-LC
// checks only the length it is given, so a NULL pointer must not reach it.
TEST_F(EcxKeymgmtTest, RefusesKeyParamsWithoutData) {
  for (const char *propq : {kRequireAwslc, kRequireDefault}) {
    SCOPED_TRACE(propq);
    PkeyPtr key = Generate(propq);
    ASSERT_TRUE(key);
    EXPECT_FALSE(EVP_PKEY_set1_encoded_public_key(key.get(), nullptr, 32));

    Bytes pub = Octets(key.get(), OSSL_PKEY_PARAM_PUB_KEY);
    // An octet ptr is refused by its type: OSSL_PARAM_get_octet_string_ptr
    // takes one and dereferences its NULL data.
    for (unsigned int type : {OSSL_PARAM_OCTET_STRING, OSSL_PARAM_OCTET_PTR}) {
      for (size_t len : {size_t{0}, size_t{32}}) {
        SCOPED_TRACE(type * 100 + len);
        const OSSL_PARAM params[] = {
            {OSSL_PKEY_PARAM_PRIV_KEY, type, nullptr, len, 0},
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                              pub.data(), pub.size()),
            OSSL_PARAM_construct_end()};
        EXPECT_FALSE(FromData(kX25519, propq, EVP_PKEY_KEYPAIR, params));
      }
    }
  }
}

// Only X25519 has a group of its own to name.
TEST_F(EcxKeymgmtTest, KeygenRefusesOtherGroupsAndIkm) {
  for (const char *type : {kX25519, kEd25519}) {
    SCOPED_TRACE(type);
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx(), type, kRequireAwslc));
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_PKEY_keygen_init(ctx.get()), 0);
    EXPECT_EQ(std::string(type) == kX25519,
              EVP_PKEY_CTX_set_group_name(ctx.get(), type) > 0);

    ERR_clear_error();
    EXPECT_LE(EVP_PKEY_CTX_set_group_name(ctx.get(), "X448"), 0);
    std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ(OSSL_PKEY_PARAM_GROUP_NAME, ours[0].data);

    ParamsPtr ikm = OctetParams({{OSSL_PKEY_PARAM_DHKEM_IKM, Bytes(32, 0x5a)}});
    ASSERT_TRUE(ikm);
    EXPECT_LE(EVP_PKEY_CTX_set_params(ctx.get(), ikm.get()), 0);
    ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ(OSSL_PKEY_PARAM_DHKEM_IKM, ours[0].data);
  }
}

TEST_F(EcxKeymgmtTest, ReportsParamsLikeDefault) {
  for (const char *type : {kX25519, kEd25519}) {
    SCOPED_TRACE(type);
    PkeyPtr ours = Generate(kRequireAwslc, nullptr, type);
    ASSERT_TRUE(ours);
    PkeyPtr theirs = CopyInto(ours.get(), type, kRequireDefault);
    ASSERT_TRUE(theirs);
    EXPECT_EQ("default", ProviderOf(theirs.get()));
    EXPECT_EQ(EVP_PKEY_get_bits(theirs.get()), EVP_PKEY_get_bits(ours.get()));
    EXPECT_EQ(EVP_PKEY_get_security_bits(theirs.get()),
              EVP_PKEY_get_security_bits(ours.get()));
    EXPECT_EQ(EVP_PKEY_get_size(theirs.get()), EVP_PKEY_get_size(ours.get()));
    EXPECT_EQ(0, SecurityCategory(ours.get()));
    for (const char *param : {OSSL_PKEY_PARAM_PRIV_KEY, OSSL_PKEY_PARAM_PUB_KEY,
                              OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY}) {
      SCOPED_TRACE(param);
      Bytes our_value, their_value;
      EXPECT_EQ(GetOctets(theirs.get(), param, &their_value),
                GetOctets(ours.get(), param, &our_value));
      EXPECT_EQ(their_value, our_value);
    }
    // Ed25519 answers that naming a digest is an error, X25519 not at all.
    char our_digest[32] = "";
    char their_digest[32] = "";
    EXPECT_EQ(EVP_PKEY_get_default_digest_name(theirs.get(), their_digest,
                                               sizeof(their_digest)),
              EVP_PKEY_get_default_digest_name(ours.get(), our_digest,
                                               sizeof(our_digest)));
    EXPECT_STREQ(their_digest, our_digest);
  }
}

// default's sets less "properties", which has nothing to select here, the
// refused "dhkem-ikm", and the Ed25519 "group" that default refuses too.
TEST_F(EcxKeymgmtTest, DeclaresParams) {
  const struct {
    const char *type;
    std::set<std::string> settable;
    std::set<std::string> gen_settable;
  } kTypes[] = {
      {kX25519,
       {OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY},
       {OSSL_PKEY_PARAM_GROUP_NAME}},
      {kEd25519, {}, {}},
  };
  for (const auto &expect : kTypes) {
    SCOPED_TRACE(expect.type);
    PkeyPtr ours = Generate(kRequireAwslc, nullptr, expect.type);
    PkeyPtr theirs = Generate(kRequireDefault, nullptr, expect.type);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    std::set<std::string> gettable =
        Names(EVP_PKEY_gettable_params(theirs.get()));
    gettable.insert(kSecurityCategory);
    EXPECT_EQ(gettable, Names(EVP_PKEY_gettable_params(ours.get())));
    EXPECT_EQ(expect.settable, Names(EVP_PKEY_settable_params(ours.get())));

    PkeyCtxPtr ctx(
        EVP_PKEY_CTX_new_from_name(libctx(), expect.type, kRequireAwslc));
    ASSERT_TRUE(ctx);
    ASSERT_GT(EVP_PKEY_fromdata_init(ctx.get()), 0);
    EXPECT_EQ((std::set<std::string>{OSSL_PKEY_PARAM_PRIV_KEY,
                                     OSSL_PKEY_PARAM_PUB_KEY}),
              Names(EVP_PKEY_fromdata_settable(ctx.get(), EVP_PKEY_KEYPAIR)));
    ASSERT_GT(EVP_PKEY_keygen_init(ctx.get()), 0);
    EXPECT_EQ(expect.gen_settable,
              Names(EVP_PKEY_CTX_settable_params(ctx.get())));
    EXPECT_EQ(std::set<std::string>{OSSL_PKEY_PARAM_FIPS_APPROVED_INDICATOR},
              Names(EVP_PKEY_CTX_gettable_params(ctx.get())));
  }
}

TEST_F(EcxKeymgmtTest, DuplicatesMatchesAndValidates) {
  PkeyPtr key = Generate(kRequireAwslc);
  PkeyPtr other = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  ASSERT_TRUE(other);
  PkeyPtr dup(EVP_PKEY_dup(key.get()));
  ASSERT_TRUE(dup);
  EXPECT_EQ(kProviderName, ProviderOf(dup.get()));
  EXPECT_EQ(Octets(key.get(), OSSL_PKEY_PARAM_PRIV_KEY),
            Octets(dup.get(), OSSL_PKEY_PARAM_PRIV_KEY));
  EXPECT_EQ(1, EVP_PKEY_eq(key.get(), dup.get()));
  EXPECT_EQ(0, EVP_PKEY_eq(key.get(), other.get()));
  // There are no parameters to differ in or to be wrong.
  EXPECT_EQ(1, EVP_PKEY_parameters_eq(key.get(), other.get()));

  PkeyPtr pub =
      CopyInto(key.get(), kX25519, kRequireAwslc, EVP_PKEY_PUBLIC_KEY);
  ASSERT_TRUE(pub);
  const struct {
    EVP_PKEY *pkey;
    int pair_check;
  } kChecks[] = {{dup.get(), 1}, {pub.get(), 0}};
  for (const auto &expect : kChecks) {
    PkeyCtxPtr ctx(
        EVP_PKEY_CTX_new_from_pkey(libctx(), expect.pkey, kRequireAwslc));
    ASSERT_TRUE(ctx);
    EXPECT_EQ(1, EVP_PKEY_param_check(ctx.get()));
    EXPECT_EQ(1, EVP_PKEY_public_check(ctx.get()));
    EXPECT_EQ(expect.pair_check, EVP_PKEY_check(ctx.get()));
  }
}

TEST_F(EcxKeymgmtTest, RefusesShortKeyBuffer) {
  PkeyPtr key = Generate(kRequireAwslc);
  ASSERT_TRUE(key);
  const Bytes untouched(32, 0xa5);
  Bytes out = untouched;
  size_t len = 0;
  EXPECT_FALSE(EVP_PKEY_get_octet_string_param(
      key.get(), OSSL_PKEY_PARAM_PRIV_KEY, out.data(), out.size() - 1, &len));
  EXPECT_EQ(untouched, out);
  const std::vector<ErrorRecord> errors = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, errors.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            errors[0].reason());
}

}  // namespace
}  // namespace awslc_provider_test
