// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// The provider-wide inventory of advertised algorithms and their attributed
// public fetch paths.

#include "test/test_fixture.h"

#include <openssl/core_dispatch.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <algorithm>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "boundary/names.h"

namespace awslc_provider_test {
namespace {

struct ReachabilityCell {
  int operation;
  const char *names;
};

// One attributed test cell per registry row, carrying the row's names string
// verbatim. Duplicates stay duplicated so the comparison below detects both
// missing coverage and accidental registrations.
constexpr ReachabilityCell kReachabilityCells[] = {
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_ECB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_ECB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_ECB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_CBC},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_CBC},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_CBC},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_CFB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_CFB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_CFB},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_CTR},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_CTR},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_CTR},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_XTS},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_WRAP},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_WRAP},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_WRAP},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_WRAP_PAD},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_WRAP_PAD},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_WRAP_PAD},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_GCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_GCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_GCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_128_CCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_192_CCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_AES_256_CCM},
    {OSSL_OP_CIPHER, AWSLC_PROV_NAMES_CHACHA20_POLY1305},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_MD5},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA1},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_224},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_256},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_384},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_512},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_512_224},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA2_512_256},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA3_224},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA3_256},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA3_384},
    {OSSL_OP_DIGEST, AWSLC_PROV_NAMES_SHA3_512},
    {OSSL_OP_MAC, AWSLC_PROV_NAMES_HMAC},
    {OSSL_OP_KDF, AWSLC_PROV_NAMES_HKDF},
    {OSSL_OP_KDF, AWSLC_PROV_NAMES_TLS13_KDF},
    {OSSL_OP_KDF, AWSLC_PROV_NAMES_TLS1_PRF},
    {OSSL_OP_KDF, AWSLC_PROV_NAMES_PBKDF2},
    {OSSL_OP_KDF, AWSLC_PROV_NAMES_SCRYPT},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_RSA},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_RSA_PSS},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_X25519},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ED25519},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_KEM_512},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_KEM_768},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_KEM_1024},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_EC},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_DSA_44},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_DSA_65},
    {OSSL_OP_KEYMGMT, AWSLC_PROV_NAMES_ML_DSA_87},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_RSA},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ECDSA},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ML_DSA_44},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ML_DSA_65},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ML_DSA_87},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ED25519},
    {OSSL_OP_SIGNATURE, AWSLC_PROV_NAMES_ED25519PH},
    {OSSL_OP_KEM, AWSLC_PROV_NAMES_ML_KEM_512},
    {OSSL_OP_KEM, AWSLC_PROV_NAMES_ML_KEM_768},
    {OSSL_OP_KEM, AWSLC_PROV_NAMES_ML_KEM_1024},
    {OSSL_OP_ASYM_CIPHER, AWSLC_PROV_NAMES_RSA},
    {OSSL_OP_KEYEXCH, AWSLC_PROV_NAMES_X25519},
    {OSSL_OP_KEYEXCH, AWSLC_PROV_NAMES_ECDH},
};

std::vector<std::string> SplitNames(const std::string &names) {
  std::vector<std::string> out;
  size_t start = 0;
  for (size_t end = 0; (end = names.find(':', start)) != std::string::npos;
       start = end + 1) {
    out.push_back(names.substr(start, end - start));
  }
  out.push_back(names.substr(start));
  return out;
}

std::string ReachabilityKey(int operation, const std::string &names) {
  return std::to_string(operation) + " " + names;
}

// The names string of every |operation| row |provider| registers.
std::vector<std::string> RegisteredNames(OSSL_PROVIDER *provider,
                                         int operation) {
  std::vector<std::string> names;
  int no_cache = 0;
  const OSSL_ALGORITHM *algorithms =
      OSSL_PROVIDER_query_operation(provider, operation, &no_cache);
  for (const OSSL_ALGORITHM *algorithm = algorithms;
       algorithm != nullptr && algorithm->algorithm_names != nullptr;
       algorithm++) {
    names.push_back(algorithm->algorithm_names);
  }
  OSSL_PROVIDER_unquery_operation(provider, operation, algorithms);
  return names;
}

TEST_F(ProviderTest, AdvertisedAlgorithmsMatchReachabilityCells) {
  std::vector<std::string> advertised;
  for (int operation = 1; operation <= OSSL_OP__HIGHEST; operation++) {
    for (const std::string &names : RegisteredNames(awslc(), operation)) {
      advertised.push_back(ReachabilityKey(operation, names));
    }
  }

  std::vector<std::string> covered;
  for (const ReachabilityCell &cell : kReachabilityCells) {
    covered.push_back(ReachabilityKey(cell.operation, cell.names));
  }

  std::sort(advertised.begin(), advertised.end());
  std::sort(covered.begin(), covered.end());
  std::vector<std::string> uncovered, unadvertised;
  std::set_difference(advertised.begin(), advertised.end(), covered.begin(),
                      covered.end(), std::back_inserter(uncovered));
  std::set_difference(covered.begin(), covered.end(), advertised.begin(),
                      advertised.end(), std::back_inserter(unadvertised));
  EXPECT_TRUE(uncovered.empty()) << "advertised but not in kReachabilityCells: "
                                 << ::testing::PrintToString(uncovered);
  EXPECT_TRUE(unadvertised.empty())
      << "in kReachabilityCells but not advertised: "
      << ::testing::PrintToString(unadvertised);
}

class ReachabilityTest
    : public ProviderTest,
      public ::testing::WithParamInterface<ReachabilityCell> {};

std::string OperationName(int operation) {
  switch (operation) {
    case OSSL_OP_DIGEST:
      return "Digest";
    case OSSL_OP_CIPHER:
      return "Cipher";
    case OSSL_OP_MAC:
      return "Mac";
    case OSSL_OP_KDF:
      return "Kdf";
    case OSSL_OP_RAND:
      return "Rand";
    case OSSL_OP_KEYMGMT:
      return "KeyMgmt";
    case OSSL_OP_KEYEXCH:
      return "KeyExch";
    case OSSL_OP_SIGNATURE:
      return "Signature";
    case OSSL_OP_ASYM_CIPHER:
      return "AsymCipher";
    case OSSL_OP_KEM:
      return "Kem";
    case OSSL_OP_SKEYMGMT:
      return "SKeyMgmt";
    case OSSL_OP_ENCODER:
      return "Encoder";
    case OSSL_OP_DECODER:
      return "Decoder";
    case OSSL_OP_STORE:
      return "Store";
    default:
      return "Op" + std::to_string(operation);
  }
}

// Compares the registered tables, because the names a fetched method reports
// come from the context's name map, which merges every provider's aliases and
// so hides one of ours that is missing.
TEST_F(ProviderTest, NamesMatchDefault) {
  ProviderPtr default_provider(OSSL_PROVIDER_load(libctx(), "default"));
  ASSERT_TRUE(default_provider);

  for (const ReachabilityCell &cell : kReachabilityCells) {
    const std::vector<std::string> ours = SplitNames(cell.names);
    std::vector<std::string> theirs;
    for (const std::string &names :
         RegisteredNames(default_provider.get(), cell.operation)) {
      if (SplitNames(names).front() == ours.front()) {
        theirs = SplitNames(names);
      }
    }
    if (ours.front() == "RSA-PSS") {
      // An alias OpenSSL added in 3.6.
      theirs.push_back("rsassaPss");
    }
    EXPECT_EQ(std::set<std::string>(theirs.begin(), theirs.end()),
              std::set<std::string>(ours.begin(), ours.end()))
        << OperationName(cell.operation) << " " << ours.front();
  }
}

// Implicit-fetch consumers resolve by NID short name, so a missing alias makes
// the algorithm invisible to them with no error anywhere.
TEST_P(ReachabilityTest, ResolvesUnderEveryAdvertisedName) {
  const ReachabilityCell &cell = GetParam();

  for (const std::string &name : SplitNames(cell.names)) {
    switch (cell.operation) {
      case OSSL_OP_DIGEST: {
        MdPtr md(EVP_MD_fetch(libctx(), name.c_str(), kRequireAwslc));
        ASSERT_TRUE(md) << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName,
                     OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md.get())));
        break;
      }
      case OSSL_OP_CIPHER: {
        CipherPtr cipher(
            EVP_CIPHER_fetch(libctx(), name.c_str(), kRequireAwslc));
        ASSERT_TRUE(cipher) << "advertised name '" << name
                            << "' did not resolve";
        EXPECT_EQ(kProviderName, ProviderOf(cipher.get()));
        break;
      }
      case OSSL_OP_MAC: {
        EVP_MAC *mac = EVP_MAC_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, mac)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName,
                     OSSL_PROVIDER_get0_name(EVP_MAC_get0_provider(mac)));
        EVP_MAC_free(mac);
        break;
      }
      case OSSL_OP_KDF: {
        EVP_KDF *kdf = EVP_KDF_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, kdf)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName,
                     OSSL_PROVIDER_get0_name(EVP_KDF_get0_provider(kdf)));
        EVP_KDF_free(kdf);
        break;
      }
      case OSSL_OP_KEYMGMT: {
        EVP_KEYMGMT *keymgmt =
            EVP_KEYMGMT_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, keymgmt)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName, OSSL_PROVIDER_get0_name(
                                        EVP_KEYMGMT_get0_provider(keymgmt)));
        EVP_KEYMGMT_free(keymgmt);
        break;
      }
      case OSSL_OP_SIGNATURE: {
        EVP_SIGNATURE *signature =
            EVP_SIGNATURE_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, signature)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(
            kProviderName,
            OSSL_PROVIDER_get0_name(EVP_SIGNATURE_get0_provider(signature)));
        EVP_SIGNATURE_free(signature);
        break;
      }
      case OSSL_OP_KEM: {
        EVP_KEM *kem = EVP_KEM_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, kem)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName,
                     OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)));
        EVP_KEM_free(kem);
        break;
      }
      case OSSL_OP_ASYM_CIPHER: {
        EVP_ASYM_CIPHER *cipher =
            EVP_ASYM_CIPHER_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, cipher)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName, OSSL_PROVIDER_get0_name(
                                        EVP_ASYM_CIPHER_get0_provider(cipher)));
        EVP_ASYM_CIPHER_free(cipher);
        break;
      }
      case OSSL_OP_KEYEXCH: {
        EVP_KEYEXCH *keyexch =
            EVP_KEYEXCH_fetch(libctx(), name.c_str(), kRequireAwslc);
        ASSERT_NE(nullptr, keyexch)
            << "advertised name '" << name << "' did not resolve";
        EXPECT_STREQ(kProviderName, OSSL_PROVIDER_get0_name(
                                        EVP_KEYEXCH_get0_provider(keyexch)));
        EVP_KEYEXCH_free(keyexch);
        break;
      }
      default:
        FAIL() << OperationName(cell.operation)
               << " has no attributed reachability handler";
    }
  }
}

std::string ReachabilityName(
    const testing::TestParamInfo<ReachabilityCell> &info) {
  return TestName(OperationName(info.param.operation) + "_" +
                  SplitNames(info.param.names).front());
}

INSTANTIATE_TEST_SUITE_P(Provider, ReachabilityTest,
                         testing::ValuesIn(kReachabilityCells),
                         ReachabilityName);

}  // namespace
}  // namespace awslc_provider_test
