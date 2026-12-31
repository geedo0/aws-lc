// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Properties of the generic cipher slots, which every row without its own
// table shares. Each is driven through a representative row.

#include "test/frontend/operations/ciphers/ciphers_test.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

#include "boundary.h"

namespace awslc_provider_test {
namespace {

// NIST SP 800-38A F.2.1, CBC-AES128.Encrypt.
constexpr char kKey[] = "2b7e151628aed2a6abf7158809cf4f3c";
constexpr char kIv[] = "000102030405060708090a0b0c0d0e0f";
constexpr char kPlaintext[] =
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51";
constexpr char kCiphertext[] =
    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2";

// AWS-LC's reason for padding that does not check.
constexpr int kAwslcCipherBadDecrypt = 101;

class CipherTest : public ProviderTest {
 protected:
  void SetUp() override {
    ProviderTest::SetUp();
    key_ = FromHex(kKey);
    iv_ = FromHex(kIv);
    plaintext_ = FromHex(kPlaintext);
    ciphertext_ = FromHex(kCiphertext);
  }

  CipherPtr Fetch(const char *propq, const char *name = "AES-128-CBC") {
    return CipherPtr(EVP_CIPHER_fetch(libctx(), name, propq));
  }

  // The context after one block and one byte of |plaintext_|.
  CipherCtxPtr EncryptPartially(EVP_CIPHER *cipher, const Bytes &iv) {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    unsigned char out[64];
    int len = 0;
    if (!ctx ||
        !EVP_EncryptInit_ex2(ctx.get(), cipher, key_.data(), DataOrNull(iv),
                             nullptr) ||
        !EVP_EncryptUpdate(ctx.get(), out, &len, plaintext_.data(), 17)) {
      return nullptr;
    }
    return ctx;
  }

  // A context set up as libssl sets up a CBC record cipher for |version|. Only
  // records without encrypt-then-MAC have a |mac_size|.
  CipherCtxPtr TlsRecordCtx(EVP_CIPHER *cipher, int encrypt, int version,
                            size_t mac_size = 0) {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS_VERSION, &version),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, &mac_size),
        OSSL_PARAM_construct_end()};
    if (!ctx ||
        !EVP_CipherInit_ex(ctx.get(), cipher, nullptr, key_.data(), iv_.data(),
                           encrypt) ||
        !EVP_CIPHER_CTX_set_params(ctx.get(), params)) {
      return nullptr;
    }
    return ctx;
  }

  Bytes key_, iv_, plaintext_, ciphertext_;
};

TEST_F(CipherTest, DeclaresParams) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  EXPECT_EQ(
      (std::set<std::string>{OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_IVLEN,
                             OSSL_CIPHER_PARAM_PADDING, OSSL_CIPHER_PARAM_IV,
                             OSSL_CIPHER_PARAM_UPDATED_IV,
                             OSSL_CIPHER_PARAM_NUM, OSSL_CIPHER_PARAM_TLS_MAC,
                             OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR}),
      Names(EVP_CIPHER_gettable_ctx_params(cipher.get())));
  EXPECT_EQ((std::set<std::string>{
                OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_PADDING,
                OSSL_CIPHER_PARAM_TLS_VERSION, OSSL_CIPHER_PARAM_TLS_MAC_SIZE}),
            Names(EVP_CIPHER_settable_ctx_params(cipher.get())));
}

// Each asks for behavior the provider lacks, so dropping one would change the
// result silently. SSL 3.0 pads differently, no MAC is as long as the one asked
// for, and a caller that shortens the key length passes a key buffer of that
// length.
TEST_F(CipherTest, RefusesParametersItCannotHonor) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  unsigned int version = SSL3_VERSION;
  size_t mac_size = EVP_MAX_MD_SIZE + 1;
  unsigned int num = 3;
  size_t keylen = 8;
  const OSSL_PARAM kRefused[] = {
      OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_TLS_VERSION, &version),
      OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, &mac_size),
      OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_NUM, &num),
      OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
  };
  for (const OSSL_PARAM &refused : kRefused) {
    SCOPED_TRACE(refused.key);
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    ASSERT_TRUE(ctx);
    ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key_.data(),
                                    iv_.data(), nullptr));
    const OSSL_PARAM params[] = {refused, OSSL_PARAM_construct_end()};
    ERR_clear_error();
    EXPECT_FALSE(EVP_CIPHER_CTX_set_params(ctx.get(), params));
    const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
    ASSERT_EQ(1u, ours.size());
    EXPECT_EQ((unsigned long)AWSLC_PROV_R_INVALID_PARAMETER, ours[0].reason());
    EXPECT_EQ(refused.key, ours[0].data);
  }
}

// Records of every version interoperate with default, in place and in sequence:
// the padding is TLS's, the chaining value carries over, and the explicit IV of
// versions after TLS 1.0 is left out of the length opening reports.
TEST_F(CipherTest, TlsRecordsInteroperateWithDefault) {
  CipherPtr ours = Fetch(kRequireAwslc);
  CipherPtr theirs = Fetch(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  for (int version : {TLS1_VERSION, TLS1_1_VERSION, TLS1_2_VERSION,
                      DTLS1_BAD_VER, DTLS1_VERSION, DTLS1_2_VERSION}) {
    SCOPED_TRACE(version);
    const size_t iv_len = version == TLS1_VERSION ? 0 : 16;
    CipherCtxPtr seal = TlsRecordCtx(ours.get(), 1, version);
    CipherCtxPtr seal_reference = TlsRecordCtx(theirs.get(), 1, version);
    CipherCtxPtr open = TlsRecordCtx(ours.get(), 0, version);
    ASSERT_TRUE(seal);
    ASSERT_TRUE(seal_reference);
    ASSERT_TRUE(open);
    // The most, the least, and an ordinary amount of padding.
    for (size_t len : {32, 31, 20}) {
      SCOPED_TRACE(len);
      const Bytes record(len, 0x5c);
      Bytes sealed = record, reference = record;
      sealed.resize(len + 16);
      reference.resize(len + 16);
      int sealed_len = 0, reference_len = 0, opened_len = 0;
      ASSERT_TRUE(EVP_CipherUpdate(seal.get(), sealed.data(), &sealed_len,
                                   sealed.data(), (int)len));
      ASSERT_TRUE(EVP_CipherUpdate(seal_reference.get(), reference.data(),
                                   &reference_len, reference.data(), (int)len));
      ASSERT_EQ(reference_len, sealed_len);
      EXPECT_EQ(reference, sealed);

      ASSERT_TRUE(EVP_CipherUpdate(open.get(), sealed.data(), &opened_len,
                                   sealed.data(), sealed_len));
      ASSERT_EQ(len - iv_len, (size_t)opened_len);
      EXPECT_EQ(Bytes(record.begin() + iv_len, record.end()),
                Bytes(sealed.begin() + iv_len, sealed.begin() + len));
    }
    EXPECT_EQ(kFipsBuild, FipsIndicator(seal.get()));
    EXPECT_EQ(kFipsBuild, FipsIndicator(open.get()));
  }
}

// A record whose last block is not TLS padding is refused, and none of its
// plaintext is left behind.
TEST_F(CipherTest, RefusesTlsRecordWithBadPadding) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  // A padding length with one wrong padding byte, then one that reaches into
  // the explicit IV.
  Bytes wrong_byte(48, 3), too_long(32, 16);
  wrong_byte[44] = 2;
  for (const Bytes &record : {wrong_byte, too_long}) {
    Bytes sealed;
    ASSERT_TRUE(Crypt(cipher.get(), 1, key_, iv_, record, 0, &sealed));
    CipherCtxPtr open = TlsRecordCtx(cipher.get(), 0, TLS1_2_VERSION);
    ASSERT_TRUE(open);
    int len = 0;
    EXPECT_FALSE(EVP_CipherUpdate(open.get(), sealed.data(), &len,
                                  sealed.data(), (int)sealed.size()));
    EXPECT_EQ(Bytes(sealed.size(), 0), sealed);
    EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());
  }
}

// Without encrypt-then-MAC, opening a record also takes its MAC off, and a
// record with bad padding opens to a MAC that cannot match, not to an error.
TEST_F(CipherTest, TakesMacOffTlsRecordsLikeDefault) {
  constexpr size_t kMacSize = 20;
  CipherPtr providers[] = {Fetch(kRequireDefault), Fetch(kRequireAwslc)};
  ASSERT_TRUE(providers[0]);
  ASSERT_TRUE(providers[1]);
  for (int version : {TLS1_VERSION, TLS1_2_VERSION}) {
    SCOPED_TRACE(version);
    // A record of 80 bytes, |padding| of them padding.
    for (size_t padding : {1, 40}) {
      SCOPED_TRACE(padding);
      for (bool spoiled : {false, true}) {
        SCOPED_TRACE(spoiled);
        Bytes record(80, (unsigned char)(padding - 1));
        for (size_t i = 0; i < record.size() - padding; i++) {
          record[i] = (unsigned char)(0x80 + i);
        }
        if (spoiled) {
          record.back() = 200;
        }
        const Bytes sent_mac(record.end() - padding - kMacSize,
                             record.end() - padding);
        Bytes sealed;
        ASSERT_TRUE(
            Crypt(providers[0].get(), 1, key_, iv_, record, 0, &sealed));

        int lens[2];
        Bytes macs[2];
        for (int i = 0; i < 2; i++) {
          CipherCtxPtr open =
              TlsRecordCtx(providers[i].get(), 0, version, kMacSize);
          ASSERT_TRUE(open);
          Bytes opened = sealed;
          ASSERT_TRUE(EVP_CipherUpdate(open.get(), opened.data(), &lens[i],
                                       opened.data(), (int)opened.size()));
          void *mac = nullptr;
          OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_ptr(
                                     OSSL_CIPHER_PARAM_TLS_MAC, &mac, kMacSize),
                                 OSSL_PARAM_construct_end()};
          ASSERT_TRUE(EVP_CIPHER_CTX_get_params(open.get(), params));
          ASSERT_EQ(kMacSize, params[0].return_size);
          macs[i].assign((unsigned char *)mac, (unsigned char *)mac + kMacSize);
        }
        EXPECT_EQ(lens[0], lens[1]);
        if (spoiled) {
          EXPECT_NE(macs[0], macs[1]);
          EXPECT_NE(sent_mac, macs[1]);
        } else {
          EXPECT_EQ(macs[0], macs[1]);
          EXPECT_EQ(sent_mac, macs[1]);
        }
      }
    }
  }
  EXPECT_EQ(0ul, ERR_peek_error());
}

// Padding reaches AWS-LC: default decrypts our unpadded output only with
// padding off.
TEST_F(CipherTest, HonorsPadding) {
  CipherPtr ours = Fetch(kRequireAwslc);
  CipherPtr theirs = Fetch(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);

  Bytes padded, unpadded, plaintext;
  ASSERT_TRUE(Crypt(ours.get(), 1, key_, iv_, plaintext_, 1, &padded));
  EXPECT_EQ(plaintext_.size() + 16, padded.size());
  ASSERT_TRUE(Crypt(ours.get(), 1, key_, iv_, plaintext_, 0, &unpadded));
  EXPECT_TRUE(Crypt(theirs.get(), 0, key_, iv_, unpadded, 0, &plaintext));
  EXPECT_FALSE(Crypt(theirs.get(), 0, key_, iv_, unpadded, 1, &plaintext));
  ERR_clear_error();

  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), ours.get(), key_.data(),
                                  iv_.data(), nullptr));
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 0));
  unsigned int padding = 1;
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_PADDING, &padding),
      OSSL_PARAM_construct_end()};
  ASSERT_TRUE(EVP_CIPHER_CTX_get_params(ctx.get(), params));
  EXPECT_EQ(0u, padding);
}

// Padding turned off mid-decryption still yields the block a padded update
// withheld, from the next update or from final, as default does. A context run
// to a padded final can then be re-initialized unpadded.
TEST_F(CipherTest, AcceptsUnpaddingMidDecryption) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  Bytes out(ciphertext_.size());
  for (int split : {16, 32}) {
    SCOPED_TRACE(split);
    ASSERT_TRUE(EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key_.data(),
                                    iv_.data(), nullptr));
    ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 1));
    int len = 0;
    int n = 0;
    ASSERT_TRUE(EVP_DecryptUpdate(ctx.get(), out.data(), &len,
                                  ciphertext_.data(), split));
    ASSERT_EQ(split - 16, len);
    ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 0));
    ASSERT_TRUE(EVP_DecryptUpdate(ctx.get(), out.data() + len, &n,
                                  ciphertext_.data() + split,
                                  (int)ciphertext_.size() - split));
    len += n;
    ASSERT_TRUE(EVP_DecryptFinal_ex(ctx.get(), out.data() + len, &n));
    len += n;
    EXPECT_EQ(plaintext_, Bytes(out.begin(), out.begin() + len));
  }

  Bytes padded;
  ASSERT_TRUE(Crypt(cipher.get(), 1, key_, iv_, plaintext_, 1, &padded));
  ASSERT_TRUE(EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 1));
  ASSERT_TRUE(Stream(ctx.get(), padded, {}, &out));
  EXPECT_EQ(plaintext_, out);
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 0));
  ASSERT_TRUE(EVP_DecryptInit_ex2(ctx.get(), nullptr, key_.data(), iv_.data(),
                                  nullptr));
  ASSERT_TRUE(Stream(ctx.get(), ciphertext_, {}, &out));
  EXPECT_EQ(plaintext_, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// A message may follow another without an init between. CBC chains on from it,
// and nothing else of it is left.
TEST_F(CipherTest, StartsTheNextMessageLikeDefault) {
  CipherPtr ours = Fetch(kRequireAwslc);
  CipherPtr theirs = Fetch(kRequireDefault);
  ASSERT_TRUE(ours);
  ASSERT_TRUE(theirs);
  const Bytes first(plaintext_.begin(), plaintext_.begin() + 5);
  Bytes sealed[2], reference[2];
  const auto run = [&](EVP_CIPHER *cipher, int encrypt, const Bytes(&in)[2],
                       Bytes(*out)[2]) {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    return ctx &&
           EVP_CipherInit_ex2(ctx.get(), cipher, key_.data(), iv_.data(),
                              encrypt, nullptr) &&
           Stream(ctx.get(), in[0], {}, &(*out)[0]) &&
           Stream(ctx.get(), in[1], {}, &(*out)[1]);
  };
  ASSERT_TRUE(run(theirs.get(), 1, {first, plaintext_}, &reference));
  ASSERT_TRUE(run(ours.get(), 1, {first, plaintext_}, &sealed));
  EXPECT_EQ(reference[1], sealed[1]);
  Bytes opened[2];
  ASSERT_TRUE(run(ours.get(), 0, reference, &opened));
  EXPECT_EQ(plaintext_, opened[1]);
}

// Key and IV may arrive in separate inits, either first, and a later init on
// the same context restarts it.
TEST_F(CipherTest, InitsKeyAndIvSeparately) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  Bytes out;

  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), cipher.get(), nullptr, nullptr, nullptr));
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 0));
  ERR_clear_error();
  EXPECT_FALSE(Stream(ctx.get(), plaintext_, {}, &out)) << "ran with no key";
  EXPECT_EQ(1u, ProviderErrors(DrainErrors()).size());

  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, iv_.data(), nullptr));
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, key_.data(), nullptr, nullptr));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
  EXPECT_EQ(ciphertext_, out);

  // CBC restarts from the IV the last init set.
  ASSERT_TRUE(
      EVP_EncryptInit_ex2(ctx.get(), nullptr, nullptr, nullptr, nullptr));
  ASSERT_TRUE(Stream(ctx.get(), plaintext_, {}, &out));
  EXPECT_EQ(ciphertext_, out);

  ASSERT_TRUE(EVP_DecryptInit_ex2(ctx.get(), nullptr, key_.data(), iv_.data(),
                                  nullptr));
  ASSERT_TRUE(Stream(ctx.get(), ciphertext_, {}, &out));
  EXPECT_EQ(plaintext_, out);
  EXPECT_EQ(0ul, ERR_peek_error());
}

// The original IV, the chaining value OpenSSH reads back to carry a stream
// across contexts, and the keystream position, as default reports them.
TEST_F(CipherTest, ReportsStreamStateLikeDefault) {
  for (const char *name : {"AES-128-CBC", "AES-128-CFB", "AES-128-CTR"}) {
    SCOPED_TRACE(name);
    CipherPtr ours = Fetch(kRequireAwslc, name);
    CipherPtr theirs = Fetch(kRequireDefault, name);
    ASSERT_TRUE(ours);
    ASSERT_TRUE(theirs);
    const Bytes iv(EVP_CIPHER_get_iv_length(ours.get()), 0x5c);
    CipherCtxPtr mine = EncryptPartially(ours.get(), iv);
    CipherCtxPtr reference = EncryptPartially(theirs.get(), iv);
    ASSERT_TRUE(mine);
    ASSERT_TRUE(reference);
    unsigned char original[16], updated[16], expected[16];
    ASSERT_TRUE(
        EVP_CIPHER_CTX_get_updated_iv(reference.get(), expected, iv.size()));

    ERR_clear_error();
    ASSERT_TRUE(EVP_CIPHER_CTX_get_original_iv(mine.get(), original, iv.size()));
    EXPECT_EQ(iv, Bytes(original, original + iv.size()));
    ASSERT_TRUE(EVP_CIPHER_CTX_get_updated_iv(mine.get(), updated, iv.size()));
    EXPECT_EQ(Bytes(expected, expected + iv.size()),
              Bytes(updated, updated + iv.size()));
    EXPECT_EQ(EVP_CIPHER_CTX_get_num(reference.get()),
              EVP_CIPHER_CTX_get_num(mine.get()));

    // The deprecated EVP_CIPHER_CTX_iv asks for a pointer instead.
    const unsigned char *pointer = nullptr;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_UPDATED_IV,
                                       (void **)&pointer, iv.size()),
        OSSL_PARAM_construct_end()};
    ASSERT_TRUE(EVP_CIPHER_CTX_get_params(mine.get(), params));
    ASSERT_NE(nullptr, pointer);
    EXPECT_EQ(Bytes(updated, updated + iv.size()),
              Bytes(pointer, pointer + iv.size()));
    EXPECT_EQ(0ul, ERR_peek_error());
  }
}

TEST_F(CipherTest, DuplicatesMidStream) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx.get(), 0));
  unsigned char head[32];
  int head_len = 0;
  ASSERT_TRUE(
      EVP_EncryptUpdate(ctx.get(), head, &head_len, plaintext_.data(), 7));

  CipherCtxPtr copy(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(copy);
  ASSERT_TRUE(EVP_CIPHER_CTX_copy(copy.get(), ctx.get()));
  const Bytes rest(plaintext_.begin() + 7, plaintext_.end());
  Bytes from_original, from_copy;
  ASSERT_TRUE(Stream(ctx.get(), rest, {}, &from_original));
  ASSERT_TRUE(Stream(copy.get(), rest, {}, &from_copy));
  EXPECT_EQ(ciphertext_, from_original);
  EXPECT_EQ(ciphertext_, from_copy);
}

// The first error AWS-LC raises on the cipher path, filed under the provider's
// private library.
TEST_F(CipherTest, BadDecryptReturnsZeroWithAwslcReason) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);
  Bytes padded, out;
  ASSERT_TRUE(Crypt(cipher.get(), 1, key_, iv_, plaintext_, 1, &padded));
  Bytes wrong_key = key_;
  wrong_key[0] ^= 1;

  ERR_clear_error();
  EXPECT_FALSE(Crypt(cipher.get(), 0, wrong_key, iv_, padded, 1, &out));
  const std::vector<ErrorRecord> all = DrainErrors();
  const std::vector<ErrorRecord> ours = ProviderErrors(all);
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_ERROR_REASON(kAwslcLibCipher,
                                                   kAwslcCipherBadDecrypt),
            ours[0].reason());
  EXPECT_NE(std::string::npos, ours[0].data.find("BAD_DECRYPT"))
      << ours[0].data;
  EXPECT_EQ(all.size(), ours.size()) << "a record escaped the private library";
}

// Final and the one-shot EVP_Cipher are where AWS-LC decides approval.
TEST_F(CipherTest, ReportsFipsIndicatorByEntryPoint) {
  CipherPtr cipher = Fetch(kRequireAwslc);
  ASSERT_TRUE(cipher);

  CipherCtxPtr streamed(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(streamed);
  ASSERT_TRUE(EVP_EncryptInit_ex2(streamed.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  Bytes out;
  ASSERT_TRUE(Stream(streamed.get(), plaintext_, {}, &out));
  EXPECT_EQ(kFipsBuild, FipsIndicator(streamed.get()));

  CipherCtxPtr one_shot(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(one_shot);
  ASSERT_TRUE(EVP_EncryptInit_ex2(one_shot.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  out.assign(plaintext_.size(), 0);
  ASSERT_EQ(static_cast<int>(plaintext_.size()),
            EVP_Cipher(one_shot.get(), out.data(), plaintext_.data(),
                       plaintext_.size()));
  EXPECT_EQ(ciphertext_, out);
  EXPECT_EQ(kFipsBuild, FipsIndicator(one_shot.get()));
}

// AWS-LC never approves CFB, so it is not published as fips=yes and both
// finishing calls report it unapproved.
TEST_F(CipherTest, ReportsUnapprovedModeByEntryPoint) {
  EXPECT_FALSE(Fetch("provider=awslc,fips=yes", "AES-128-CFB"));
  CipherPtr cipher = Fetch(kRequireAwslc, "AES-128-CFB");
  ASSERT_TRUE(cipher);
  UnapprovedCallCounter unapproved(libctx());

  CipherCtxPtr streamed(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(streamed);
  ASSERT_TRUE(EVP_EncryptInit_ex2(streamed.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  Bytes out;
  ASSERT_TRUE(Stream(streamed.get(), plaintext_, {}, &out));
  EXPECT_EQ(0, FipsIndicator(streamed.get()));
  EXPECT_EQ(kFipsBuild, unapproved.count());

  CipherCtxPtr one_shot(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(one_shot);
  ASSERT_TRUE(EVP_EncryptInit_ex2(one_shot.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  ASSERT_EQ(static_cast<int>(plaintext_.size()),
            EVP_Cipher(one_shot.get(), out.data(), plaintext_.data(),
                       plaintext_.size()));
  EXPECT_EQ(0, FipsIndicator(one_shot.get()));
  EXPECT_EQ(2 * kFipsBuild, unapproved.count());
}

// An application that vetoes unapproved operations learns which one it is
// refusing, and gets none of its output.
TEST_F(CipherTest, WithholdsVetoedOutput) {
  if (!kFipsBuild) {
    GTEST_SKIP() << "only a FIPS provider consults the callback";
  }
  CipherPtr cipher = Fetch(kRequireAwslc, "AES-128-CFB");
  ASSERT_TRUE(cipher);
  CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
  ASSERT_TRUE(ctx);
  ASSERT_TRUE(EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key_.data(),
                                  iv_.data(), nullptr));
  Bytes out(ciphertext_.size(), 0xa5);
  UnapprovedCallCounter vetoed(libctx(), 0);
  EXPECT_EQ(-1, EVP_Cipher(ctx.get(), out.data(), ciphertext_.data(),
                           ciphertext_.size()));
  EXPECT_EQ((std::vector<std::string>{"AES-128-CFB Decrypt"}), vetoed.heard());
  EXPECT_EQ(Bytes(out.size(), 0), out);
  const std::vector<ErrorRecord> ours = ProviderErrors(DrainErrors());
  ASSERT_EQ(1u, ours.size());
  EXPECT_EQ((unsigned long)AWSLC_PROV_R_UNAPPROVED_OPERATION, ours[0].reason());
}

}  // namespace
}  // namespace awslc_provider_test
