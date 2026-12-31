// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Back side: AWS-LC's AEAD EVP_CIPHERs through one EVP_CIPHER_CTX.

#include <openssl/cipher.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <limits.h>
#include <stdint.h>
#include <string.h>

#include "boundary/aead.h"

// The shortest IV worth generating at random, SP 800-38D section 8.2.2.
#define AWSLC_PROV_AEAD_MIN_RANDOM_IV 12
#define AWSLC_PROV_AEAD_GCM_TAG_LEN 16
// OpenSSL's CCM tag length until a caller sets another. AWS-LC's is 14.
#define AWSLC_PROV_AEAD_CCM_TAG_LEN 12
// A TLS 1.2 record's IV: a fixed field from the key block, then the field the
// record carries ahead of its ciphertext.
#define AWSLC_PROV_AEAD_TLS_FIXED_IV_LEN 4
#define AWSLC_PROV_AEAD_TLS_EXPLICIT_IV_LEN 8

// Whether a message may start under the context's IV.
typedef enum {
  AWSLC_PROV_IV_UNSET = 0,
  AWSLC_PROV_IV_LOADED,
  AWSLC_PROV_IV_IN_USE,
  AWSLC_PROV_IV_SPENT,
} AWSLC_PROV_IV_STATE;

// Where AWS-LC's IV generator got the invocation field it counts up.
typedef enum {
  AWSLC_PROV_IV_GENERATOR_NONE = 0,
  AWSLC_PROV_IV_GENERATOR_CALLER,
  AWSLC_PROV_IV_GENERATOR_RANDOM,
} AWSLC_PROV_IV_GENERATOR;

typedef struct {
  EVP_CIPHER_CTX evp;
  // The IV or, with a generator, the next one. Kept here because AWS-LC does
  // not save an IV it takes with a key, and on a later key change would run on
  // the one it saved before that.
  uint8_t *iv;
  size_t iv_len;
  AWSLC_PROV_IV_STATE iv_state;
  AWSLC_PROV_IV_GENERATOR generator;
  int iv_generated;
  int key_set;
  size_t tag_len;
  // The CCM message under way. AWS-LC wants the text's length before the
  // additional data, and takes the text in one piece.
  int text_len_declared;
  size_t text_len;
  int aad_added;
  int text_done;
  int text_ok;
  // The next TLS 1.2 record: its additional data, carrying the payload length
  // AWS-LC authenticates, that length again, and what sealing adds to it.
  uint8_t tls_aad[EVP_AEAD_TLS1_AAD_LEN];
  int tls_aad_set;
  size_t tls_payload_len;
  size_t tls_aad_pad;
} AWSLC_PROV_AEAD_STATE;

// CCM differs from the other AEADs in enough places to ask about by name.
static int awslc_prov_aead_is_ccm(const AWSLC_PROV_AEAD_STATE *state) {
  return EVP_CIPHER_CTX_mode(&state->evp) == EVP_CIPH_CCM_MODE;
}

void *awslc_prov_be_aead_new(const void *cipher) {
  const EVP_CIPHER *evp_cipher = (const EVP_CIPHER *)cipher;
  AWSLC_PROV_AEAD_STATE *state = NULL;

  if (cipher == NULL ||
      (EVP_CIPHER_flags(evp_cipher) & EVP_CIPH_FLAG_AEAD_CIPHER) == 0) {
    return NULL;
  }
  state = OPENSSL_zalloc(sizeof(*state));
  if (state == NULL) {
    return NULL;
  }
  EVP_CIPHER_CTX_init(&state->evp);
  state->tag_len = AWSLC_PROV_AEAD_GCM_TAG_LEN;
  if (!EVP_CipherInit_ex(&state->evp, evp_cipher, NULL, NULL, NULL, 1)) {
    awslc_prov_be_aead_free(state);
    return NULL;
  }
  // AWS-LC's CCM EVP_CIPHER reports the longest nonce its length parameter
  // allows, while a context starts at the shortest, as OpenSSL's does.
  state->iv_len = EVP_CIPHER_CTX_iv_length(&state->evp);
  state->iv = OPENSSL_zalloc(state->iv_len);
  if (state->iv == NULL ||
      (awslc_prov_aead_is_ccm(state) &&
       !awslc_prov_be_aead_set_tag(state, NULL, AWSLC_PROV_AEAD_CCM_TAG_LEN))) {
    awslc_prov_be_aead_free(state);
    return NULL;
  }
  return state;
}

void awslc_prov_be_aead_free(void *ctx) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL) {
    return;
  }
  EVP_CIPHER_CTX_cleanup(&state->evp);
  OPENSSL_free(state->iv);
  OPENSSL_free(state);
}

void *awslc_prov_be_aead_dup(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;
  AWSLC_PROV_AEAD_STATE *copy = NULL;

  if (state == NULL) {
    return NULL;
  }
  copy = OPENSSL_memdup(state, sizeof(*state));
  if (copy == NULL) {
    return NULL;
  }
  EVP_CIPHER_CTX_init(&copy->evp);
  copy->iv = OPENSSL_memdup(state->iv, state->iv_len);
  if (copy->iv == NULL || !EVP_CIPHER_CTX_copy(&copy->evp, &state->evp)) {
    awslc_prov_be_aead_free(copy);
    return NULL;
  }
  // Both contexts now run the same IVs, so the copy cannot claim its own.
  copy->iv_generated = 0;
  if (copy->generator == AWSLC_PROV_IV_GENERATOR_RANDOM) {
    copy->generator = AWSLC_PROV_IV_GENERATOR_CALLER;
  }
  return copy;
}

int awslc_prov_be_aead_encrypting(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  return state != NULL && EVP_CIPHER_CTX_encrypting(&state->evp);
}

int awslc_prov_be_aead_init(void *ctx, const unsigned char *key, size_t key_len,
                            const unsigned char *iv, size_t iv_len,
                            int encrypt) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;
  int turning = 0;

  if (state == NULL ||
      (key != NULL && key_len != EVP_CIPHER_CTX_key_length(&state->evp)) ||
      (iv != NULL && iv_len != state->iv_len)) {
    return 0;
  }
  turning = (encrypt != 0) != awslc_prov_be_aead_encrypting(state);
  if (iv != NULL) {
    memmove(state->iv, iv, iv_len);
    state->iv_state = AWSLC_PROV_IV_LOADED;
    state->iv_generated = 0;
  } else if (key != NULL && state->iv_state == AWSLC_PROV_IV_LOADED) {
    iv = state->iv;
  } else if ((key != NULL || turning) &&
             state->iv_state == AWSLC_PROV_IV_IN_USE) {
    state->iv_state = AWSLC_PROV_IV_SPENT;
  }
  // The two directions of one key must not count through the same IVs.
  if (iv != NULL || turning) {
    state->generator = AWSLC_PROV_IV_GENERATOR_NONE;
  }
  if (key != NULL || iv != NULL || turning) {
    state->tls_aad_set = 0;
    state->text_len_declared = 0;
    state->aad_added = 0;
    state->text_done = 0;
  }
  if (!EVP_CipherInit_ex(&state->evp, NULL, NULL, key, iv, encrypt)) {
    state->iv_state = AWSLC_PROV_IV_SPENT;
    return 0;
  }
  state->key_set |= key != NULL;
  return 1;
}

size_t awslc_prov_be_aead_iv_length(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  return state == NULL ? 0 : state->iv_len;
}

int awslc_prov_be_aead_set_iv_length(void *ctx, size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;
  uint8_t *iv = NULL;

  if (state == NULL || len > INT_MAX) {
    return 0;
  }
  // libcrypto replays the length on every init, so an unchanged one must not
  // disturb the IV.
  if (len == state->iv_len) {
    return 1;
  }
  iv = OPENSSL_zalloc(len);
  if (iv == NULL || !EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_AEAD_SET_IVLEN,
                                         (int)len, NULL)) {
    OPENSSL_free(iv);
    return 0;
  }
  OPENSSL_free(state->iv);
  state->iv = iv;
  state->iv_len = len;
  state->generator = AWSLC_PROV_IV_GENERATOR_NONE;
  if (state->iv_state != AWSLC_PROV_IV_UNSET) {
    state->iv_state = AWSLC_PROV_IV_SPENT;
  }
  return 1;
}

const unsigned char *awslc_prov_be_aead_iv(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL || (state->iv_state == AWSLC_PROV_IV_UNSET &&
                        state->generator == AWSLC_PROV_IV_GENERATOR_NONE)) {
    return NULL;
  }
  return state->iv;
}

int awslc_prov_be_aead_iv_generated(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  return state != NULL && state->iv_generated;
}

int awslc_prov_be_aead_set_iv_fixed(void *ctx, const unsigned char *in,
                                    size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;
  const int whole = len == SIZE_MAX;
  int random = 0;

  if (state == NULL || in == NULL || (!whole && len > INT_MAX)) {
    return 0;
  }
  // A CCM record's own IV field is its sequence number, so AWS-LC has nothing
  // to count here and offers no control for it.
  if (awslc_prov_aead_is_ccm(state)) {
    if (whole || len != AWSLC_PROV_AEAD_TLS_FIXED_IV_LEN ||
        state->iv_len < len) {
      OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INVALID_NONCE_SIZE);
      return 0;
    }
    memcpy(state->iv, in, len);
    state->iv_state = AWSLC_PROV_IV_UNSET;
    state->generator = AWSLC_PROV_IV_GENERATOR_CALLER;
    return 1;
  }
  random = !whole && awslc_prov_be_aead_encrypting(state);
  // AWS-LC judges the split. It does not say what it drew for the rest of the
  // IV, or clear it when decrypting, so it is then given a whole IV instead.
  if (!whole && !EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_AEAD_SET_IV_FIXED,
                                     (int)len, (void *)in)) {
    return 0;
  }
  memcpy(state->iv, in, whole ? state->iv_len : len);
  if ((random && !RAND_bytes(state->iv + len, state->iv_len - len)) ||
      !EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_AEAD_SET_IV_FIXED, -1,
                           state->iv)) {
    return 0;
  }
  state->iv_state = AWSLC_PROV_IV_UNSET;
  state->generator =
      random ? AWSLC_PROV_IV_GENERATOR_RANDOM : AWSLC_PROV_IV_GENERATOR_CALLER;
  return 1;
}

int awslc_prov_be_aead_next_iv(void *ctx, unsigned char *out, size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL || len > state->iv_len || (out == NULL && len != 0)) {
    return 0;
  }
  if (!state->key_set || state->generator == AWSLC_PROV_IV_GENERATOR_NONE) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INPUT_NOT_INITIALIZED);
    return 0;
  }
  if (!EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_GCM_IV_GEN, (int)state->iv_len,
                           state->iv)) {
    return 0;
  }
  state->iv_state = AWSLC_PROV_IV_IN_USE;
  state->iv_generated = state->generator == AWSLC_PROV_IV_GENERATOR_RANDOM;
  if (len != 0) {
    memcpy(out, state->iv + state->iv_len - len, len);
  }
  // AWS-LC counts up the last 8 bytes, and refuses a shorter IV above.
  for (size_t i = 1; i <= 8 && ++state->iv[state->iv_len - i] == 0; i++) {
  }
  return 1;
}

int awslc_prov_be_aead_set_iv_invocation(void *ctx, const unsigned char *in,
                                         size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL || in == NULL || len > state->iv_len) {
    return 0;
  }
  if (!state->key_set || state->generator == AWSLC_PROV_IV_GENERATOR_NONE) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INPUT_NOT_INITIALIZED);
    return 0;
  }
  if (!EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_GCM_SET_IV_INV, (int)len,
                           (void *)in)) {
    return 0;
  }
  memcpy(state->iv + state->iv_len - len, in, len);
  state->iv_state = AWSLC_PROV_IV_IN_USE;
  state->iv_generated = 0;
  return 1;
}

size_t awslc_prov_be_aead_tag_length(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL) {
    return 0;
  }
  // A CCM tag is as long as the message says, in either direction.
  if (awslc_prov_aead_is_ccm(state) || !awslc_prov_be_aead_encrypting(state)) {
    return state->tag_len;
  }
  return AWSLC_PROV_AEAD_GCM_TAG_LEN;
}

int awslc_prov_be_aead_set_tag(void *ctx, const unsigned char *in, size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  // Only AWS-LC's CCM reads the length without the tag; the others would copy
  // from the NULL.
  if (state == NULL || len > INT_MAX ||
      (in == NULL && !awslc_prov_aead_is_ccm(state)) ||
      !EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_AEAD_SET_TAG, (int)len,
                           (void *)in)) {
    return 0;
  }
  state->tag_len = len;
  return 1;
}

int awslc_prov_be_aead_get_tag(void *ctx, unsigned char *out, size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  return state != NULL && out != NULL && len <= INT_MAX &&
         EVP_CIPHER_CTX_ctrl(&state->evp, EVP_CTRL_AEAD_GET_TAG, (int)len, out);
}

int awslc_prov_be_aead_set_tls_aad(void *ctx, const unsigned char *in,
                                   size_t len) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;
  uint8_t *length_field = NULL;
  size_t overhead = AWSLC_PROV_AEAD_TLS_EXPLICIT_IV_LEN;
  size_t payload = 0;

  if (state == NULL || in == NULL) {
    return 0;
  }
  state->tls_aad_set = 0;
  if (!awslc_prov_be_aead_encrypting(state)) {
    overhead += awslc_prov_be_aead_tag_length(state);
  }
  if (len == sizeof(state->tls_aad)) {
    payload = (size_t)in[len - 2] << 8 | in[len - 1];
  }
  if (payload < overhead) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INVALID_AD_SIZE);
    return 0;
  }
  payload -= overhead;
  memcpy(state->tls_aad, in, len);
  length_field = state->tls_aad + len - 2;
  length_field[0] = (uint8_t)(payload >> 8);
  length_field[1] = (uint8_t)payload;
  state->tls_payload_len = payload;
  state->tls_aad_pad = awslc_prov_be_aead_tag_length(state);
  state->tls_aad_set = 1;
  return 1;
}

size_t awslc_prov_be_aead_tls_aad_pad(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;

  return state == NULL ? 0 : state->tls_aad_pad;
}

// Ensures the message about to run has an IV that no earlier one used.
static int awslc_prov_aead_start(AWSLC_PROV_AEAD_STATE *state) {
  const int unset = state->iv_state == AWSLC_PROV_IV_UNSET;

  if (state->key_set) {
    if (state->iv_state == AWSLC_PROV_IV_IN_USE) {
      return 1;
    }
    if (state->iv_state == AWSLC_PROV_IV_LOADED) {
      // AWS-LC takes the tag and nonce lengths of a CCM message from the init
      // that loads its IV, so every message starts from one.
      if (awslc_prov_aead_is_ccm(state) &&
          !EVP_CipherInit_ex(&state->evp, NULL, NULL, NULL, state->iv, -1)) {
        return 0;
      }
      state->iv_state = AWSLC_PROV_IV_IN_USE;
      return 1;
    }
    // CCM never makes up an IV: a record brings its own, and OpenSSL documents
    // generating one only for GCM.
    if (unset && !awslc_prov_aead_is_ccm(state) &&
        state->generator != AWSLC_PROV_IV_GENERATOR_NONE) {
      return awslc_prov_be_aead_next_iv(state, NULL, 0);
    }
    if (unset && !awslc_prov_aead_is_ccm(state) &&
        awslc_prov_be_aead_encrypting(state) &&
        state->iv_len >= AWSLC_PROV_AEAD_MIN_RANDOM_IV) {
      if (!RAND_bytes(state->iv, state->iv_len) ||
          !EVP_CipherInit_ex(&state->evp, NULL, NULL, NULL, state->iv, 1)) {
        return 0;
      }
      state->iv_state = AWSLC_PROV_IV_IN_USE;
      state->iv_generated = 1;
      return 1;
    }
  }
  OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INPUT_NOT_INITIALIZED);
  return 0;
}

static int awslc_prov_aead_run(AWSLC_PROV_AEAD_STATE *state, uint8_t *out,
                               const uint8_t *in, size_t len) {
  int written = 0;

  return EVP_CipherUpdate(&state->evp, out, &written, in, (int)len);
}

// Ends the message, whatever became of it, so nothing runs under its IV again.
static void awslc_prov_aead_stop(AWSLC_PROV_AEAD_STATE *state) {
  state->iv_state = AWSLC_PROV_IV_SPENT;
  state->text_len_declared = 0;
  state->aad_added = 0;
  state->text_done = 1;
  state->text_ok = 0;
}

// Declares the length of a CCM text, which AWS-LC folds into the first block it
// authenticates and so wants before any additional data. As in OpenSSL, another
// length starts the message over.
static int awslc_prov_aead_declare_text(AWSLC_PROV_AEAD_STATE *state,
                                        size_t len) {
  if (!awslc_prov_aead_run(state, NULL, NULL, len)) {
    return 0;
  }
  state->text_len_declared = 1;
  state->text_len = len;
  state->aad_added = 0;
  return 1;
}

// One piece of a CCM message: the text's length, the additional data, or the
// text, which completes the message and its tag.
static int awslc_prov_aead_ccm_update(AWSLC_PROV_AEAD_STATE *state,
                                      unsigned char *out, size_t *out_len,
                                      const unsigned char *in, size_t in_len,
                                      int *finished) {
  if (state->text_done) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INPUT_NOT_INITIALIZED);
    return 0;
  }
  if (!awslc_prov_aead_start(state)) {
    return 0;
  }
  if (out == NULL) {
    if (in == NULL) {
      if (!awslc_prov_aead_declare_text(state, in_len)) {
        return 0;
      }
    } else if (in_len != 0) {
      // AWS-LC would take the length of a message abandoned before this one.
      if (!state->text_len_declared) {
        OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INPUT_NOT_INITIALIZED);
        return 0;
      }
      if (!awslc_prov_aead_run(state, NULL, in, in_len)) {
        return 0;
      }
      state->aad_added = 1;
    }
    *out_len = in_len;
    return 1;
  }
  // Room for a text but no text to put in it: nothing to authenticate yet, and
  // AWS-LC reads the pair as the end of a message it has no way to end.
  if (in == NULL) {
    return 1;
  }
  // OpenSSL lets a caller skip the length when it has no additional data to
  // authenticate ahead of the text, so it is declared here instead.
  if (!state->text_len_declared &&
      !awslc_prov_aead_declare_text(state, in_len)) {
    return 0;
  }
  // AWS-LC authenticates the declared length without comparing it, and a reader
  // would then accept a text padded out with zeros.
  if (in_len != state->text_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_INPUT_SIZE);
    return 0;
  }
  // AWS-LC loads the nonce with the additional data, and otherwise encrypts
  // under that of a message abandoned after its own. Empty data loads it too.
  if (!state->aad_added && !awslc_prov_aead_run(state, NULL, in, 0)) {
    return 0;
  }
  if (!awslc_prov_aead_run(state, out, in, in_len)) {
    awslc_prov_aead_stop(state);
    return 0;
  }
  awslc_prov_aead_stop(state);
  state->text_ok = 1;
  *out_len = in_len;
  *finished = 1;
  return 1;
}

static int awslc_prov_aead_finish(AWSLC_PROV_AEAD_STATE *state) {
  uint8_t unused[EVP_MAX_BLOCK_LENGTH];
  int written = 0;

  if (EVP_CipherFinal_ex(&state->evp, unused, &written)) {
    return 1;
  }
  // AWS-LC reports a bad tag here without saying so.
  if (!awslc_prov_be_aead_encrypting(state) && ERR_peek_error() == 0) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
  }
  return 0;
}

// One TLS 1.2 record, RFC 5288: explicit IV, payload, and tag.
static int awslc_prov_aead_tls_record(AWSLC_PROV_AEAD_STATE *state,
                                      uint8_t *out, size_t *out_len,
                                      const uint8_t *in, size_t in_len) {
  const size_t explicit_len = AWSLC_PROV_AEAD_TLS_EXPLICIT_IV_LEN;
  const size_t payload_len = state->tls_payload_len;
  const size_t tag_len = state->tls_aad_pad;
  const size_t tag_at = explicit_len + payload_len;
  const int encrypting = awslc_prov_be_aead_encrypting(state);
  const int ccm = awslc_prov_aead_is_ccm(state);

  state->tls_aad_set = 0;
  if (in == NULL || out == NULL || in_len != tag_at + tag_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_INPUT_SIZE);
    return 0;
  }
  // The record's own IV field: for GCM a counter AWS-LC keeps, for CCM the
  // sequence number that opens the additional data.
  if (ccm) {
    if (state->generator == AWSLC_PROV_IV_GENERATOR_NONE ||
        state->iv_len != AWSLC_PROV_AEAD_TLS_FIXED_IV_LEN + explicit_len) {
      OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INVALID_NONCE_SIZE);
      return 0;
    }
    memcpy(state->iv + AWSLC_PROV_AEAD_TLS_FIXED_IV_LEN,
           encrypting ? state->tls_aad : in, explicit_len);
    state->iv_state = AWSLC_PROV_IV_LOADED;
    if (encrypting) {
      memcpy(out, state->tls_aad, explicit_len);
    }
    if (!awslc_prov_aead_start(state) ||
        !awslc_prov_aead_declare_text(state, payload_len)) {
      return 0;
    }
  } else if (encrypting) {
    if (!awslc_prov_be_aead_next_iv(state, out, explicit_len)) {
      return 0;
    }
  } else if (!awslc_prov_be_aead_set_iv_invocation(state, in, explicit_len)) {
    return 0;
  }
  if ((!encrypting &&
       !awslc_prov_be_aead_set_tag(state, in + tag_at, tag_len)) ||
      !awslc_prov_aead_run(state, NULL, state->tls_aad,
                           sizeof(state->tls_aad)) ||
      !awslc_prov_aead_run(state, out + explicit_len, in + explicit_len,
                           payload_len) ||
      (!ccm && !awslc_prov_aead_finish(state)) ||
      (encrypting &&
       !awslc_prov_be_aead_get_tag(state, out + tag_at, tag_len))) {
    OPENSSL_cleanse(out, in_len);
    return 0;
  }
  *out_len = encrypting ? in_len : payload_len;
  return 1;
}

int awslc_prov_be_aead_update(void *ctx, unsigned char *out, size_t *out_len,
                              const unsigned char *in, size_t in_len,
                              int *finished) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;

  if (state == NULL || out_len == NULL || finished == NULL) {
    return 0;
  }
  *out_len = 0;
  *finished = 0;
  // Two NULL pointers and a length are CCM's declaration of its text length,
  // which is how libssl opens a TLS 1.3 CCM record.
  if (in_len > INT_MAX || (in == NULL && in_len != 0 &&
                           (out != NULL || !awslc_prov_aead_is_ccm(state)))) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_INPUT_SIZE);
    return 0;
  }
  if (state->tls_aad_set) {
    *finished = awslc_prov_aead_tls_record(state, out, out_len, in, in_len);
    awslc_prov_aead_stop(state);
    return *finished;
  }
  if (awslc_prov_aead_is_ccm(state)) {
    return awslc_prov_aead_ccm_update(state, out, out_len, in, in_len,
                                      finished);
  }
  if (in_len == 0) {
    return 1;
  }
  if (!awslc_prov_aead_start(state)) {
    return 0;
  }
  if (!awslc_prov_aead_run(state, out, in, in_len)) {
    awslc_prov_aead_stop(state);
    return 0;
  }
  *out_len = in_len;
  return 1;
}

int awslc_prov_be_aead_final(void *ctx, int *finished) {
  AWSLC_PROV_AEAD_STATE *state = (AWSLC_PROV_AEAD_STATE *)ctx;
  uint8_t empty[1] = {0};
  size_t out_len = 0;
  int ok = 0;

  if (state == NULL || finished == NULL) {
    return 0;
  }
  *finished = 1;
  if (awslc_prov_aead_is_ccm(state)) {
    // A CCM text settles its own message. Where there is none, this is the
    // whole of it: the additional data alone, or nothing at all.
    if (state->text_done) {
      *finished = 0;
      return state->text_ok;
    }
    return awslc_prov_aead_ccm_update(state, empty, &out_len, empty, 0,
                                      finished);
  }
  if (!awslc_prov_aead_start(state)) {
    return 0;
  }
  ok = awslc_prov_aead_finish(state);
  awslc_prov_aead_stop(state);
  return ok;
}

// The rules by which AWS-LC credits its EVP_AEAD path, the only one it credits.
// AEAD_GCM_verify_service_indicator: 128 and 256-bit keys.
// aead_aes_gcm_open_gather: decryption under any IV.
// aead_aes_gcm_seal_scatter_randnonce: encryption under 12 random bytes.
// aead_aes_gcm_tls12_seal_scatter: encryption under a counted 12-byte IV.
int awslc_prov_be_aead_approved(const void *ctx) {
  const AWSLC_PROV_AEAD_STATE *state = (const AWSLC_PROV_AEAD_STATE *)ctx;
  unsigned key_len = 0;

  if (state == NULL) {
    return 0;
  }
  key_len = EVP_CIPHER_CTX_key_length(&state->evp);
  // AEAD_CCM_verify_service_indicator: a 128-bit key with a 4-byte tag, which
  // only EVP_aead_aes_128_ccm_bluetooth offers, over its 13-byte nonce.
  if (awslc_prov_aead_is_ccm(state)) {
    return key_len == 16 && state->tag_len == 4 && state->iv_len == 13;
  }
  if (key_len != 16 && key_len != 32) {
    return 0;
  }
  return !awslc_prov_be_aead_encrypting(state) ||
         (state->iv_generated && state->iv_len == 12);
}
