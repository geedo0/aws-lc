// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#ifndef AWSLC_PROVIDER_BOUNDARY_AEAD_H
#define AWSLC_PROVIDER_BOUNDARY_AEAD_H

// The AEAD half of the cipher operation, implemented once over any AWS-LC
// EVP_CIPHER with EVP_CIPH_FLAG_AEAD_CIPHER. A family supplies only the
// EVP_CIPHER, through the getter boundary/ciphers.h declares.
//
// A context holds one IV at a time, and a message uses it up: after a message
// finishes, fails, or is abandoned for a new key or IV length, the next message
// fails until it has a new IV.
//
// CCM needs the whole message at once: the length of the text, then the
// additional data, then the text, which settles the message and its tag without
// waiting for final. Each comes in one piece. A second piece of additional data
// replaces the first, as it does in OpenSSL.

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif

// A new context over |cipher|, with no key and no IV, encrypting.
void *awslc_prov_be_aead_new(const void *cipher);
void awslc_prov_be_aead_free(void *ctx);
// A generated IV, or the generator behind it, no longer counts as generated in
// the copy, because both contexts go on to use the same ones.
void *awslc_prov_be_aead_dup(const void *ctx);

// Starts a message in the direction |encrypt| gives. A NULL |key| keeps the
// previous key, and a NULL |iv| keeps the previous IV if no message used it. A
// non-NULL one must be exactly the context's length.
int awslc_prov_be_aead_init(void *ctx, const unsigned char *key, size_t key_len,
                            const unsigned char *iv, size_t iv_len,
                            int encrypt);
int awslc_prov_be_aead_encrypting(const void *ctx);

size_t awslc_prov_be_aead_iv_length(const void *ctx);
int awslc_prov_be_aead_set_iv_length(void *ctx, size_t len);

// The IV of the current or last message or, with a generator, the next one.
// awslc_prov_be_aead_iv_length bytes that live until the next call on |ctx|, or
// NULL when there is none yet.
const unsigned char *awslc_prov_be_aead_iv(const void *ctx);
// Whether the current or last message's IV came from AWS-LC's random number
// generator, or was counted up from one that did.
int awslc_prov_be_aead_iv_generated(const void *ctx);

// The deterministic IV construction of SP 800-38D section 8.2.1: a fixed field
// from the caller, then an invocation field that AWS-LC counts up. SIZE_MAX as
// |len| gives the whole first IV instead, and |in| holds the IV length. CCM
// takes only a fixed field, because a TLS 1.2 record carries the rest, and
// ChaCha20-Poly1305 only a whole IV, because its records carry none.
int awslc_prov_be_aead_set_iv_fixed(void *ctx, const unsigned char *in,
                                    size_t len);
// Loads the next IV of that construction and writes its last |len| bytes, which
// must be no more than the IV length.
int awslc_prov_be_aead_next_iv(void *ctx, unsigned char *out, size_t len);
// Loads the IV whose last |len| bytes the peer sent. Decryption only.
int awslc_prov_be_aead_set_iv_invocation(void *ctx, const unsigned char *in,
                                         size_t len);

// The tag length: the expected tag's when decrypting, otherwise the one this
// message will produce.
size_t awslc_prov_be_aead_tag_length(const void *ctx);
// A NULL |in| sets the length alone, which GCM refuses. For CCM the length is
// part of the message; for ChaCha20-Poly1305 it is only reported back.
int awslc_prov_be_aead_set_tag(void *ctx, const unsigned char *in, size_t len);
int awslc_prov_be_aead_get_tag(void *ctx, unsigned char *out, size_t len);

// Makes the next update a whole TLS 1.2 record. |in| is the record's additional
// data, with the length of everything after the header that the caller has.
int awslc_prov_be_aead_set_tls_aad(void *ctx, const unsigned char *in,
                                   size_t len);
// How much sealing that record adds past the length |in| gave, or 0.
size_t awslc_prov_be_aead_tls_aad_pad(const void *ctx);

// Runs |in| through the message as additional data when |out| is NULL, and as
// text otherwise. |out| must have room for |in_len| bytes. Outside CCM,
// decryption returns plaintext before final authenticates it. For CCM, both
// pointers NULL declare |in_len| as the length of the text to come.
//
// |*finished| is set when the call completed a message by itself, which a TLS
// record does. A record that fails leaves none of it in |out|.
int awslc_prov_be_aead_update(void *ctx, unsigned char *out, size_t *out_len,
                              const unsigned char *in, size_t in_len,
                              int *finished);
// Completes the message: the tag is ready when encrypting, and verified when
// decrypting. |*finished| is clear when an update had already settled it, and
// the result is then that update's.
int awslc_prov_be_aead_final(void *ctx, int *finished);
// Whether the last update or final failed only because the tag did not match or
// was never given. CCM never says so.
int awslc_prov_be_aead_tag_rejected(const void *ctx);

// Whether AWS-LC approves the message that just completed. AWS-LC's service
// indicator does not move for these ciphers, so this answers in its place.
int awslc_prov_be_aead_approved(const void *ctx);

#if defined(__cplusplus)
}  // extern "C"
#endif

#endif  // AWSLC_PROVIDER_BOUNDARY_AEAD_H
