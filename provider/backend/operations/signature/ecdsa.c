// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/nid.h>

#include <string.h>

#include "backend/operations/signature/signature.h"
#include "boundary.h"
#include "boundary/operations/ec.h"

// The signature algorithm each digest makes: RFC 5758 section 3.2, with SHA-1
// from RFC 3279 section 2.2.3 and SHA-3 from NIST's sigAlgs arc.
static const struct {
  int digest_nid;
  const char *oid;
} awslc_prov_ecdsa_algorithms[] = {
    {NID_sha1, "1.2.840.10045.4.1"},
    {NID_sha224, "1.2.840.10045.4.3.1"},
    {NID_sha256, "1.2.840.10045.4.3.2"},
    {NID_sha384, "1.2.840.10045.4.3.3"},
    {NID_sha512, "1.2.840.10045.4.3.4"},
    {NID_sha3_224, "2.16.840.1.101.3.4.3.9"},
    {NID_sha3_256, "2.16.840.1.101.3.4.3.10"},
    {NID_sha3_384, "2.16.840.1.101.3.4.3.11"},
    {NID_sha3_512, "2.16.840.1.101.3.4.3.12"},
};

void *awslc_prov_be_ecdsa_new(void *ec,
                              AWSLC_PROV_SIGNATURE_OPERATION operation,
                              const char *digest) {
  EVP_PKEY *pkey = EVP_PKEY_new();
  AWSLC_PROV_SIGNATURE *sig = NULL;

  if (pkey != NULL && EVP_PKEY_set1_EC_KEY(pkey, (EC_KEY *)ec)) {
    sig = awslc_prov_signature_new(pkey, operation, digest);
  }
  EVP_PKEY_free(pkey);
  return sig;
}

void *awslc_prov_be_ecdsa_renew(const void *sig,
                                AWSLC_PROV_SIGNATURE_OPERATION operation,
                                const char *digest) {
  return awslc_prov_signature_new(((const AWSLC_PROV_SIGNATURE *)sig)->pkey,
                                  operation, digest);
}

int awslc_prov_be_ecdsa_set_digest(void *sig, const char *digest) {
  return awslc_prov_signature_set_digest((AWSLC_PROV_SIGNATURE *)sig, digest);
}

int awslc_prov_be_ecdsa_set_digest_size(void *sig_ptr, size_t size) {
  AWSLC_PROV_SIGNATURE *sig = (AWSLC_PROV_SIGNATURE *)sig_ptr;

  if (sig == NULL) {
    return 0;
  }
  if (awslc_prov_signature_md(sig) != NULL) {
    return size == awslc_prov_be_ecdsa_digest_size(sig);
  }
  sig->digest_size = size;
  return 1;
}

size_t awslc_prov_be_ecdsa_digest_size(const void *sig_ptr) {
  const AWSLC_PROV_SIGNATURE *sig = (const AWSLC_PROV_SIGNATURE *)sig_ptr;
  const EVP_MD *md = awslc_prov_signature_md(sig);

  if (md != NULL) {
    return EVP_MD_size(md);
  }
  return sig == NULL ? 0 : sig->digest_size;
}

// RFC 5758 section 3.2 leaves the parameters out:
//
//   AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER }
int awslc_prov_be_ecdsa_algorithm_id(
    const void *sig, unsigned char out[AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN],
    size_t *out_len) {
  const EVP_MD *md = awslc_prov_signature_md((const AWSLC_PROV_SIGNATURE *)sig);
  const char *oid = NULL;
  CBB cbb, algorithm, object;

  for (size_t i = 0;
       md != NULL && i < AWSLC_PROV_COUNT(awslc_prov_ecdsa_algorithms); i++) {
    if (awslc_prov_ecdsa_algorithms[i].digest_nid == EVP_MD_type(md)) {
      oid = awslc_prov_ecdsa_algorithms[i].oid;
    }
  }
  if (oid == NULL ||
      !CBB_init_fixed(&cbb, out, AWSLC_PROV_ECDSA_MAX_ALGORITHM_ID_LEN)) {
    return 0;
  }
  if (!CBB_add_asn1(&cbb, &algorithm, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1(&algorithm, &object, CBS_ASN1_OBJECT) ||
      !CBB_add_asn1_oid_from_text(&object, oid, strlen(oid)) ||
      !CBB_finish(&cbb, NULL, out_len)) {
    CBB_cleanup(&cbb);
    return 0;
  }
  return 1;
}
