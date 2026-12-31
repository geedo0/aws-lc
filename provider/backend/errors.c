// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Back side: draining AWS-LC's error queue and naming its reasons.

#include <openssl/err.h>

#include <stdio.h>
#include <string.h>

#include "boundary.h"

#if ERR_NUM_LIBS - 1 > AWSLC_PROV_ERROR_MAX_LIB
#error "AWS-LC has a library id too wide for a provider reason code"
#endif

// |library|'s reasons are looked up below this number. Library zero stands for
// the cross-library reasons. Loading the provider looks up every number below
// these limits, so they stay close to the reasons AWS-LC has.
static uint32_t awslc_prov_error_reason_limit(uint32_t library) {
  switch (library) {
    case 0:
      return AWSLC_PROV_ERROR_FIRST_OWN_REASON;
    case ERR_LIB_SYS:
      // The text is strerror's, which may be overwritten by its next call.
      return 0;
    case ERR_LIB_EVP:
      return 512;
    case ERR_LIB_SSL:
      return 1152;
    default:
      return 256;
  }
}

// AWS-LC's text for a reason, or NULL if it has none.
static const char *awslc_prov_error_reason_text(uint32_t library,
                                                uint32_t reason) {
  const char *text = NULL;

  if (reason == 0 || library >= ERR_NUM_LIBS ||
      reason >= awslc_prov_error_reason_limit(library)) {
    return NULL;
  }
  text = ERR_reason_error_string(ERR_PACK(library, reason));
  return strcmp(text, "unknown error") == 0 ? NULL : text;
}

const char *awslc_prov_error_next_reason(uint32_t *code) {
  uint32_t library = *code >> AWSLC_PROV_ERROR_LIB_SHIFT;
  uint32_t reason = *code - AWSLC_PROV_ERROR_REASON(library, 0);

  for (; library < ERR_NUM_LIBS; library++) {
    while (++reason < awslc_prov_error_reason_limit(library)) {
      const char *text = awslc_prov_error_reason_text(library, reason);
      if (text != NULL) {
        *code = AWSLC_PROV_ERROR_REASON(library, reason);
        return text;
      }
    }
    reason = AWSLC_PROV_ERROR_FIRST_OWN_REASON - 1;
  }
  return NULL;
}

void awslc_prov_error_clear(void) {
  // On an empty queue ERR_clear_error still frees every entry, which costs more
  // than a small digest.
  if (ERR_peek_error() != 0) {
    ERR_clear_error();
  }
}

int awslc_prov_error_shift(AWSLC_PROV_ERROR *out) {
  const char *file = NULL;
  const char *data = NULL;
  int line = 0;
  int flags = 0;
  uint32_t packed = 0;
  uint32_t library = 0;
  uint32_t reason = 0;

  if (out == NULL) {
    return 0;
  }
  awslc_prov_cleanse(out, sizeof(*out));

  packed = ERR_get_error_line_data(&file, &line, &data, &flags);
  if (packed == 0) {
    return 0;
  }
  library = (uint32_t)ERR_GET_LIB(packed);
  reason = (uint32_t)ERR_GET_REASON(packed);

  if (reason < AWSLC_PROV_ERROR_FIRST_OWN_REASON && library != ERR_LIB_SYS) {
    // AWS-LC's cross-library reasons retain their reason code.
    library = 0;
  }
  // For a reason that has no text, |detail| still names the library.
  out->reason = awslc_prov_error_reason_text(library, reason) == NULL
                    ? AWSLC_PROV_R_BACKEND_ERROR
                    : AWSLC_PROV_ERROR_REASON(library, reason);
  out->file = file;
  out->line = line;

  // Composed here because ERR_reason_error_string resolves against AWS-LC's
  // tables, which only this side can see. |data| belongs to the queue and dies on
  // the next call that touches it, so copy it now.
  if ((flags & ERR_FLAG_STRING) != 0 && data != NULL && data[0] != '\0') {
    snprintf(out->detail, sizeof(out->detail), "AWS-LC %s: %s: %s",
             ERR_lib_error_string(packed), ERR_reason_error_string(packed),
             data);
  } else {
    snprintf(out->detail, sizeof(out->detail), "AWS-LC %s: %s",
             ERR_lib_error_string(packed), ERR_reason_error_string(packed));
  }
  return 1;
}
