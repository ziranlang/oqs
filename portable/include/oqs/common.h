#ifndef ZIRAN_OQS_PORTABLE_COMMON_H
#define ZIRAN_OQS_PORTABLE_COMMON_H

#include <stdlib.h>

#define OQS_API
#define OQS_USE_PTHREADS 0
#define OQS_EXIT_IF_NULLPTR(pointer, name)                                             \
  do {                                                                                 \
    if (!(pointer)) {                                                                  \
      abort();                                                                         \
    }                                                                                  \
  } while (0)

static void oqs_clear(void *data, size_t length) {
  volatile unsigned char *byte = data;
  while (length--) {
    *byte++ = 0;
  }
}

// The generic XKCP implementation only accesses natural-width lanes.
static void *OQS_MEM_aligned_alloc(size_t alignment, size_t length) {
  (void)alignment;
  return malloc(length);
}

static void OQS_MEM_aligned_secure_free(void *data, size_t length) {
  oqs_clear(data, length);
  free(data);
}

#endif
