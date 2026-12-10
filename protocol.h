#ifndef ZIRAN_OQS_PROTOCOL_H
#define ZIRAN_OQS_PROTOCOL_H

// ML-DSA-44 (FIPS 204) and ML-KEM-768 (FIPS 203) sizes in bytes, plus the
// binary message and random-byte limits. Requests are JSON strings with
// hex-encoded fields; 1 MiB of bytes becomes 2 MiB of hex, so the request cap
// covers a full-size message next to a secret key.
enum {
  DSA_PUBLIC_BYTES = 1312,
  DSA_SECRET_BYTES = 2560,
  DSA_SIGNATURE_BYTES = 2420,
  KEM_PUBLIC_BYTES = 1184,
  KEM_SECRET_BYTES = 2400,
  KEM_CIPHERTEXT_BYTES = 1088,
  KEM_SHARED_BYTES = 32,
  BYTE_LIMIT = 1048576,
  REQUEST_UNITS = 2200000
};

#endif
