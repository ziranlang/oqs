#include "protocol.h"
#include <stddef.h>
#include <ziran_value.h>

#include <ziran/dependencies/liboqs-3ad27a398f00c7066585aca4c5d2f210991f119b/zx-reference-v1.inc>

static zx_value random_block(void) {
  return zxv_random_id();
}

static unsigned hex_digit(unsigned character) {
  return character <= '9' ? character - '0' : character - 'a' + 10;
}

static int oqs_entropy(uint8_t *output, size_t length) {
  zx_value draw = zxv_callback(random_block);
  size_t filled = 0;
  while (filled < length) {
    zx_value outcome = zxv_protect(draw);
    if (!zxv_truth(zxv_get(outcome, zxv_number(0)))) {
      return -1;
    }
    zx_value block = zxv_get(outcome, zxv_number(1));
    for (size_t i = 0; i < 16 && filled < length; i++) {
      unsigned high = hex_digit((unsigned)zxv_char_code(block, 2 * i));
      unsigned low = hex_digit((unsigned)zxv_char_code(block, 2 * i + 1));
      output[filled++] = (uint8_t)(16 * high + low);
    }
  }
  return 0;
}

static size_t byte_count(zx_value bytes) {
  if (!zxv_is_array(bytes)) {
    zxv_throw(zxv_string("bytes.validBytes requires an array"));
  }
  return (size_t)zxv_length(bytes);
}

static int read_bytes(zx_value bytes, size_t length, uint8_t *output) {
  for (size_t i = 0; i < length; i++) {
    zx_value item = zxv_get(bytes, zxv_number(i));
    if (!zxv_is_number(item)) {
      return 0;
    }
    double byte = zxv_as_number(item);
    if (!(byte >= 0 && byte <= 255 && byte == (uint8_t)byte)) {
      return 0;
    }
    if (output) {
      output[i] = (uint8_t)byte;
    }
  }
  return 1;
}

static int read_fixed(zx_value bytes, size_t length, uint8_t *output) {
  return byte_count(bytes) == length && read_bytes(bytes, length, output);
}

static void release_bytes(uint8_t *bytes, size_t length) {
  oqs_clear(bytes, length);
  free(bytes);
}

static uint8_t *read_message(zx_value message, size_t length) {
  if (length > BYTE_LIMIT) {
    return NULL;
  }
  uint8_t *bytes = malloc(length ? length : 1);
  if (bytes && !read_bytes(message, length, bytes)) {
    release_bytes(bytes, length);
    return NULL;
  }
  return bytes;
}

static zx_value publish_bytes(const uint8_t *bytes, size_t length) {
  zx_value array = zxv_array();
  for (size_t i = 0; i < length; i++) {
    zxv_set(array, zxv_number(i), zxv_number(bytes[i]));
  }
  return array;
}

static zx_value publish_key_pair(const uint8_t *public_key, size_t public_size,
                                 const uint8_t *secret_key, size_t secret_size) {
  return zxv_record("public_key", publish_bytes(public_key, public_size), "secret_key",
                    publish_bytes(secret_key, secret_size));
}

static zx_value dsa_key_pair(void) {
  uint8_t public_key[DSA_PUBLIC_BYTES], secret_key[DSA_SECRET_BYTES];
  zx_value result = zxv_undefined();
  if (!ziran_mldsa_keypair(public_key, secret_key)) {
    result =
        publish_key_pair(public_key, sizeof public_key, secret_key, sizeof secret_key);
  }
  oqs_clear(secret_key, sizeof secret_key);
  return result;
}

static zx_value dsa_sign(zx_value secret_key, zx_value message) {
  uint8_t key[DSA_SECRET_BYTES], signature[DSA_SIGNATURE_BYTES];
  zx_value result = zxv_undefined();
  if (read_fixed(secret_key, sizeof key, key)) {
    if (!zxv_is_array(message)) {
      oqs_clear(key, sizeof key);
      byte_count(message);
      return result;
    }
    size_t length = (size_t)zxv_length(message);
    uint8_t *bytes = read_message(message, length);
    if (bytes) {
      if (!ziran_mldsa_signature(signature, bytes, length, NULL, 0, key)) {
        result = publish_bytes(signature, sizeof signature);
      }
      release_bytes(bytes, length);
    }
  }
  oqs_clear(key, sizeof key);
  return result;
}

static zx_value dsa_verify(zx_value public_key, zx_value message, zx_value signature) {
  uint8_t key[DSA_PUBLIC_BYTES], signed_bytes[DSA_SIGNATURE_BYTES];
  if (!read_fixed(public_key, sizeof key, key)) {
    return zxv_boolean(0);
  }
  size_t length = byte_count(message);
  uint8_t *bytes = read_message(message, length);
  if (!bytes) {
    return zxv_boolean(0);
  }
  if (!zxv_is_array(signature)) {
    release_bytes(bytes, length);
    byte_count(signature);
    return zxv_undefined();
  }
  size_t signature_length = (size_t)zxv_length(signature);
  zx_value result = zxv_boolean(0);
  if (signature_length == sizeof signed_bytes &&
      read_bytes(signature, signature_length, signed_bytes)) {
    result =
        zxv_boolean(!ziran_mldsa_verify(signed_bytes, bytes, length, NULL, 0, key));
  } else if (signature_length > sizeof signed_bytes &&
             read_bytes(signature, signature_length, NULL)) {
    // Preserve the request failure for an oversized, otherwise valid signature.
    result = zxv_undefined();
  }
  release_bytes(bytes, length);
  return result;
}

static zx_value kem_key_pair(void) {
  uint8_t public_key[KEM_PUBLIC_BYTES], secret_key[KEM_SECRET_BYTES];
  zx_value result = zxv_undefined();
  if (!ziran_mlkem_keypair(public_key, secret_key)) {
    result =
        publish_key_pair(public_key, sizeof public_key, secret_key, sizeof secret_key);
  }
  oqs_clear(secret_key, sizeof secret_key);
  return result;
}

static zx_value kem_encapsulate(zx_value public_key) {
  uint8_t key[KEM_PUBLIC_BYTES], ciphertext[KEM_CIPHERTEXT_BYTES];
  uint8_t shared_secret[KEM_SHARED_BYTES];
  zx_value result = zxv_undefined();
  if (read_fixed(public_key, sizeof key, key) &&
      !ziran_mlkem_enc(ciphertext, shared_secret, key)) {
    result =
        zxv_record("ciphertext", publish_bytes(ciphertext, sizeof ciphertext),
                   "shared_secret", publish_bytes(shared_secret, sizeof shared_secret));
  }
  oqs_clear(shared_secret, sizeof shared_secret);
  return result;
}

static zx_value kem_decapsulate(zx_value ciphertext, zx_value secret_key) {
  uint8_t encrypted[KEM_CIPHERTEXT_BYTES], key[KEM_SECRET_BYTES];
  uint8_t shared_secret[KEM_SHARED_BYTES];
  zx_value result = zxv_undefined();
  if (read_fixed(ciphertext, sizeof encrypted, encrypted) &&
      read_fixed(secret_key, sizeof key, key) &&
      !ziran_mlkem_dec(shared_secret, encrypted, key)) {
    result = publish_bytes(shared_secret, sizeof shared_secret);
  }
  oqs_clear(key, sizeof key);
  oqs_clear(shared_secret, sizeof shared_secret);
  return result;
}

static zx_value random_bytes(zx_value count) {
  if (!zxv_is_number(count)) {
    return zxv_undefined();
  }
  double length = zxv_as_number(count);
  if (!(length >= 1 && length <= BYTE_LIMIT && length == (size_t)length)) {
    return zxv_undefined();
  }
  uint8_t *bytes = malloc((size_t)length);
  if (!bytes) {
    return zxv_undefined();
  }
  zx_value result = zxv_undefined();
  if (!oqs_entropy(bytes, (size_t)length)) {
    result = publish_bytes(bytes, (size_t)length);
  }
  release_bytes(bytes, (size_t)length);
  return result;
}

static void cleanse(zx_value memory) {
  if (zxv_is_array(memory)) {
    size_t length = (size_t)zxv_length(memory);
    for (size_t i = 0; i < length; i++) {
      zxv_set(memory, zxv_number(i), zxv_number(0));
    }
  }
}

static void zx_module_init(void) {
  zxv_type_source(
      "export interface MlDsa44Keys { public_key: number[]; secret_key: "
      "number[]; }\n"
      "export interface MlKem768Keys { public_key: number[]; secret_key: "
      "number[]; }\n"
      "export interface MlKem768Encapsulation { ciphertext: number[]; "
      "shared_secret: number[]; }\n"
      "export declare const mlDsa44PublicKeyBytes: 1312;\n"
      "export declare const mlDsa44SecretKeyBytes: 2560;\n"
      "export declare const mlDsa44SignatureBytes: 2420;\n"
      "export declare const mlKem768PublicKeyBytes: 1184;\n"
      "export declare const mlKem768SecretKeyBytes: 2400;\n"
      "export declare const mlKem768CiphertextBytes: 1088;\n"
      "export declare const mlKem768SharedSecretBytes: 32;\n"
      "export declare const mlDsa44KeyPair: () => MlDsa44Keys | undefined;\n"
      "export declare const mlDsa44Sign: (secret_key: number[], message: "
      "number[]) => number[] | undefined;\n"
      "export declare const mlDsa44Verify: (public_key: number[], message: "
      "number[], signature: number[]) => boolean | undefined;\n"
      "export declare const mlKem768KeyPair: () => MlKem768Keys | undefined;\n"
      "export declare const mlKem768Encapsulate: (public_key: number[]) => "
      "MlKem768Encapsulation | undefined;\n"
      "export declare const mlKem768Decapsulate: (ciphertext: number[], "
      "secret_key: number[]) => number[] | undefined;\n"
      "export declare const randomBytes: (count: number) => number[] | "
      "undefined;\n"
      "export declare const cleanse: (memory: number[]) => void;\n");
  zxv_export("mlDsa44PublicKeyBytes", zxv_number(DSA_PUBLIC_BYTES));
  zxv_export("mlDsa44SecretKeyBytes", zxv_number(DSA_SECRET_BYTES));
  zxv_export("mlDsa44SignatureBytes", zxv_number(DSA_SIGNATURE_BYTES));
  zxv_export("mlKem768PublicKeyBytes", zxv_number(KEM_PUBLIC_BYTES));
  zxv_export("mlKem768SecretKeyBytes", zxv_number(KEM_SECRET_BYTES));
  zxv_export("mlKem768CiphertextBytes", zxv_number(KEM_CIPHERTEXT_BYTES));
  zxv_export("mlKem768SharedSecretBytes", zxv_number(KEM_SHARED_BYTES));
  zxv_export("mlDsa44KeyPair", zxv_callback(dsa_key_pair));
  zxv_export("mlDsa44Sign", zxv_callback(dsa_sign));
  zxv_export("mlDsa44Verify", zxv_callback(dsa_verify));
  zxv_export("mlKem768KeyPair", zxv_callback(kem_key_pair));
  zxv_export("mlKem768Encapsulate", zxv_callback(kem_encapsulate));
  zxv_export("mlKem768Decapsulate", zxv_callback(kem_decapsulate));
  zxv_export("randomBytes", zxv_callback(random_bytes));
  zxv_export("cleanse", zxv_callback(cleanse));
}
