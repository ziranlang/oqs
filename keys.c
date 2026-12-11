#include "protocol.h"
#include "../bytes/ziran_bytes.h"
#include "zx/heap.h"
#include "zx/json.h"

#include <math.h>

static ZxValue arg(const ZxValue *args, size_t count, size_t index) {
  return index < count ? args[index] : zx_void();
}

static ZxValue field(ZxRuntime *r, ZxValue value, const char *name) {
  return value.type == ZX_OBJECT ? zx_get(r, value, zx_utf8(r, name)) : zx_void();
}

static int is_true(ZxValue value) {
  return value.type == ZX_BOOLEAN && value.number != 0;
}

static ZxValue invoke(ZxRuntime *r, ZxValue provider, const char *op,
                      const char *const *fields, const ZxValue *values, size_t count) {
  ZxValue request = zx_object(r, NULL, NULL, 0);
  zx_set(r, request, zx_utf8(r, "op"), zx_utf8(r, op));
  for (size_t i = 0; i < count; ++i) {
    zx_set(r, request, zx_utf8(r, fields[i]), values[i]);
  }
  request = zx_json_stringify(r, request);
  ZxValue reply = zx_call(r, provider, &request, 1);
  if (reply.type != ZX_STRING || reply.heap->length > REQUEST_UNITS) {
    return zx_void();
  }
  ZxValue parsed = zx_json_parse(r, reply, 1);
  if (!is_true(field(r, parsed, "ok"))) {
    return zx_void();
  }
  ZxValue body = field(r, parsed, "value");
  return is_true(field(r, body, "ok")) ? body : zx_void();
}

static int integer(ZxValue value, size_t min, size_t max) {
  return value.type == ZX_NUMBER && value.number >= (double)min &&
         value.number <= (double)max && floor(value.number) == value.number;
}

static int valid_bytes(ZxValue value, size_t min, size_t max) {
  if (value.type != ZX_ARRAY) {
    zx_error("bytes.validBytes requires an array");
  }
  size_t length = value.heap->length;
  if (length < min || length > max) {
    return 0;
  }
  for (size_t i = 0; i < length; ++i) {
    if (!integer(value.heap->items[i], 0, 255)) {
      return 0;
    }
  }
  return 1;
}

static ZxValue encode(ZxRuntime *r, ZxValue value) {
  size_t length = value.heap->length;
  if (length > SIZE_MAX / 2) {
    zx_error("hex size overflow");
  }
  ZxValue text = zx_heap_value(r, ZX_STRING, length * 2);
  for (size_t i = 0; i < length; ++i) {
    uint8_t byte = (uint8_t)value.heap->items[i].number;
    char hex[2];
    zx_hex_encode(&byte, hex, 1);
    text.heap->text[2 * i] = (uint16_t)hex[0];
    text.heap->text[2 * i + 1] = (uint16_t)hex[1];
  }
  return text;
}

static ZxValue reply_bytes(ZxRuntime *r, ZxValue reply, const char *name,
                           size_t length) {
  ZxValue text = field(r, reply, name);
  if (text.type != ZX_STRING || text.heap->length != length * 2 ||
      !zx_hex_valid(text.heap->text, text.heap->length)) {
    return zx_void();
  }
  ZxValue bytes = zx_heap_value(r, ZX_ARRAY, length);
  for (size_t i = 0; i < length; ++i) {
    int high = zx_hex_digit(text.heap->text[2 * i]);
    int low = zx_hex_digit(text.heap->text[2 * i + 1]);
    bytes.heap->items[i] = zx_number(16 * high + low);
  }
  return bytes;
}

static ZxValue reply_pair(ZxRuntime *r, ZxValue reply, const char *first,
                          size_t first_size, const char *second, size_t second_size) {
  ZxValue a = reply_bytes(r, reply, first, first_size);
  ZxValue b = reply_bytes(r, reply, second, second_size);
  if (a.type == ZX_VOID || b.type == ZX_VOID) {
    return zx_void();
  }
  ZxValue names[] = {zx_utf8(r, first), zx_utf8(r, second)};
  ZxValue values[] = {a, b};
  return zx_object(r, names, values, 2);
}

static ZxValue dsa_keypair(ZxRuntime *r, ZxValue self, const ZxValue *args,
                           size_t count) {
  (void)self;
  ZxValue reply = invoke(r, arg(args, count, 0), "ml_dsa_44_keypair", NULL, NULL, 0);
  return reply_pair(r, reply, "public_key", DSA_PUBLIC_BYTES, "secret_key",
                    DSA_SECRET_BYTES);
}

static ZxValue dsa_sign(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  ZxValue key = arg(args, count, 1), message = arg(args, count, 2);
  if (!valid_bytes(key, DSA_SECRET_BYTES, DSA_SECRET_BYTES) ||
      !valid_bytes(message, 0, BYTE_LIMIT)) {
    return zx_void();
  }
  const char *names[] = {"secret_key", "message"};
  ZxValue values[] = {encode(r, key), encode(r, message)};
  ZxValue reply = invoke(r, args[0], "ml_dsa_44_sign", names, values, 2);
  return reply_bytes(r, reply, "signature", DSA_SIGNATURE_BYTES);
}

static ZxValue dsa_verify(ZxRuntime *r, ZxValue self, const ZxValue *args,
                          size_t count) {
  (void)self;
  ZxValue key = arg(args, count, 1), message = arg(args, count, 2);
  ZxValue signature = arg(args, count, 3);
  // Nonempty signatures of the wrong length are handled by the provider.
  if (!valid_bytes(key, DSA_PUBLIC_BYTES, DSA_PUBLIC_BYTES) ||
      !valid_bytes(message, 0, BYTE_LIMIT) || !valid_bytes(signature, 1, SIZE_MAX)) {
    return zx_boolean(0);
  }
  const char *names[] = {"public_key", "message", "signature"};
  ZxValue values[] = {encode(r, key), encode(r, message), encode(r, signature)};
  ZxValue reply = invoke(r, args[0], "ml_dsa_44_verify", names, values, 3);
  ZxValue valid = field(r, reply, "valid");
  return valid.type == ZX_BOOLEAN ? valid : zx_void();
}

static ZxValue kem_keypair(ZxRuntime *r, ZxValue self, const ZxValue *args,
                           size_t count) {
  (void)self;
  ZxValue reply = invoke(r, arg(args, count, 0), "ml_kem_768_keypair", NULL, NULL, 0);
  return reply_pair(r, reply, "public_key", KEM_PUBLIC_BYTES, "secret_key",
                    KEM_SECRET_BYTES);
}

static ZxValue kem_encapsulate(ZxRuntime *r, ZxValue self, const ZxValue *args,
                               size_t count) {
  (void)self;
  ZxValue key = arg(args, count, 1);
  if (!valid_bytes(key, KEM_PUBLIC_BYTES, KEM_PUBLIC_BYTES)) {
    return zx_void();
  }
  const char *names[] = {"public_key"};
  ZxValue values[] = {encode(r, key)};
  ZxValue reply = invoke(r, args[0], "ml_kem_768_encapsulate", names, values, 1);
  return reply_pair(r, reply, "ciphertext", KEM_CIPHERTEXT_BYTES, "shared_secret",
                    KEM_SHARED_BYTES);
}

static ZxValue kem_decapsulate(ZxRuntime *r, ZxValue self, const ZxValue *args,
                               size_t count) {
  (void)self;
  ZxValue ciphertext = arg(args, count, 1), key = arg(args, count, 2);
  if (!valid_bytes(ciphertext, KEM_CIPHERTEXT_BYTES, KEM_CIPHERTEXT_BYTES) ||
      !valid_bytes(key, KEM_SECRET_BYTES, KEM_SECRET_BYTES)) {
    return zx_void();
  }
  const char *names[] = {"ciphertext", "secret_key"};
  ZxValue values[] = {encode(r, ciphertext), encode(r, key)};
  ZxValue reply = invoke(r, args[0], "ml_kem_768_decapsulate", names, values, 2);
  return reply_bytes(r, reply, "shared_secret", KEM_SHARED_BYTES);
}

static ZxValue random_bytes(ZxRuntime *r, ZxValue self, const ZxValue *args,
                            size_t count) {
  (void)self;
  ZxValue length = arg(args, count, 1);
  if (!integer(length, 1, BYTE_LIMIT)) {
    return zx_void();
  }
  const char *names[] = {"count"};
  ZxValue reply = invoke(r, args[0], "random", names, &length, 1);
  return reply_bytes(r, reply, "bytes", (size_t)length.number);
}

static ZxValue cleanse(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)r;
  (void)self;
  ZxValue memory = arg(args, count, 0);
  if (memory.type == ZX_ARRAY) {
    for (size_t i = 0; i < memory.heap->length; ++i) {
      memory.heap->items[i] = zx_number(0);
    }
  }
  return zx_void();
}

void zx_oqs_register(ZxRuntime *r, void *platform) {
  (void)platform;
  zx_register_native(r, "oqs.mlDsa44KeyPair", dsa_keypair);
  zx_register_native(r, "oqs.mlDsa44Sign", dsa_sign);
  zx_register_native(r, "oqs.mlDsa44Verify", dsa_verify);
  zx_register_native(r, "oqs.mlKem768KeyPair", kem_keypair);
  zx_register_native(r, "oqs.mlKem768Encapsulate", kem_encapsulate);
  zx_register_native(r, "oqs.mlKem768Decapsulate", kem_decapsulate);
  zx_register_native(r, "oqs.randomBytes", random_bytes);
  zx_register_native(r, "oqs.cleanse", cleanse);
}
