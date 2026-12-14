/* Translation unit for the pinned, generic liboqs implementations. */
#include <stddef.h>
#include <stdint.h>

static int oqs_entropy(uint8_t *output, size_t length);

// ZX stores C integers little-endian, independent of the physical host.
#define LITTLE_ENDIAN 1234

#include <common/sha3/xkcp_low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c>
// Keep the generic SHA3 translation unit's own dispatch configuration.
#undef KeccakF1600_FastLoop_supported
#include <common/sha3/xkcp_sha3.c>
#include <common/sha3/sha3.c>
#include <common/pqclean_shims/fips202.c>

// Adapt the ML-KEM non-incremental names to liboqs's incremental context.
#define shake128ctx shake128incctx
#define shake128_release shake128_inc_ctx_release

#define MLK_CONFIG_FILE <stdint.h>
#define MLK_CONFIG_NAMESPACE_PREFIX ziran_mlkem
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_SERIAL_FIPS202_ONLY
#define MLK_CONFIG_FIPS202_CUSTOM_HEADER                                               \
<kem/ml_kem/mlkem-native_ml-kem-768_ref/integration/liboqs/fips202_glue.h>
#define MLK_CONFIG_CUSTOM_ZEROIZE
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#define MLK_CONFIG_NO_ASM_VALUE_BARRIER
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define mlk_zeroize oqs_clear
#define mlk_randombytes oqs_entropy

#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/verify.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/compress.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/poly.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/poly_k.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/sampling.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/indcpa.c>
#include <kem/ml_kem/mlkem-native_ml-kem-768_ref/mlkem/src/kem.c>

#define MLD_CONFIG_FILE <stdint.h>
#define MLD_CONFIG_NAMESPACE_PREFIX ziran_mldsa
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_SERIAL_FIPS202_ONLY
#define MLD_CONFIG_FIPS202_CUSTOM_HEADER                                               \
<sig/ml_dsa/mldsa-native_ml-dsa-44_ref/integration/liboqs/fips202_glue.h>
#define MLD_CONFIG_CUSTOM_ZEROIZE
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#define MLD_CONFIG_NO_ASM_VALUE_BARRIER
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define mld_zeroize oqs_clear
#define mld_randombytes oqs_entropy

#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/ct.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/packing.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/poly.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/poly_kl.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/polyvec.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/polyvec_lazy.c>
#include <sig/ml_dsa/mldsa-native_ml-dsa-44_ref/mldsa/src/sign.c>
