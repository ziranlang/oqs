#!/bin/sh
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "${ZIRAN_ROOT:-$module/../..}"

case ${XDG_CACHE_HOME:-} in
    /*) cache_home=$XDG_CACHE_HOME ;;
    *) cache_home=$HOME/.cache ;;
esac
project=$(printf '%s' "$PWD" | sha256sum | cut -d' ' -f1)

commit=3ad27a398f00c7066585aca4c5d2f210991f119b
digest=70ab2c8a4f422d294e5ac0e8476923757f5a1c1ab18783d3985a86e55f6daabe
cache=$cache_home/ziran/projects/$project/dependencies/liboqs-$commit
archive=$cache/liboqs-$commit.tar.gz

mkdir -p "$cache"
exec 9>"$cache/portable.lock"
flock 9
if [ ! -f "$archive" ]; then
    curl -fsSL -o "$archive.download" \
        "https://github.com/open-quantum-safe/liboqs/archive/$commit.tar.gz"
    printf '%s  %s\n' "$digest" "$archive.download" | sha256sum -c -
    mv "$archive.download" "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -

scratch=$(mktemp -d "$cache/portable.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/source" "$scratch/include/oqs"
tar -xzf "$archive" --strip-components=1 -C "$scratch/source"
source=$scratch/source/src
for header in sha3.h sha3_ops.h; do
    cp "$source/common/sha3/$header" "$scratch/include/oqs/"
done

# Upstream writes all 24 Keccak rounds out, twice. Its two-round loop computes the
# same with a twelfth of the code.
keccak=$source/common/sha3/xkcp_low/KeccakP-1600/plain-64bits
sed -i 's/^#define FullUnrolling$/#define Unrolling 2/' "$keccak/KeccakP-1600-opt64.c"
grep -q '^#define Unrolling 2$' "$keccak/KeccakP-1600-opt64.c"
sed -i 's/for(i=/for(unsigned int i=/' "$keccak/KeccakP-1600-unrolling.macros"

# Only preprocessing happens here. The SDK lowers the resulting C to ZX.
"${CC:-cc}" -E -P -undef -nostdinc -DZIRAN_PORTABLE_VALUE_H -DZIRAN_STDDEF_H \
    -isystem src/compiler/frontends/c99/include \
    -I "$module/portable/include" -I "$scratch/include" \
    -I "$source" -I "$source/common/pqclean_shims" \
    "$module/portable/reference.c" -o "$scratch/reference.i"

# The SHA3 source is linked within keys.c. Hide its C entry points from bindings.
sed -E 's/^[[:blank:]]*(void|size_t) (OQS_SHA3_|Keccak[FP]1600_)/static \1 \2/' \
    "$scratch/reference.i" > "$scratch/zx-reference-v2.inc"
mv "$scratch/zx-reference-v2.inc" "$cache/zx-reference-v2.inc"
