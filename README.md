# OQS

`ziran/oqs/keys` provides ML-DSA-44 (FIPS 204) signatures and ML-KEM-768
(FIPS 203) key exchange. `keys.c` and the pinned generic liboqs C sources compile
to ZX for both native and browser execution. The only host capability is secure
randomness through Ziran's `randomId` builtin. Programs that omit the module
acquire no post-quantum code. Callers own their keys and their storage.

Keys, signatures, ciphertexts, shared secrets and messages use the released
binary `number[]` interface. The module clears its temporary secret buffers.
Execution timing depends on the ZX runtime.

| Procedure | Does |
| --- | --- |
| `mlDsa44KeyPair()` | Makes an ML-DSA-44 key pair |
| `mlDsa44Sign(secret_key, message)` | Signs binary bytes (empty allowed); returns the 2420-byte signature |
| `mlDsa44Verify(public_key, message, signature)` | Checks a signature; `false` for invalid or malformed, `undefined` only when the provider fails |
| `mlKem768KeyPair()` | Makes an ML-KEM-768 key pair |
| `mlKem768Encapsulate(public_key)` | Encapsulates a fresh shared secret |
| `mlKem768Decapsulate(ciphertext, secret_key)` | Recovers the shared secret; altered ciphertexts decapsulate into a different secret (FIPS 203 implicit rejection) |
| `randomBytes(count)` | Returns count bytes from the system's secure random source |
| `cleanse(memory)` | Zeroes secret bytes in place before release |

The `mlDsa44*Bytes` and `mlKem768*Bytes` constants carry the original sizes:
public 1312, secret 2560, signature 2420, KEM public 1184, secret 2400,
ciphertext 1088 and shared secret 32. Messages and random requests are bounded
to 1 MiB. The Mesh envelope binds the KEM trio as its injected
`MlKem768Provider` (`{keygen,encapsulate,decapsulate}` over the same
`number[]` shapes).

## Building from source

From the Ziran checkout, prepare the SHA-256-verified liboqs 0.16.0 archive at
commit `3ad27a398f00c7066585aca4c5d2f210991f119b`:

```sh
sh modules/oqs/prepare.sh
```

`prepare.sh` selects the two-round Keccak loop, a third of the code at the same speed.
The C preprocessor expands the generic ML-DSA, ML-KEM and SHA-3 sources into the
SDK's project cache outside the source tree. Ziran compiles the resulting C
to ZX. Source-pinned installations use that same SDK cache. For a standalone
source checkout, run its `prepare.sh` with `ZIRAN_ROOT` set to the SDK checkout.
A built `keys.zx` carries all the algorithm code it needs. See
[third-party notices](THIRD_PARTY_NOTICES.txt) for upstream licensing.

## Checks

```sh
./ziran run modules/oqs/tests/check.ts
./ziran build modules/oqs/tests/check.ts --target web -o /tmp/oqs-check
node modules/oqs/tests/web-check.ts
```

The first two commands use the same test program on native and in Chromium
when the web output is served. The Node test uses the locked Noble implementation
as an independent interoperability check. The suites exercise signing of empty
and binary messages, alteration and malformed-input rejection, cross-provider
key exchange, implicit rejection of altered ciphertexts, randomness and
cleansing. `tests/fixtures.ts` holds the released native and browser vectors.
