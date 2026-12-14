# Oqs source security audit

An internal authored source review of this module, kept separate from tests,
benchmarks and self-reporting. It records what was reviewed, the findings with
line and run evidence, and the limits of the review. This is not an external
independent audit and makes no such claim.

This archived review covers the former native and browser host providers.
Its source fingerprints predate the portable ZX implementation.

## Scope and method

Reviewed files (SHA-256 in report.json): keys.ts, liboqs.c, web.ts,
service.json, prepare.sh, prepare-android.sh, zx-package.json at commit
d1853bf59d228e7c6fecb57bc5e1687fcf9cbef1. The review covered the native,
browser and Android provider boundaries, request parsing and limits, random
number sources, key handling and cleansing, dependency pinning and the
algorithm level.

Method: full line review of each file, then focused verification. The guest and
browser interop suites pass on the real providers (39 + 38 checks, including
the pinned native/browser fixture vectors, cross-encapsulation and decapsulation
and implicit rejection of altered ciphertexts). All four module C providers
compile clean with -Wall -Wextra. Boundary coverage through the public APIs
checked accepted/rejected behavior for empty, binary, malformed and altered
inputs; no exploit or reproduction work was performed and none is needed here.

## Findings

See report.json for the machine-readable list with evidence. Summary:

- OQS-1 (low, fixed): the prepare scripts failed on the relocated checkout
  because the CMake build cache recorded the old source path and the pkg-config
  prefix still pointed at /home/wao/tao. Repaired with a staleness guard that
  reconfigures a moved build tree; the rebuild and both test suites were
  re-verified afterwards.
- OQS-2 (low, accepted): verification reports malformed or invalid signatures
  as valid:false, while modules/mldsa44 reports wrong lengths as request
  errors. Both are safe; the difference matters to shared envelope code and is
  recorded for the parent to normalize deliberately.
- OQS-3 (low, accepted): hex transport and JS strings retain secret copies that
  cannot be zeroized; only guest number[] arrays are cleansable and the
  providers wipe their own byte buffers. Documented in the module README.
- OQS-4 (medium, accepted): liboqs 0.16 is an unvalidated reference
  implementation. Its pinned SECURITY.md keeps timing side channels in scope
  and publishes per-algorithm constant-time test results; it is not a
  FIPS-validated module. The module builds only ML-DSA-44 and ML-KEM-768 with
  generic code, no OpenSSL and a digest-pinned archive, which narrows the
  surface but does not change the assurance level.
- OQS-5 (low, accepted): the Android dependency build selects the newest
  installed NDK instead of pinning a revision.

## Exclusions

- Third-party internals (liboqs C sources, OpenSSL 3.5.10,
  @noble/post-quantum 0.7.1) were not line-audited; they are pinned
  dependencies verified behaviorally at this integration boundary.
- No side-channel, timing, fuzzing or penetration testing was performed; the
  owner scoped this audit to source review with safe accepted/rejected coverage.
- FIPS 203 errata (2025-11-17) and FIPS 204 errata (2026-07-31) items are
  provider-internal algorithm details; whether the pinned provider versions
  incorporate them was not verified line by line (a recorded comparison gap).
  Behavior is pinned by the interop fixtures instead.
- The mesh envelope, key persistence and transport layers are owned elsewhere
  and were not reviewed here.
- Standards facts: the NIST project, FIPS 203 and FIPS 204 pages were fetched
  and inspected directly on 2026-12-08; NIST IR 8547 and the CNSA 2.0/CSfC
  status rest on the coordinator same-day official-page evidence (the NSA FAQ
  fetch returned 403, so annex documents were used instead of the full FAQ).

## Verification log

- desktop_run 606b9f1f6f3ac7484769c7716932529ba771: ./ziran run modules/oqs/tests/check.ts (39 checks
  passed) and node modules/oqs/tests/web-check.ts (38 checks passed) on the
  rebuilt prefix.
- desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2: all four module C providers compile clean with
  -Wall -Wextra against the pinned liboqs and OpenSSL 3.5.10 headers.
- desktop_run aba6082c4786fcbcb3dc9613ee388ba82d26 and b32c1f802e3e88944f4a704380bc64c8336d: stale-cache diagnosis and the repaired
  prepare rebuild with the corrected prefix.

The Android host dependency follow-up reviewed `1c18513`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `fc6cdef`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.

The SDK follow-up reviewed `517712b`. The package manifest pins match the
SDK cohort. The existing provider source hashes match the preceding review.

The declaration refresh advances the peer manifest pins for
ziran/bytes@346b36e1d0ea, ziran/host@3e9b517b8be8.

Source follow-up at `7f728e4`. Compared keys.ts with its prior reviewed
fingerprint. The only source change is the import of fixed host or UI
bindings from the canonical core. The called binding, arguments, and
provider implementations are identical.

## Typed native key facade

C now validates the typed byte arrays, writes the existing provider packets
and checks the type and length of each decoded reply. Linux and Android use
liboqs. The same facade runs in browser WebAssembly and calls the pinned
`@noble/post-quantum` provider. `cleanse()` writes zeros to the caller's array,
including aliased references. The hex and JSON strings that carry the
provider request and reply remain subject to the existing runtime lifecycle.

Reviewed source `99c80e8`. The existing interop fixture passed 39 cases on Linux and 39 in Chromium through the Wasm bindings. The independent browser provider suite passed 38 cases. Twelve reply modes matched 336 historical outputs and 144 complete provider packets. Coverage includes maximum-size signing and random requests, invalid and wrong-length signatures, malformed and oversized replies, mixed-case hex, and aliased cleansing. An unsigned Android build included both ARM ABIs. The standard build and format checks passed locally.

The manifest follow-up at `0eab09386e54` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.
