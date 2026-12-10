import { native, service } from "ziran";

// ML-DSA-44 (FIPS 204) and ML-KEM-768 (FIPS 203) from liboqs, matching the
// original liboqs module for Ziran. Keys, signatures, ciphertexts, shared
// secrets and messages are binary number[] bytes; the host request and reply
// carry hex strings internally. Failed requests return undefined, except that
// verification reports false for malformed or invalid signatures.
export const mlDsa44PublicKeyBytes = 1312;
export const mlDsa44SecretKeyBytes = 2560;
export const mlDsa44SignatureBytes = 2420;
export const mlKem768PublicKeyBytes = 1184;
export const mlKem768SecretKeyBytes = 2400;
export const mlKem768CiphertextBytes = 1088;
export const mlKem768SharedSecretBytes = 32;

export interface MlDsa44Keys {
  public_key: number[];
  secret_key: number[];
}

export interface MlKem768Keys {
  public_key: number[];
  secret_key: number[];
}

export interface MlKem768Encapsulation {
  ciphertext: number[];
  shared_secret: number[];
}

type Provider = (request: string) => string | undefined;

const provider = service("oqs");

const callMlDsa44KeyPair: (provider: Provider) => MlDsa44Keys | undefined =
  native("oqs.mlDsa44KeyPair");
// Makes an ML-DSA-44 (FIPS 204) key pair.
export function mlDsa44KeyPair(): MlDsa44Keys | undefined {
  return callMlDsa44KeyPair(provider);
}

const callMlDsa44Sign: (
  provider: Provider,
  secret_key: number[],
  message: number[]
) => number[] | undefined = native("oqs.mlDsa44Sign");
// Signs binary message bytes (empty allowed) with secret_key; returns the
// 2420-byte signature.
export function mlDsa44Sign(
  secret_key: number[],
  message: number[]
): number[] | undefined {
  return callMlDsa44Sign(provider, secret_key, message);
}

const callMlDsa44Verify: (
  provider: Provider,
  public_key: number[],
  message: number[],
  signature: number[]
) => boolean | undefined = native("oqs.mlDsa44Verify");
// Whether signature signs message for public_key. Malformed inputs are
// invalid; undefined means the provider itself failed.
export function mlDsa44Verify(
  public_key: number[],
  message: number[],
  signature: number[]
): boolean | undefined {
  return callMlDsa44Verify(provider, public_key, message, signature);
}

const callMlKem768KeyPair: (provider: Provider) => MlKem768Keys | undefined =
  native("oqs.mlKem768KeyPair");
// Makes an ML-KEM-768 (FIPS 203) key pair.
export function mlKem768KeyPair(): MlKem768Keys | undefined {
  return callMlKem768KeyPair(provider);
}

const callMlKem768Encapsulate: (
  provider: Provider,
  public_key: number[]
) => MlKem768Encapsulation | undefined = native("oqs.mlKem768Encapsulate");
// Encapsulates a fresh shared secret under public_key.
export function mlKem768Encapsulate(
  public_key: number[]
): MlKem768Encapsulation | undefined {
  return callMlKem768Encapsulate(provider, public_key);
}

const callMlKem768Decapsulate: (
  provider: Provider,
  ciphertext: number[],
  secret_key: number[]
) => number[] | undefined = native("oqs.mlKem768Decapsulate");
// Recovers the shared secret from ciphertext with secret_key. An altered
// ciphertext decapsulates into a different secret (FIPS 203 implicit
// rejection); only correct lengths are accepted.
export function mlKem768Decapsulate(
  ciphertext: number[],
  secret_key: number[]
): number[] | undefined {
  return callMlKem768Decapsulate(provider, ciphertext, secret_key);
}

const callRandomBytes: (provider: Provider, count: number) => number[] | undefined =
  native("oqs.randomBytes");
// Returns count bytes from the system's secure random source.
export function randomBytes(count: number): number[] | undefined {
  return callRandomBytes(provider, count);
}

// Zeroes secret bytes in place before release. The guest array is the secret's
// memory; writing zeros is the observable equivalent of the native
// OQS_MEM_cleanse, which the host services also use on their own buffers.
export const cleanse: (memory: number[]) => void = native("oqs.cleanse");
