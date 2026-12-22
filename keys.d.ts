// Generated from the ZX01 image descriptor table.
export interface MlKem768Encapsulation {
  ciphertext: number[];
  shared_secret: number[];
}

export interface MlKem768Keys {
  public_key: number[];
  secret_key: number[];
}

export interface MlDsa44Keys {
  public_key: number[];
  secret_key: number[];
}

export declare function cleanse(arg0: number[]): void;

export declare function randomBytes(arg0: number): number[] | undefined;

export declare function mlKem768Decapsulate(
  arg0: number[],
  arg1: number[]
): number[] | undefined;

export declare function mlKem768Encapsulate(
  arg0: number[]
): MlKem768Encapsulation | undefined;

export declare function mlKem768KeyPair(): MlKem768Keys | undefined;

export declare function mlDsa44Verify(
  arg0: number[],
  arg1: number[],
  arg2: number[]
): boolean | undefined;

export declare function mlDsa44Sign(
  arg0: number[],
  arg1: number[]
): number[] | undefined;

export declare function mlDsa44KeyPair(): MlDsa44Keys | undefined;

export declare const mlKem768SharedSecretBytes: 32;
export declare const mlKem768CiphertextBytes: 1088;
export declare const mlKem768SecretKeyBytes: 2400;
export declare const mlKem768PublicKeyBytes: 1184;
export declare const mlDsa44SignatureBytes: 2420;
export declare const mlDsa44SecretKeyBytes: 2560;
export declare const mlDsa44PublicKeyBytes: 1312;
