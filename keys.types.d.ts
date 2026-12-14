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
