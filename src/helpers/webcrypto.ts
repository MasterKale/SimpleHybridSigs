/**
 * Intentionally omitting "ML-DSA-44" from here since we're only working with composite algorithms
 * that pair ES384 with ML-DSA-65 or ML-DSA-87
 * */
export type MlDsaAlgorithmName = 'ML-DSA-65' | 'ML-DSA-87';

interface MlDsaParams extends Algorithm {
  name: MlDsaAlgorithmName;
  context?: BufferSource;
}

export interface JsonWebKeyAkp extends JsonWebKey {
  kty: 'AKP';
  alg: MlDsaAlgorithmName;
  pub: string;
  priv?: string;
}

/**
 * Define additional ML-DSA-specific capabilities that SubtleCrypto can use on modern platforms
 * with PQC support. Much of this maps to additional capabilities defined here:
 *
 * https://wicg.github.io/webcrypto-modern-algos/
 */
interface SubtleCryptoFutureAdditions {
  /** https://wicg.github.io/webcrypto-modern-algos/#ml-dsa-operations-import-key */
  importKey(
    format: 'raw-public' | 'raw-seed',
    keyData: BufferSource,
    algorithm: MlDsaAlgorithmName | { name: MlDsaAlgorithmName },
    extractable: boolean,
    keyUsages: readonly KeyUsage[],
  ): Promise<CryptoKey>;
  importKey(
    format: 'jwk',
    keyData: JsonWebKeyAkp,
    algorithm: MlDsaAlgorithmName | { name: MlDsaAlgorithmName },
    extractable: boolean,
    keyUsages: readonly KeyUsage[],
  ): Promise<CryptoKey>;

  /** https://wicg.github.io/webcrypto-modern-algos/#ml-dsa-operations-export-key */
  exportKey(format: 'jwk', key: CryptoKey): Promise<JsonWebKeyAkp>;
  exportKey(format: 'raw-public' | 'raw-seed', key: CryptoKey): Promise<ArrayBuffer>;

  /** https://wicg.github.io/webcrypto-modern-algos/#ml-dsa-operations-generate-key */
  generateKey(
    algorithm: MlDsaAlgorithmName | { name: MlDsaAlgorithmName },
    extractable: boolean,
    keyUsages: readonly KeyUsage[],
  ): Promise<CryptoKeyPair>;

  /** https://wicg.github.io/webcrypto-modern-algos/#ml-dsa-operations-sign */
  sign(algorithm: MlDsaParams, key: CryptoKey, data: BufferSource): Promise<ArrayBuffer>;

  /** https://wicg.github.io/webcrypto-modern-algos/#ml-dsa-operations-verify */
  verify(
    algorithm: MlDsaParams,
    key: CryptoKey,
    signature: BufferSource,
    data: BufferSource,
  ): Promise<boolean>;

  /** https://wicg.github.io/webcrypto-modern-algos/#SubtleCrypto-method-supports */
  supports(operation: KeyUsage, algorithm: AlgorithmIdentifier, length?: number): boolean;
}

export type SubtleCryptoFuture = SubtleCryptoFutureAdditions & SubtleCrypto;
export const subtleFuture = globalThis.crypto.subtle as unknown as SubtleCryptoFuture;
