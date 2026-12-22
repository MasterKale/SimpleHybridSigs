/* biome-ignore-all lint/style/useShorthandFunctionType: Keeping this format so docstrings get exposed to users */
import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import type { CompositeAlgorithm } from './helpers/types.ts';
import { type SubtleCryptoFuture, subtleFuture } from './helpers/webcrypto.ts';

interface CompositeSign {
  /**
   * Generate a composite signature over `data` using a composite private key. Composite signatures
   * are `(ML-DSA signature || DER-encoded ECDSA-Sig-Value)` over a message representative of
   * `data`.
   */
  (
    algorithm: CompositeAlgorithm,
    key: CompositeCryptoKey,
    data: BufferSource,
  ): Promise<ArrayBuffer>;
}

export const sign = (async (algorithm, key, data) => {
  if (key instanceof CompositeCryptoKey) {
    return key.sign(algorithm as CompositeAlgorithm, data);
  }

  return subtleFuture.sign(algorithm, key, data);
}) as CompositeSign & SubtleCryptoFuture['sign'];
