/* biome-ignore-all lint/style/useShorthandFunctionType: Keeping this format so docstrings get exposed to users */
import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import type { CompositeAlgorithm } from './helpers/types.ts';
import { type SubtleCryptoFuture, subtleFuture } from './helpers/webcrypto.ts';

interface CompositeVerify {
  /**
   * Verify a composite signature over `data` using a composite public key. Composite signatures
   * are `(ML-DSA signature || DER-encoded ECDSA-Sig-Value)` over a message representative of
   * `data`.
   */
  (
    algorithm: CompositeAlgorithm,
    key: CompositeCryptoKey,
    signature: BufferSource,
    data: BufferSource,
  ): Promise<boolean>;
}

export const verify = (async (algorithm, key, signature, data): Promise<boolean> => {
  if (key instanceof CompositeCryptoKey) {
    return key.verify(algorithm as CompositeAlgorithm, signature, data);
  }

  return subtleFuture.verify(algorithm, key, signature, data);
}) as CompositeVerify & SubtleCryptoFuture['verify'];
