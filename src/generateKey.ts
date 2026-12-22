/* biome-ignore-all lint/style/useShorthandFunctionType: Keeping this format so docstrings get exposed to users */
import { CompositeCryptoKey, type CompositeCryptoKeyPair } from './compositeCryptoKey.ts';
import { isCompositeAlgorithm } from './helpers/isCompositeAlgorithm.ts';
import type { CompositeAlgorithm } from './helpers/types.ts';
import { type SubtleCryptoFuture, subtleFuture } from './helpers/webcrypto.ts';

interface CompositeGenerateKey {
  /**
   * A drop-in replacement for `crypto.subtle.generateKey()` that supports the following additional
   * composite algorithms names:
   *
   * - `"ML-DSA-65-ES384"`
   * - `"ML-DSA-87-ES384"`
   *
   * Calls naming any other algorithm are passed through to `crypto.subtle.generateKey()` unchanged.
   */
  (
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: Iterable<KeyUsage>,
  ): Promise<CompositeCryptoKeyPair>;
}

export const generateKey = (async (algorithm, extractable, keyUsages) => {
  if (isCompositeAlgorithm(algorithm)) {
    const usages = [...keyUsages];
    return CompositeCryptoKey.generateKey(algorithm, extractable, usages);
  }

  return subtleFuture.generateKey(algorithm, extractable, keyUsages);
}) as CompositeGenerateKey & SubtleCryptoFuture['generateKey'];
