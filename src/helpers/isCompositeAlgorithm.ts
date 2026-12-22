import { normalizeAlgorithm } from './normalizeAlgorithm.ts';
import type { CompositeAlgorithm } from './types.ts';

/**
 * Understand if a given algorithm (shaped like KeyAlgorithm) indicates one that we want to handle
 */
export function isCompositeAlgorithm(
  algorithm: string | { name: string },
): algorithm is CompositeAlgorithm {
  const canonicalAlgName = normalizeAlgorithm(algorithm);
  return canonicalAlgName !== undefined;
}
