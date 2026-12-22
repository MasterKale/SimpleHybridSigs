import { type CompositeAlgorithmName, CompositeAlgorithmNames } from './types.ts';

/**
 * A method to use instead of sprinkling around `typeof algorithm === 'string'` checks everywhere.
 * Alg names will be normalized to UPPERCASE and then checked against the discrete list of canonical
 * composite algorithms that this library supports.
 */
export function normalizeAlgorithm(
  algorithm: string | { name: string },
): CompositeAlgorithmName | undefined {
  const name = (typeof algorithm === 'string' ? algorithm : algorithm.name).toUpperCase();
  return CompositeAlgorithmNames.find((canonical) => canonical === name);
}
