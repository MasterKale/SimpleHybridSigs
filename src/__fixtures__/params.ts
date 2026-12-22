/**
 * Test-owned copies of the composite algorithms' parameters.
 *
 * These deliberately don't import from `src/helpers/types.ts`: if the library gets a constant wrong,
 * the tests should fail rather than inherit the same mistake.
 */

import type { VectorName } from './ietf-vectors.ts';

// https://www.rfc-editor.org/info/rfc10073/#section-6 and FIPS 204
export const params = {
  'ML-DSA-65-ES384': {
    mldsa: 'ML-DSA-65',
    label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
    mldsaPublicKeyLength: 1952,
    mldsaSignatureLength: 3309,
  },
  'ML-DSA-87-ES384': {
    mldsa: 'ML-DSA-87',
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
    mldsaPublicKeyLength: 2592,
    mldsaSignatureLength: 4627,
  },
} as const satisfies Record<VectorName, object>;

/** The other composite algorithm, for algorithm/key mismatch tests */
export const otherAlgorithm = {
  'ML-DSA-65-ES384': 'ML-DSA-87-ES384',
  'ML-DSA-87-ES384': 'ML-DSA-65-ES384',
} as const satisfies Record<VectorName, VectorName>;

export const ML_DSA_SEED_LENGTH = 32;
export const P384_POINT_LENGTH = 97; // 0x04 || x (48) || y (48)
export const P384_SCALAR_LENGTH = 48;

/**
 * Composite private key layout (draft-ietf-jose-pq-composite-sigs-07):
 *
 * ```
 * ML-DSA seed (32) || ECPrivateKey (64)
 * ECPrivateKey = 30 3e  02 01 01  04 30 <d, 48 bytes>  a0 07 06 05 2b81040022
 *                       version   privateKey           [0] parameters: secp384r1
 * ```
 */
export const SEC1_PREFIX_HEX = '303e0201010430';
export const SEC1_SUFFIX_HEX = 'a00706052b81040022';
export const ECPRIVATEKEY_LENGTH = 64;

/** Composite key lengths: ML-DSA public key || P-384 point, and ML-DSA seed || ECPrivateKey */
export const compositeKeyLength = (name: VectorName) => ({
  publicKey: params[name].mldsaPublicKeyLength + P384_POINT_LENGTH,
  privateKey: ML_DSA_SEED_LENGTH + ECPRIVATEKEY_LENGTH,
});
