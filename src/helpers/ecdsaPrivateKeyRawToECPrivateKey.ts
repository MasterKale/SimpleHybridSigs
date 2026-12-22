import { SEC1_PREFIX, SEC1_SUFFIX } from './types.ts';
import { concat } from './uint8array.ts';

/**
 * Wrap an ECDSA private key's private scalar "d" in some DER-encoded bytes to get the ECPrivateKey
 * structure defined here:
 *
 * https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#name-ecprivatekey-private-keys
 */
export function ecdsaPrivateKeyRawToECPrivateKey(d: ArrayBuffer): Uint8Array<ArrayBuffer> {
  return concat([SEC1_PREFIX, new Uint8Array(d), SEC1_SUFFIX]);
}
