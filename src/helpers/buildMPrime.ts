import { concat } from './uint8array.ts';
import { subtleFuture } from './webcrypto.ts';

const encoder = new TextEncoder();
// https://www.rfc-editor.org/info/rfc10073/#section-2.2
const PREFIX = encoder.encode('CompositeAlgorithmSignatures2025');
// https://www.rfc-editor.org/info/rfc10073/#section-6
const MLDSA_65_LABEL = encoder.encode('COMPSIG-MLDSA65-ECDSA-P384-SHA512');
const MLDSA_87_LABEL = encoder.encode('COMPSIG-MLDSA87-ECDSA-P384-SHA512');

/**
 * Generate M' as per https://www.rfc-editor.org/info/rfc10073/#section-2.2
 */
export async function buildMPrime(
  mldsaAlgName: 'ML-DSA-65' | 'ML-DSA-87',
  data: BufferSource,
): Promise<{ mPrime: Uint8Array<ArrayBuffer>; label: Uint8Array<ArrayBuffer> }> {
  const dataHash = await subtleFuture.digest('SHA-512', data);
  const hashBytes = new Uint8Array(dataHash);

  let label = MLDSA_65_LABEL;
  if (mldsaAlgName === 'ML-DSA-87') {
    label = MLDSA_87_LABEL;
  }

  /**
   * JOSE/COSE requires an empty ctx
   * https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.1
   */
  const lenCtx = new Uint8Array([0x00]);

  return {
    // M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
    mPrime: concat([PREFIX, label, lenCtx, hashBytes]),
    // To pass into the ML-DSA crypto.subtle.verify() call
    label: label,
  };
}
