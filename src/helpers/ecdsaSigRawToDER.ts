import { P384_SCALAR_LEN } from './types.ts';
import { concat } from './uint8array.ts';

/**
 * Take a SubtleCrypto ECDSA signature of `r || s` and convert it into a DER-encoded ECDSA-Sig-Value
 * of `0x30 || len || 0x02 || rLen || r || 0x02 || sLen || s`
 *
 * https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.2.1
 */
export function ecdsaSigRawToDER(
  raw: Uint8Array<ArrayBuffer>,
  scalarLength = P384_SCALAR_LEN,
): Uint8Array<ArrayBuffer> {
  if (raw.byteLength !== scalarLength * 2) {
    throw new DOMException(
      `Signature byte length of ${raw.byteLength} was not ${scalarLength * 2}`,
      'OperationError',
    );
  }

  const r = toDERInteger(raw.subarray(0, scalarLength));
  const s = toDERInteger(raw.subarray(scalarLength));

  return concat([Uint8Array.of(0x30, r.byteLength + s.byteLength), r, s]);
}

/**
 * DER-encode a segment of the ECDSA signature
 */
function toDERInteger(scalar: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  // Remove leading 0x00 bytes, keeping at least one
  let start = 0;
  while (start < scalar.length - 1 && scalar[start] === 0x00) {
    start += 1;
  }

  // This is the "DER integer" of the scalar
  let int = scalar.subarray(start);

  // Check if the first byte is greater than or equal to 0x80, and if so prepend a 0x00
  if ((int[0] ?? 0) >= 0x80) {
    int = concat([Uint8Array.of(0x00), int]);
  }

  // 0x02 || intLen || int
  return concat([Uint8Array.of(0x02, int.byteLength), int]);
}
