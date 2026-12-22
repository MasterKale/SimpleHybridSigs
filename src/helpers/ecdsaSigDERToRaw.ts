import { P384_SCALAR_LEN } from './types.ts';

/**
 * Convert a DER-encoded ECDSA-Sig-Value into the raw `r || s` format WebCrypto expects:
 *
 * ```
 * ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
 * 0x30 || len || 0x02 || rLen || r || 0x02 || sLen || s
 * ```
 *
 * Each DER INTEGER is minimally encoded, so it may be shorter than the scalar length, or one byte
 * longer when a leading `0x00` keeps a high-bit value positive. Both are normalized to exactly
 * `scalarLength` bytes.
 *
 * Returns `null` if the signature is not well-formed DER, so callers can treat it as an invalid
 * signature instead of an error, like `crypto.subtle.verify()` does.
 *
 * See https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.2.1
 */
export function ecdsaSigDERToRaw(
  der: Uint8Array,
  scalarLength = P384_SCALAR_LEN,
): Uint8Array<ArrayBuffer> | null {
  // SEQUENCE header. P-384 signatures are at most 104 bytes, so the length always uses DER's
  // single-byte short form (< 0x80).
  if (der.length < 2 || der[0] !== 0x30) {
    return null;
  }

  const sequenceLength = der[1] ?? 0;
  if (sequenceLength >= 0x80 || der.length !== 2 + sequenceLength) {
    return null;
  }

  // r (48 bytes) || s (48 bytes)
  const toReturn = new Uint8Array(scalarLength * 2);
  let pointer = 2;

  for (let i = 0; i < 2; i++) {
    // DER INTEGER header
    if (pointer + 2 > der.length || der[pointer] !== 0x02) {
      return null;
    }
    const intLength = der[pointer + 1] ?? 0;
    pointer += 2;
    if (intLength === 0 || pointer + intLength > der.length) {
      return null;
    }

    let int = der.subarray(pointer, pointer + intLength);
    pointer += intLength;

    // A high bit on the first byte means a negative number, which `r` and `s` never are
    if (((int[0] ?? 0) & 0x80) !== 0) {
      return null;
    }
    // A leading 0x00 is only there to keep a high-bit value positive; drop it
    if (int.length > 1 && int[0] === 0x00) {
      int = int.subarray(1);
    }
    // Too big for the curve
    if (int.length > scalarLength) {
      return null;
    }

    // Left-pad into this scalar's slot so that r fills the first half and s fills the second
    toReturn.set(int, i * scalarLength + (scalarLength - int.length));
  }

  // Nothing may trail the second INTEGER
  if (pointer !== der.length) {
    return null;
  }

  return toReturn;
}
