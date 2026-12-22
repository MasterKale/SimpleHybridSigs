/**
 * Shared byte-encoding and COSE helpers for tests.
 */

import { type CBORType, encodeCBOR } from '@levischuck/tiny-cbor';

export const fromHex = (hex: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(Buffer.from(hex, 'hex'));

export const toHex = (bytes: Uint8Array | ArrayBuffer): string =>
  Buffer.from(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes).toString('hex');

/** COSE protected header `{ 1: alg, 4: kid }` */
export function protectedHeader(coseAlg: number, kid: Uint8Array): Uint8Array {
  return encodeCBOR(
    new Map<number, CBORType>([
      [1, coseAlg],
      [4, kid],
    ]),
  );
}

/** COSE Sig_structure for COSE_Sign1 with empty external_aad (RFC 9052 §4.4) */
export function sigStructure(
  protectedBytes: Uint8Array,
  payload: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return new Uint8Array(encodeCBOR(['Signature1', protectedBytes, new Uint8Array(), payload]));
}

/** Unpadded base64url, as used by JWK `pub` and `priv` */
export const b64url = (bytes: Uint8Array | ArrayBuffer): string =>
  Buffer.from(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes).toString('base64url');
