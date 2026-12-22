import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fromHex, protectedHeader, sigStructure } from './__fixtures__/helpers.ts';
import { vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { otherAlgorithm, params } from './__fixtures__/params.ts';
import { ecdsaSigDERToRaw } from './helpers/ecdsaSigDERToRaw.ts';
import { concat } from './helpers/uint8array.ts';
import { importKey } from './importKey.ts';
import { sign } from './sign.ts';
import { verify } from './verify.ts';

/** Return a copy of `bytes` with one bit flipped at `index` */
function flipBit(bytes: Uint8Array<ArrayBuffer>, index: number): Uint8Array<ArrayBuffer> {
  const copy = bytes.slice();
  copy[index]! ^= 0x01;
  return copy;
}

/**
 * Re-encode a DER ECDSA-Sig-Value with an extra 0x00 in front of `r` (0) or `s` (1). The value is
 * unchanged, but the encoding is no longer minimal: valid BER, invalid DER.
 *
 * `30 len 02 rLen r 02 sLen s` -> e.g. `30 len+1 02 rLen+1 00 r 02 sLen s`
 */
function padDERInteger(der: Uint8Array, which: 0 | 1): Uint8Array<ArrayBuffer> {
  const lengthOffset = integerOffset(der, which);

  const padded = concat([
    der.slice(0, lengthOffset + 1),
    Uint8Array.of(0x00),
    der.slice(lengthOffset + 1),
  ]);
  padded[1]! += 1; // SEQUENCE length
  padded[lengthOffset]! += 1; // INTEGER length

  return padded;
}

/** Offset of the length byte of `r` (0) or `s` (1) in `30 len 02 rLen r 02 sLen s` */
function integerOffset(der: Uint8Array, which: 0 | 1): number {
  return which === 0 ? 3 : 4 + der[3]! + 1;
}

for (const [name, vector] of vectorEntries) {
  describe(`verify(): ${name}`, () => {
    const { mldsaSignatureLength } = params[name];
    const signature = fromHex(vector.signature);
    const payload = fromHex(vector.payload);
    const header = protectedHeader(vector.coseAlg, fromHex(vector.kid));
    const data = sigStructure(header, payload);

    const importPublicKey = () =>
      importKey('raw-public', fromHex(vector.publicKey), name, true, ['verify']);

    test('accepts the vector signature over the COSE Sig_structure', async () => {
      const key = await importPublicKey();

      assert.equal(await verify(name, key, signature, data), true);
    });

    test('accepts the signature and data as ArrayBuffers', async () => {
      const key = await importPublicKey();

      assert.equal(await verify(name, key, signature.buffer, data.buffer), true);
    });

    test('rejects the vector signature over a tampered payload', async () => {
      const key = await importPublicKey();
      const tampered = sigStructure(header, flipBit(payload, 0));

      assert.equal(await verify(name, key, signature, tampered), false);
    });

    test('rejects a signature whose ML-DSA component is invalid', async () => {
      const key = await importPublicKey();
      const badMlDsa = flipBit(signature, 0);

      assert.equal(await verify(name, key, badMlDsa, data), false);
    });

    test('rejects a signature whose ECDSA component is invalid', async () => {
      const key = await importPublicKey();
      // Flip a bit in the last byte, inside the DER-encoded `s` integer
      const badEcdsa = flipBit(signature, signature.length - 1);

      assert.equal(await verify(name, key, badEcdsa, data), false);
    });

    test('rejects a signature with the ECDSA component missing', async () => {
      const key = await importPublicKey();
      const mlDsaOnly = signature.subarray(0, mldsaSignatureLength);

      assert.equal(await verify(name, key, mlDsaOnly, data), false);
    });

    for (const [label, which] of [
      ['r', 0],
      ['s', 1],
    ] as const) {
      test(`rejects a signature whose ECDSA ${label} has a superfluous leading 0x00 (BER, not DER)`, async () => {
        const publicKey = await importPublicKey();
        const privateKey = await importKey('raw-private', fromHex(vector.privateKey), name, false, [
          'sign',
        ]);

        /**
         * Padding only gets past the parser when the integer doesn't already need its own 0x00
         * (the vectors' `s` values do, since they start at 0x90 and above), so sign until the
         * targeted integer is minimal without one. Each attempt has a ~50% chance.
         */
        let fresh: Uint8Array<ArrayBuffer>;
        let derPart: Uint8Array<ArrayBuffer>;
        do {
          fresh = new Uint8Array(await sign(name, privateKey, data));
          derPart = fresh.subarray(mldsaSignatureLength);
        } while (derPart[integerOffset(derPart, which) + 1] === 0x00);

        const paddedDER = padDERInteger(derPart, which);

        // The parser alone accepts the padding and recovers the same r || s, so the signature would
        // verify if verify() didn't also insist on the one canonical DER encoding
        assert.deepEqual(ecdsaSigDERToRaw(paddedDER), ecdsaSigDERToRaw(derPart));
        assert.equal(await verify(name, publicKey, fresh, data), true);

        const malleated = concat([fresh.slice(0, mldsaSignatureLength), paddedDER]);
        assert.equal(await verify(name, publicKey, malleated, data), false);
      });
    }

    test('rejects an algorithm that does not match the key', async () => {
      const key = await importPublicKey();

      await assert.rejects(verify(otherAlgorithm[name], key, signature, data), {
        name: 'InvalidAccessError',
      });
    });
  });
}

describe('verify(): non-composite algorithms', () => {
  test('passes an ECDSA key through to crypto.subtle.verify()', async () => {
    const algorithm = { name: 'ECDSA', hash: 'SHA-384' };
    const { privateKey, publicKey } = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign', 'verify'],
    );
    const data = new TextEncoder().encode('hello');
    const signature = await crypto.subtle.sign(algorithm, privateKey, data);

    assert.equal(await verify(algorithm, publicKey, signature, data), true);
    assert.equal(await verify(algorithm, publicKey, signature, new Uint8Array(1)), false);
  });
});
