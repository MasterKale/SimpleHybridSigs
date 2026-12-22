import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fromHex, toHex } from './__fixtures__/helpers.ts';
import { type VectorName as Name, vectorData, vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { otherAlgorithm, params } from './__fixtures__/params.ts';
import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import { generateKey } from './generateKey.ts';
import { buildMPrime } from './helpers/buildMPrime.ts';
import { ecdsaSigDERToRaw } from './helpers/ecdsaSigDERToRaw.ts';
import { subtleFuture } from './helpers/webcrypto.ts';
import { importKey } from './importKey.ts';
import { sign } from './sign.ts';
import { verify } from './verify.ts';

for (const [name, vector] of vectorEntries) {
  describe(`sign(): ${name}`, () => {
    const { mldsa, mldsaPublicKeyLength, mldsaSignatureLength } = params[name];
    const publicKeyBytes = fromHex(vector.publicKey);
    const data = vectorData(vector);

    const importPrivateKey = () =>
      importKey('raw-private', fromHex(vector.privateKey), name, true, ['sign']);
    const importPublicKey = () => importKey('raw-public', publicKeyBytes, name, true, ['verify']);

    /** Split a composite signature into its ML-DSA signature and DER-encoded ECDSA signature */
    const splitSignature = (signature: ArrayBuffer) => {
      const bytes = new Uint8Array(signature);
      return {
        mldsaSig: bytes.slice(0, mldsaSignatureLength),
        ecdsaDER: bytes.slice(mldsaSignatureLength),
      };
    };

    // -----------------------------------------------------------------------
    // Signature shape
    // -----------------------------------------------------------------------

    test('returns an ArrayBuffer', async () => {
      const signature = await sign(name, await importPrivateKey(), data);

      assert.ok(signature instanceof ArrayBuffer);
    });

    test('returns an ML-DSA signature followed by a DER-encoded ECDSA-Sig-Value', async () => {
      const signature = await sign(name, await importPrivateKey(), data);
      const { ecdsaDER } = splitSignature(signature);

      // DER of two 48-byte INTEGERs: at most 2 + (2 + 49) * 2 = 104 bytes. The raw r || s that
      // WebCrypto returns is exactly 96 bytes and doesn't start with a SEQUENCE tag
      assert.ok(ecdsaDER.length <= 104, `ECDSA part is ${ecdsaDER.length} bytes`);
      assert.equal(ecdsaDER[0], 0x30, 'ECDSA part does not start with a DER SEQUENCE tag');
      assert.notEqual(ecdsaSigDERToRaw(ecdsaDER), null, 'ECDSA part is not well-formed DER');
    });

    // -----------------------------------------------------------------------
    // Correctness
    // -----------------------------------------------------------------------

    test('produces a signature that verify() accepts', async () => {
      const signature = await sign(name, await importPrivateKey(), data);

      assert.equal(await verify(name, await importPublicKey(), signature, data), true);
    });

    test('produces a signature that verify() rejects for different data', async () => {
      const signature = await sign(name, await importPrivateKey(), data);
      const otherData = new Uint8Array(data);
      otherData[otherData.length - 1]! ^= 0x01;

      assert.equal(await verify(name, await importPublicKey(), signature, otherData), false);
    });

    test('signs M′ with ML-DSA, using the label as the context', async () => {
      const signature = await sign(name, await importPrivateKey(), data);
      const { mldsaSig } = splitSignature(signature);
      const { mPrime, label } = await buildMPrime(mldsa, data);

      const mldsaPublicKey = await subtleFuture.importKey(
        'raw-public',
        publicKeyBytes.slice(0, mldsaPublicKeyLength),
        mldsa,
        true,
        ['verify'],
      );

      assert.equal(
        await subtleFuture.verify(
          { name: mldsa, context: label },
          mldsaPublicKey,
          mldsaSig,
          mPrime,
        ),
        true,
      );
    });

    test('signs M′ with ECDSA P-384 and SHA-384', async () => {
      const signature = await sign(name, await importPrivateKey(), data);
      const { ecdsaDER } = splitSignature(signature);
      const { mPrime } = await buildMPrime(mldsa, data);

      const ecdsaPublicKey = await crypto.subtle.importKey(
        'raw',
        publicKeyBytes.slice(mldsaPublicKeyLength),
        { name: 'ECDSA', namedCurve: 'P-384' },
        true,
        ['verify'],
      );
      const ecdsaRaw = ecdsaSigDERToRaw(ecdsaDER);
      assert.ok(ecdsaRaw, 'ECDSA part is not well-formed DER');

      assert.equal(
        await crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-384' },
          ecdsaPublicKey,
          ecdsaRaw,
          mPrime,
        ),
        true,
      );
    });

    test('produces a different signature each time (ECDSA is randomized)', async () => {
      const key = await importPrivateKey();

      const first = await sign(name, key, data);
      const second = await sign(name, key, data);

      assert.notEqual(toHex(first), toHex(second));
    });

    test('accepts data as an ArrayBuffer, a Uint8Array, and a DataView', async () => {
      const key = await importPrivateKey();
      const publicKey = await importPublicKey();
      const asArrayBuffer = data.slice().buffer;

      for (const input of [
        asArrayBuffer,
        new Uint8Array(asArrayBuffer),
        new DataView(asArrayBuffer),
      ]) {
        const signature = await sign(name, key, input);
        assert.equal(
          await verify(name, publicKey, signature, data),
          true,
          `failed for ${input.constructor.name}`,
        );
      }
    });

    test('signs with a freshly generated key pair', async () => {
      const { publicKey, privateKey } = await generateKey(name, false, ['sign', 'verify']);

      const signature = await sign(name, privateKey, data);

      assert.equal(await verify(name, publicKey, signature, data), true);
    });

    test('signs empty data', async () => {
      const empty = new Uint8Array(0);

      const signature = await sign(name, await importPrivateKey(), empty);

      assert.equal(await verify(name, await importPublicKey(), signature, empty), true);
    });

    // -----------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------

    test('throws InvalidAccessError for a public key', async () => {
      await assert.rejects(sign(name, await importPublicKey(), data), {
        name: 'InvalidAccessError',
      });
    });

    test('throws InvalidAccessError when the algorithm does not match the key', async () => {
      await assert.rejects(sign(otherAlgorithm[name], await importPrivateKey(), data), {
        name: 'InvalidAccessError',
      });
    });

    test('throws InvalidAccessError for a non-composite algorithm with a composite key', async () => {
      const key = await importPrivateKey();

      for (const algorithm of [mldsa, { name: 'ECDSA', hash: 'SHA-384' }]) {
        await assert.rejects(sign(algorithm as unknown as Name, key, data), {
          name: 'InvalidAccessError',
        });
      }
    });
  });
}

describe('sign(): non-composite algorithms', () => {
  const data = new TextEncoder().encode('hello');

  test('passes an ECDSA key through to crypto.subtle.sign()', async () => {
    const { publicKey, privateKey } = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign', 'verify'],
    );
    const algorithm = { name: 'ECDSA', hash: 'SHA-384' };

    const signature = await sign(algorithm, privateKey, data);

    assert.ok(!(privateKey instanceof CompositeCryptoKey));
    assert.equal(signature.byteLength, 96);
    assert.equal(await crypto.subtle.verify(algorithm, publicKey, signature, data), true);
  });

  test('passes an ML-DSA key through to crypto.subtle.sign()', async () => {
    const { publicKey, privateKey } = await subtleFuture.generateKey('ML-DSA-65', true, [
      'sign',
      'verify',
    ]);

    const signature = await sign('ML-DSA-65', privateKey, data);

    assert.equal(signature.byteLength, 3309);
    assert.equal(await subtleFuture.verify('ML-DSA-65', publicKey, signature, data), true);
  });
});
