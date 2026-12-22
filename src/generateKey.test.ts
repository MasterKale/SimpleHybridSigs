import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { b64url, toHex } from './__fixtures__/helpers.ts';
import { vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { compositeKeyLength } from './__fixtures__/params.ts';
import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import { exportKey } from './exportKey.ts';
import { generateKey } from './generateKey.ts';
import { importKey } from './importKey.ts';

for (const [name] of vectorEntries) {
  describe(`generateKey(): ${name}`, () => {
    test('returns a pair of composite keys', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign', 'verify']);

      assert.ok(publicKey instanceof CompositeCryptoKey);
      assert.ok(privateKey instanceof CompositeCryptoKey);
      assert.equal(publicKey.type, 'public');
      assert.equal(privateKey.type, 'private');
      assert.deepEqual(publicKey.algorithm, { name });
      assert.deepEqual(privateKey.algorithm, { name });
    });

    test('splits usages between the keys like WebCrypto does', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign', 'verify']);

      assert.deepEqual(privateKey.usages, ['sign']);
      assert.deepEqual(publicKey.usages, ['verify']);
    });

    test('gives the public key no usages when only "sign" is requested', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign']);

      assert.deepEqual(privateKey.usages, ['sign']);
      assert.deepEqual(publicKey.usages, []);
    });

    test('collapses duplicate and reordered usages', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['verify', 'sign', 'sign']);

      assert.deepEqual(privateKey.usages, ['sign']);
      assert.deepEqual(publicKey.usages, ['verify']);
    });

    test('accepts any iterable of usages, as WebCrypto does', async () => {
      const usages = new Set<KeyUsage>(['sign', 'verify']);

      const { publicKey, privateKey } = await generateKey(name, true, usages);

      assert.deepEqual(privateKey.usages, ['sign']);
      assert.deepEqual(publicKey.usages, ['verify']);
    });

    test('exports keys of the expected lengths', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign', 'verify']);

      const exportedPublic = await exportKey('raw-public', publicKey);
      const exportedPrivate = await exportKey('raw-private', privateKey);

      assert.equal(exportedPublic.byteLength, compositeKeyLength(name).publicKey);
      assert.equal(exportedPrivate.byteLength, compositeKeyLength(name).privateKey);
    });

    test('generates a public key that belongs to the private key', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign', 'verify']);

      const exportedPublic = await exportKey('raw-public', publicKey);
      // The private JWK's `pub` is derived from the private key's own components
      const privateJWK = await exportKey('jwk', privateKey);

      assert.equal(privateJWK.pub, b64url(exportedPublic));
    });

    test('generates a private key that survives a raw-private round trip', async () => {
      const { publicKey, privateKey } = await generateKey(name, true, ['sign', 'verify']);

      const exportedPrivate = await exportKey('raw-private', privateKey);
      const reimported = await importKey('raw-private', exportedPrivate, name, true, ['sign']);
      const reimportedJWK = await exportKey('jwk', reimported);
      const exportedPublic = await exportKey('raw-public', publicKey);

      assert.equal(toHex(await exportKey('raw-private', reimported)), toHex(exportedPrivate));
      assert.equal(reimportedJWK.pub, b64url(exportedPublic));
    });

    test('generates a different key pair each time', async () => {
      const first = await generateKey(name, true, ['sign', 'verify']);
      const second = await generateKey(name, true, ['sign', 'verify']);

      assert.notEqual(
        toHex(await exportKey('raw-public', first.publicKey)),
        toHex(await exportKey('raw-public', second.publicKey)),
      );
      assert.notEqual(
        toHex(await exportKey('raw-private', first.privateKey)),
        toHex(await exportKey('raw-private', second.privateKey)),
      );
    });

    test('honors extractable for the private key', async () => {
      const { privateKey } = await generateKey(name, false, ['sign', 'verify']);

      assert.equal(privateKey.extractable, false);
      await assert.rejects(exportKey('raw-private', privateKey), { name: 'InvalidAccessError' });
      await assert.rejects(exportKey('jwk', privateKey), { name: 'InvalidAccessError' });
    });

    test('always makes the public key extractable', async () => {
      // WebCrypto §"generateKey": the public key's [[extractable]] is always true
      const { publicKey } = await generateKey(name, false, ['sign', 'verify']);

      assert.equal(publicKey.extractable, true);
      const exported = await exportKey('raw-public', publicKey);
      assert.equal(exported.byteLength, compositeKeyLength(name).publicKey);
    });

    const invalidUsages: [string, KeyUsage[]][] = [
      ['no usages', []],
      ['only "verify" (the private key would have no usages)', ['verify']],
      ['a usage other than "sign" or "verify"', ['sign', 'encrypt']],
      ['only a usage other than "sign" or "verify"', ['deriveBits']],
    ];

    for (const [label, usages] of invalidUsages) {
      test(`throws a SyntaxError for ${label}`, async () => {
        await assert.rejects(generateKey(name, true, usages as ['sign']), {
          name: 'SyntaxError',
        });
      });
    }
  });
}

describe('generateKey(): non-composite algorithms', () => {
  test('passes ECDSA through to crypto.subtle.generateKey()', async () => {
    const keyPair = (await generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;

    assert.ok(!(keyPair.publicKey instanceof CompositeCryptoKey));
    assert.ok(keyPair.publicKey instanceof CryptoKey);
    assert.equal(keyPair.publicKey.algorithm.name, 'ECDSA');
  });

  test('passes ML-DSA through to crypto.subtle.generateKey()', async () => {
    const keyPair = (await generateKey('ML-DSA-65', true, ['sign', 'verify'])) as CryptoKeyPair;

    assert.ok(keyPair.privateKey instanceof CryptoKey);
    assert.equal(keyPair.privateKey.algorithm.name, 'ML-DSA-65');
  });

  test('passes AES-GCM through and returns a single key', async () => {
    const key = await generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

    assert.ok(key instanceof CryptoKey);
    assert.equal(key.algorithm.name, 'AES-GCM');
  });
});
