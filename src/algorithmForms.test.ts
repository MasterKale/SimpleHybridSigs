import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { b64url, fromHex } from './__fixtures__/helpers.ts';
import { type VectorName as Name, vectorData, vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { exportKey } from './exportKey.ts';
import { generateKey } from './generateKey.ts';
import { importKey } from './importKey.ts';
import { sign } from './sign.ts';
import { verify } from './verify.ts';

/**
 * WebCrypto accepts an algorithm as a string or as an `{ name }` object, and matches names ASCII
 * case-insensitively, but the resulting key always reports the registered (canonical) name, e.g.
 * `{ name: 'ecdsa' }` yields `key.algorithm.name === 'ECDSA'`.
 *
 * Every method is checked against every form here, so the per-method test files only use the
 * canonical string. The forms are cast because the library's types (deliberately) only allow the
 * canonical names.
 */
const forms = (name: Name): [string, Name][] => [
  ['canonical, as an object', { name } as unknown as Name],
  ['lowercase', name.toLowerCase() as Name],
  [
    'mixed case',
    name
      .split('-')
      .map((part) => part[0] + part.slice(1).toLowerCase())
      .join('-') as Name, // e.g. "Ml-Dsa-65-Es384"
  ],
  ['lowercase, as an object', { name: name.toLowerCase() } as unknown as Name],
];

for (const [name, vector] of vectorEntries) {
  const publicKeyBytes = fromHex(vector.publicKey);
  const privateKeyBytes = fromHex(vector.privateKey);

  for (const [label, algorithm] of forms(name)) {
    describe(`algorithm forms: ${name}, ${label}`, () => {
      test('generateKey() succeeds and reports the canonical name', async () => {
        const { publicKey, privateKey } = await generateKey(algorithm, true, ['sign', 'verify']);

        assert.deepEqual(publicKey.algorithm, { name });
        assert.deepEqual(privateKey.algorithm, { name });
      });

      test('generateKey() exports a JWK with the canonical alg', async () => {
        const { publicKey } = await generateKey(algorithm, true, ['sign', 'verify']);

        const jwk = await exportKey('jwk', publicKey);

        assert.equal(jwk.alg, name);
      });

      test('importKey("raw-public") succeeds and reports the canonical name', async () => {
        const key = await importKey('raw-public', publicKeyBytes, algorithm, true, ['verify']);

        assert.deepEqual(key.algorithm, { name });
      });

      test('importKey("raw-private") succeeds and reports the canonical name', async () => {
        const key = await importKey('raw-private', privateKeyBytes, algorithm, true, ['sign']);

        assert.deepEqual(key.algorithm, { name });
      });

      test('importKey("jwk") accepts a canonical-alg JWK and reports the canonical name', async () => {
        const jwk = {
          kty: 'AKP',
          alg: name,
          pub: b64url(publicKeyBytes),
        };

        const key = await importKey('jwk', jwk, algorithm, true, ['verify']);

        assert.deepEqual(key.algorithm, { name });
      });

      test('sign() produces a signature that verifies', async () => {
        const privateKey = await importKey('raw-private', privateKeyBytes, name, false, ['sign']);
        const publicKey = await importKey('raw-public', publicKeyBytes, name, true, ['verify']);
        const data = vectorData(vector);

        const signature = await sign(algorithm, privateKey, data);

        assert.equal(await verify(name, publicKey, signature, data), true);
      });

      test('verify() accepts the vector signature', async () => {
        const key = await importKey('raw-public', publicKeyBytes, name, true, ['verify']);
        const data = vectorData(vector);

        assert.equal(await verify(algorithm, key, fromHex(vector.signature), data), true);
      });
    });
  }

  describe(`algorithm forms: ${name}, JWK alg`, () => {
    // JOSE `alg` values are case-sensitive (RFC 7515 §4.1.1), and WebCrypto compares jwk.alg exactly
    for (const alg of [name.toLowerCase(), forms(name)[2]![1]]) {
      test(`importKey("jwk") throws a DataError for alg "${alg}"`, async () => {
        const jwk = {
          kty: 'AKP',
          alg,
          pub: b64url(publicKeyBytes),
        };

        await assert.rejects(importKey('jwk', jwk, name, true, ['verify']), {
          name: 'DataError',
        });
      });

      test(`importKey("jwk") throws a DataError for alg "${alg}" even when the algorithm argument matches it`, async () => {
        const jwk = {
          kty: 'AKP',
          alg,
          pub: b64url(publicKeyBytes),
        };

        await assert.rejects(importKey('jwk', jwk, alg as Name, true, ['verify']), {
          name: 'DataError',
        });
      });
    }
  });
}
