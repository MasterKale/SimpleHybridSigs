import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fromHex } from './__fixtures__/helpers.ts';
import { vectorEntries } from './__fixtures__/ietf-vectors.ts';
import type { CompositeCryptoKey } from './compositeCryptoKey.ts';
import { generateKey } from './generateKey.ts';
import { importKey } from './importKey.ts';
import { sign } from './sign.ts';
import { verify } from './verify.ts';

for (const [name, vector] of vectorEntries) {
  /** One of each way a CompositeCryptoKey can come into existence */
  const keys: [string, () => Promise<CompositeCryptoKey>][] = [
    [
      'an imported public key',
      () => importKey('raw-public', fromHex(vector.publicKey), name, true, ['verify']),
    ],
    [
      'an imported private key',
      () => importKey('raw-private', fromHex(vector.privateKey), name, false, ['sign']),
    ],
    [
      'a generated public key',
      async () => (await generateKey(name, false, ['sign', 'verify'])).publicKey,
    ],
    [
      'a generated private key',
      async () => (await generateKey(name, false, ['sign', 'verify'])).privateKey,
    ],
  ];

  // -------------------------------------------------------------------------
  // Cloning
  // -------------------------------------------------------------------------

  describe(`CompositeCryptoKey: cloning, ${name}`, () => {
    for (const [label, getKey] of keys) {
      test(`structuredClone() throws a DataCloneError for ${label}`, async () => {
        const key = await getKey();

        // Without the guard, this would return a plain object missing the component keys
        assert.throws(() => structuredClone(key), {
          name: 'DataCloneError',
          message: /CompositeCryptoKey cannot be cloned/,
        });
      });

      test(`postMessage() throws a DataCloneError for ${label}`, async () => {
        const key = await getKey();
        const { port1, port2 } = new MessageChannel();

        try {
          assert.throws(() => port1.postMessage(key), { name: 'DataCloneError' });
        } finally {
          port1.close();
          port2.close();
        }
      });
    }

    test('structuredClone() throws for a key nested inside another object', async () => {
      const { publicKey, privateKey } = await generateKey(name, false, ['sign', 'verify']);

      assert.throws(() => structuredClone({ keyPair: { publicKey, privateKey } }), {
        name: 'DataCloneError',
      });
    });

    test('the guard does not leak into JSON', async () => {
      const key = await keys[0]![1]();

      assert.equal(JSON.stringify(key).includes('noclone'), false);
    });
  });

  // -------------------------------------------------------------------------
  // Immutability
  // -------------------------------------------------------------------------

  describe(`CompositeCryptoKey: immutability, ${name}`, () => {
    // ES modules are strict mode code, so writes to frozen objects throw instead of being ignored

    test('rejects reassigning its properties', async () => {
      const key = (await generateKey(name, false, ['sign', 'verify']))
        .privateKey as unknown as Record<string, unknown>;

      assert.throws(() => {
        key.extractable = true;
      }, TypeError);
      assert.throws(() => {
        key.type = 'public';
      }, TypeError);
      assert.throws(() => {
        key.usages = ['sign', 'verify'];
      }, TypeError);
      assert.throws(() => {
        key.algorithm = { name: 'ML-DSA-87-ES384' };
      }, TypeError);
      assert.equal(key.extractable, false);
      assert.equal(key.type, 'private');
    });

    test('rejects adding properties', async () => {
      const key = (await keys[0]![1]()) as unknown as Record<string, unknown>;

      assert.throws(() => {
        key.extra = true;
      }, TypeError);
    });

    test('rejects changing usages in place', async () => {
      const { publicKey } = await generateKey(name, false, ['sign', 'verify']);

      assert.throws(() => publicKey.usages.push('sign'), TypeError);
      assert.throws(() => publicKey.usages.splice(0), TypeError);
      assert.deepEqual(publicKey.usages, ['verify']);
    });

    test('rejects changing the algorithm name', async () => {
      const { publicKey } = await generateKey(name, false, ['sign', 'verify']);

      assert.throws(() => {
        (publicKey.algorithm as { name: string }).name = 'ML-DSA-44';
      }, TypeError);
      assert.deepEqual(publicKey.algorithm, { name });
    });

    test('does not freeze the usages array it was given', async () => {
      const usages: KeyUsage[] = ['verify'];

      await importKey('raw-public', fromHex(vector.publicKey), name, true, usages as ['verify']);

      assert.equal(Object.isFrozen(usages), false);
    });

    test('still signs and verifies after a key is frozen', async () => {
      const { publicKey, privateKey } = await generateKey(name, false, ['sign', 'verify']);
      const data = new TextEncoder().encode('frozen');

      const signature = await sign(name, privateKey, data);

      assert.ok(Object.isFrozen(privateKey));
      assert.equal(await verify(name, publicKey, signature, data), true);
    });
  });
}
