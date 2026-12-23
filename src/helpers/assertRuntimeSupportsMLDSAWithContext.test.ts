import assert from 'node:assert/strict';
import { mock, test } from 'node:test';

import { fromHex } from '../__fixtures__/helpers.ts';
import { vectorData, vectorEntries } from '../__fixtures__/ietf-vectors.ts';
import { importKey } from '../importKey.ts';
import { sign } from '../sign.ts';
import { verify } from '../verify.ts';
import { subtleFuture } from './webcrypto.ts';

test('runs the runtime support check only once per process', async () => {
  // The probe is the only thing in sign() and verify() that generates a key
  const generateKeySpy = mock.method(subtleFuture, 'generateKey');

  for (const [name, vector] of vectorEntries) {
    const privateKey = await importKey('raw-private', fromHex(vector.privateKey), name, false, [
      'sign',
    ]);
    const publicKey = await importKey('raw-public', fromHex(vector.publicKey), name, false, [
      'verify',
    ]);
    const data = vectorData(vector);

    for (let i = 0; i < 2; i++) {
      // assertRuntimeSupportsMLDSAWithContext() called once here
      const signature = await sign(name, privateKey, data);
      // assertRuntimeSupportsMLDSAWithContext() called once here
      assert.equal(await verify(name, publicKey, signature, data), true);
    }
  }

  assert.equal(generateKeySpy.mock.callCount(), 1);

  generateKeySpy.mock.restore();
});
