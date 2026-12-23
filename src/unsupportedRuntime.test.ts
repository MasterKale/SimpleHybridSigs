import assert from 'node:assert/strict';
import { describe, mock, test } from 'node:test';

import { fromHex } from './__fixtures__/helpers.ts';
import { vectorData, vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { generateKey } from './generateKey.ts';
import { subtleFuture } from './helpers/webcrypto.ts';
import { importKey } from './importKey.ts';
import { sign } from './sign.ts';
import { verify } from './verify.ts';

/**
 * Simulate a runtime whose ML-DSA ignores context strings the way Deno does today
 * (https://github.com/denoland/deno/issues/37315): sign() throws `NotSupportedError` for a
 * non-empty context and verify() returns `false`.
 *
 * The runtime check caches its result for the lifetime of the process, and `node --test` runs each
 * test file in its own process. These mocks are installed before anything in this file calls the
 * check, so it sees the simulated runtime.
 */
type MlDsaParams = { name: string; context?: BufferSource };

const hasContext = (algorithm: unknown): boolean => {
  const { name, context } = (algorithm ?? {}) as MlDsaParams;
  return typeof name === 'string' && name.startsWith('ML-DSA') && !!context?.byteLength;
};

const originalSign = subtleFuture.sign.bind(subtleFuture);
const originalVerify = subtleFuture.verify.bind(subtleFuture);

mock.method(subtleFuture, 'sign', (algorithm: MlDsaParams, key: CryptoKey, data: BufferSource) => {
  if (hasContext(algorithm)) {
    return Promise.reject(
      new DOMException('Non-empty context is not supported', 'NotSupportedError'),
    );
  }
  return originalSign(algorithm as AlgorithmIdentifier, key, data);
});

mock.method(
  subtleFuture,
  'verify',
  (algorithm: MlDsaParams, key: CryptoKey, signature: BufferSource, data: BufferSource) => {
    if (hasContext(algorithm)) {
      return Promise.resolve(false);
    }
    return originalVerify(algorithm as AlgorithmIdentifier, key, signature, data);
  },
);

const isNotSupported = (err: unknown) =>
  err instanceof DOMException && err.name === 'NotSupportedError';

for (const [name, vector] of vectorEntries) {
  describe(`runtime without ML-DSA context support: ${name}`, () => {
    const data = vectorData(vector);

    test('sign() throws NotSupportedError', async () => {
      const key = await importKey('raw-private', fromHex(vector.privateKey), name, false, ['sign']);

      await assert.rejects(sign(name, key, data), isNotSupported);
    });

    test('verify() throws NotSupportedError instead of returning false', async () => {
      const key = await importKey('raw-public', fromHex(vector.publicKey), name, false, ['verify']);

      await assert.rejects(verify(name, key, fromHex(vector.signature), data), isNotSupported);
    });

    test('generateKey() and importKey() still work', async () => {
      const keyPair = await generateKey(name, false, ['sign', 'verify']);
      assert.ok(keyPair.privateKey && keyPair.publicKey);
    });
  });
}
