import assert from 'node:assert/strict';
import { test } from 'node:test';

// Guards the library's core assumption: the runtime's WebCrypto natively
// supports both component algorithms of the composite signatures.
for (const algorithm of [
  { name: 'ML-DSA-65' },
  { name: 'ML-DSA-87' },
  { name: 'ECDSA', namedCurve: 'P-384' },
]) {
  test(`crypto.subtle supports ${JSON.stringify(algorithm)}`, async () => {
    const keyPair = await crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
    assert.ok('privateKey' in keyPair && 'publicKey' in keyPair);
  });
}
