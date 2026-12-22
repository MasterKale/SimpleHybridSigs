import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { toHex } from '../__fixtures__/helpers.ts';
import { vectorData, vectorEntries } from '../__fixtures__/ietf-vectors.ts';
import { params } from '../__fixtures__/params.ts';
import { buildMPrime } from './buildMPrime.ts';

for (const [name, vector] of vectorEntries) {
  describe(`buildMPrime(): ${name}`, () => {
    const { mldsa, label: expectedLabel } = params[name];
    const data = vectorData(vector);

    test("matches the draft's message representative M'", async () => {
      const { mPrime } = await buildMPrime(mldsa, data);

      assert.equal(toHex(mPrime), vector.messageRepresentative);
    });

    test('returns the Label for use as the ML-DSA context', async () => {
      const { label } = await buildMPrime(mldsa, data);

      assert.equal(new TextDecoder().decode(label), expectedLabel);
    });

    test('accepts the data as an ArrayBuffer', async () => {
      const { mPrime } = await buildMPrime(mldsa, data.buffer);

      assert.equal(toHex(mPrime), vector.messageRepresentative);
    });
  });
}
