import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { b64url, fromHex, toHex } from './__fixtures__/helpers.ts';
import { vectorEntries } from './__fixtures__/ietf-vectors.ts';
import { exportKey } from './exportKey.ts';
import { subtleFuture } from './helpers/webcrypto.ts';
import { importKey } from './importKey.ts';

for (const [name, vector] of vectorEntries) {
  describe(`exportKey(): ${name}`, () => {
    const publicKeyBytes = fromHex(vector.publicKey);
    const privateKeyBytes = fromHex(vector.privateKey);

    const importPublicKey = (extractable = true, usages: ['verify'] = ['verify']) =>
      importKey('raw-public', publicKeyBytes, name, extractable, usages);
    const importPrivateKey = (extractable = true) =>
      importKey('raw-private', privateKeyBytes, name, extractable, ['sign']);

    test('rejects formats not supported for composite keys', async () => {
      const key = await importPublicKey();

      await assert.rejects(exportKey('spki' as 'raw-public', key), { name: 'NotSupportedError' });
    });

    describe('format "raw-public"', () => {
      test('round-trips the composite public key from the draft vector', async () => {
        const key = await importPublicKey();

        const exported = await exportKey('raw-public', key);

        assert.ok(exported instanceof ArrayBuffer);
        assert.equal(toHex(exported), vector.publicKey);
      });

      test('refuses to export a private key', async () => {
        const key = await importPrivateKey();

        await assert.rejects(exportKey('raw-public', key), { name: 'InvalidAccessError' });
      });
    });

    describe('format "raw-private"', () => {
      test('round-trips the composite private key from the draft vector', async () => {
        const key = await importPrivateKey();

        const exported = await exportKey('raw-private', key);

        assert.equal(toHex(exported), vector.privateKey);
      });

      test('refuses to export a non-extractable private key', async () => {
        const key = await importPrivateKey(false);

        await assert.rejects(exportKey('raw-private', key), { name: 'InvalidAccessError' });
      });
    });

    describe('format "jwk", public key', () => {
      test('exports a public key as an AKP JWK', async () => {
        const key = await importPublicKey();

        const jwk = await exportKey('jwk', key);

        assert.equal(jwk.kty, 'AKP');
        assert.equal(jwk.alg, name);
        assert.equal(jwk.pub, b64url(publicKeyBytes));
        assert.equal(jwk.priv, undefined);
      });

      test('reflects the key usages in key_ops and extractability in ext', async () => {
        const key = await importPublicKey();

        const jwk = await exportKey('jwk', key);

        assert.deepEqual(jwk.key_ops, ['verify']);
        assert.equal(jwk.ext, true);
      });

      test('exports empty key_ops for a public key imported with no usages', async () => {
        const key = await importPublicKey(true, [] as unknown as ['verify']);

        const jwk = await exportKey('jwk', key);

        assert.deepEqual(jwk.key_ops, []);
      });

      test('has the same fields as WebCrypto’s own ML-DSA public JWK', async () => {
        const key = await importPublicKey();
        const { publicKey: nativeKey } = await subtleFuture.generateKey('ML-DSA-65', true, [
          'sign',
          'verify',
        ]);

        const jwk = await exportKey('jwk', key);
        const nativeJWK = await subtleFuture.exportKey('jwk', nativeKey);

        assert.deepEqual(Object.keys(jwk).sort(), Object.keys(nativeJWK).sort());
      });

      test('round-trips through importKey("jwk") to the same key', async () => {
        const key = await importPublicKey();

        const jwk = await exportKey('jwk', key);
        const reimported = await importKey('jwk', jwk, name, true, ['verify']);
        const exported = await exportKey('raw-public', reimported);

        assert.equal(toHex(exported), vector.publicKey);
      });

      test('refuses to export a non-extractable public key', async () => {
        const key = await importPublicKey(false);

        await assert.rejects(exportKey('jwk', key), { name: 'InvalidAccessError' });
      });

      test('each export returns its own key_ops array', async () => {
        const key = await importPublicKey();

        const first = await exportKey('jwk', key);
        const second = await exportKey('jwk', key);

        assert.notEqual(first.key_ops, key.usages);
        assert.notEqual(first.key_ops, second.key_ops);
        assert.deepEqual(first.key_ops, second.key_ops);
      });
    });

    describe('format "jwk", private key', () => {
      test('exports a private key as an AKP JWK', async () => {
        const key = await importPrivateKey();

        const jwk = await exportKey('jwk', key);

        assert.equal(jwk.kty, 'AKP');
        assert.equal(jwk.alg, name);
        assert.deepEqual(jwk.key_ops, ['sign']);
        assert.equal(jwk.ext, true);
      });

      test('sets priv to the base64url composite private key, as in the draft’s example JWK', async () => {
        const key = await importPrivateKey();

        const jwk = await exportKey('jwk', key);

        // draft-ietf-jose-pq-composite-sigs-07 Appendix A.1 (Figures 4 and 5): ML-DSA seed ||
        // ECPrivateKey, 96 bytes, so 128 characters of unpadded base64url
        assert.equal(jwk.priv, b64url(privateKeyBytes));
        assert.equal(jwk.priv?.length, 128);
        assert.match(jwk.priv ?? '', /^[A-Za-z0-9_-]+$/);
      });

      test('sets pub to the matching composite public key', async () => {
        const key = await importPrivateKey();

        const jwk = await exportKey('jwk', key);

        // The composite private key format doesn't carry the public key, so it has to be derived
        // from the components (the ML-DSA JWK's `pub`, the ECDSA JWK's `x` and `y`)
        assert.equal(jwk.pub, b64url(publicKeyBytes));
      });

      test('has the same fields as WebCrypto’s own ML-DSA private JWK', async () => {
        const key = await importPrivateKey();
        const { privateKey: nativeKey } = await subtleFuture.generateKey('ML-DSA-65', true, [
          'sign',
          'verify',
        ]);

        const jwk = await exportKey('jwk', key);
        const nativeJWK = await subtleFuture.exportKey('jwk', nativeKey);

        // alg, ext, key_ops, kty, priv, pub
        assert.deepEqual(Object.keys(jwk).sort(), Object.keys(nativeJWK).sort());
      });

      test('refuses to export a non-extractable private key', async () => {
        const key = await importPrivateKey(false);

        await assert.rejects(exportKey('jwk', key), { name: 'InvalidAccessError' });
      });

      test('round-trips a private key through importKey("jwk")', async () => {
        const key = await importPrivateKey();

        const jwk = await exportKey('jwk', key);
        const reimported = await importKey('jwk', jwk, name, true, ['sign']);
        const exported = await exportKey('raw-private', reimported);

        assert.equal(reimported.type, 'private');
        assert.equal(toHex(exported), vector.privateKey);
      });
    });
  });
}

describe('exportKey(): non-composite algorithms', () => {
  test('passes an ECDSA key through to crypto.subtle.exportKey()', async () => {
    const { publicKey } = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign', 'verify'],
    );

    const exported = await exportKey('raw', publicKey);
    const expected = await crypto.subtle.exportKey('raw', publicKey);

    assert.equal(toHex(exported as ArrayBuffer), toHex(expected));
  });

  test('passes an ML-DSA key through even with a composite-looking format', async () => {
    const { publicKey } = await subtleFuture.generateKey('ML-DSA-65', true, ['sign', 'verify']);

    const exported = await exportKey('raw-public', publicKey);
    const expected = await subtleFuture.exportKey('raw-public', publicKey);

    assert.equal(toHex(exported as ArrayBuffer), toHex(expected));
  });
});
