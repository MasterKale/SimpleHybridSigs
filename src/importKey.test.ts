import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { b64url, fromHex, toHex } from './__fixtures__/helpers.ts';
import { vectorEntries } from './__fixtures__/ietf-vectors.ts';
import {
  ML_DSA_SEED_LENGTH,
  otherAlgorithm,
  P384_POINT_LENGTH,
  SEC1_PREFIX_HEX,
  SEC1_SUFFIX_HEX,
} from './__fixtures__/params.ts';
import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import { exportKey } from './exportKey.ts';
import { generateKey } from './generateKey.ts';
import type { JsonWebKeyComposite } from './helpers/types.ts';
import { concat } from './helpers/uint8array.ts';
import { subtleFuture } from './helpers/webcrypto.ts';
import { importKey } from './importKey.ts';

const SEC1_PREFIX = fromHex(SEC1_PREFIX_HEX);
const SEC1_SUFFIX = fromHex(SEC1_SUFFIX_HEX);

/** Build a composite private key from a seed and a P-384 `d`, using the draft's SEC1 layout */
function compositePrivateKey(
  seed: Uint8Array<ArrayBuffer>,
  d: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  return concat([seed, SEC1_PREFIX, d, SEC1_SUFFIX]);
}

for (const [name, vector] of vectorEntries) {
  describe(`importKey(): ${name}`, () => {
    describe('format "raw-public"', () => {
      test('imports the composite public key from the draft vector', async () => {
        const key = await importKey('raw-public', fromHex(vector.publicKey), name, true, [
          'verify',
        ]);

        assert.ok(key instanceof CompositeCryptoKey);
        assert.deepEqual(key.algorithm, { name });
        assert.equal(key.type, 'public');
        assert.equal(key.extractable, true);
        assert.deepEqual(key.usages, ['verify']);
      });

      test('accepts keyData as an ArrayBuffer', async () => {
        const key = await importKey('raw-public', fromHex(vector.publicKey).buffer, name, false, [
          'verify',
        ]);

        assert.equal(key.type, 'public');
        assert.equal(key.extractable, false);
      });

      test('rejects a composite public key of the wrong length', async () => {
        const truncated = fromHex(vector.publicKey).subarray(1);

        await assert.rejects(importKey('raw-public', truncated, name, true, ['verify']), {
          name: 'DataError',
        });
      });

      test('accepts a Set of usages', async () => {
        const key = await importKey(
          'raw-public',
          fromHex(vector.publicKey),
          name,
          true,
          new Set(['verify']) as unknown as ['verify'],
        );

        assert.deepEqual(key.usages, ['verify']);
      });
    });

    describe('format "raw-private"', () => {
      const privateKey = fromHex(vector.privateKey);
      const seed = fromHex(vector.seed);
      const d = fromHex(vector.d);

      const importPrivateKey = (extractable = true) =>
        importKey('raw-private', privateKey, name, extractable, ['sign']);

      // -----------------------------------------------------------------------
      // Accepted
      // -----------------------------------------------------------------------

      test('the vector private key matches the expected layout', () => {
        // Guards the test helpers themselves against drifting from the fixture
        assert.equal(toHex(compositePrivateKey(seed, d)), vector.privateKey);
      });

      test('imports the composite private key from the draft vector', async () => {
        const key = await importPrivateKey();

        assert.ok(key instanceof CompositeCryptoKey);
        assert.deepEqual(key.algorithm, { name });
        assert.equal(key.type, 'private');
        assert.equal(key.extractable, true);
        assert.deepEqual(key.usages, ['sign']);
      });

      test('accepts keyData as an ArrayBuffer', async () => {
        const key = await importKey('raw-private', privateKey.buffer, name, true, ['sign']);

        assert.equal(key.type, 'private');
      });

      test('keeps extractable: false for a private key', async () => {
        const key = await importPrivateKey(false);

        assert.equal(key.extractable, false);
      });

      // -----------------------------------------------------------------------
      // SyntaxError: usages not allowed for a private key
      // -----------------------------------------------------------------------

      const syntaxErrorCases: [string, KeyUsage[]][] = [
        ['"verify" usage', ['verify']],
        ['"verify" alongside "sign"', ['sign', 'verify']],
        ['empty usages', []],
      ];

      for (const [description, usages] of syntaxErrorCases) {
        test(`rejects ${description}`, async () => {
          await assert.rejects(
            importKey('raw-private', privateKey, name, true, usages as ['sign']),
            {
              name: 'SyntaxError',
            },
          );
        });
      }

      // -----------------------------------------------------------------------
      // DataError: malformed key data
      // -----------------------------------------------------------------------

      /** Copy of the vector private key with the byte at `index` replaced by `value` */
      const withByte = (index: number, value: number) => {
        const copy = privateKey.slice();
        copy[index] = value;
        return copy;
      };
      const sec1Start = ML_DSA_SEED_LENGTH;
      const ecdsaPoint = fromHex(vector.publicKey).subarray(-P384_POINT_LENGTH);

      const dataErrorCases: [string, Uint8Array<ArrayBuffer>][] = [
        ['empty key data', new Uint8Array()],
        ['key data one byte too short', privateKey.subarray(0, -1)],
        ['key data one byte too long', concat([privateKey, Uint8Array.of(0x00)])],
        ['only the ML-DSA seed', seed],
        ['an ECPrivateKey with the wrong outer tag', withByte(sec1Start, 0x31)],
        ['an ECPrivateKey with version 0', withByte(sec1Start + 4, 0x00)],
        [
          'an ECPrivateKey for a different curve (secp521r1)',
          withByte(privateKey.length - 1, 0x23),
        ],
        [
          'an ECPrivateKey without the [0] parameters',
          concat([seed, fromHex('30350201010430'), d]),
        ],
        [
          // The layout WebCrypto's own pkcs8 export uses: [1] publicKey instead of [0] parameters
          'an ECPrivateKey with a [1] publicKey',
          concat([
            seed,
            fromHex('3081a40201010430'),
            d,
            SEC1_SUFFIX,
            fromHex('a164036200'),
            ecdsaPoint,
          ]),
        ],
        ['an ECDSA private key of zero', compositePrivateKey(seed, new Uint8Array(48))],
        [
          'an ECDSA private key not below the curve order',
          compositePrivateKey(seed, new Uint8Array(48).fill(0xff)),
        ],
      ];

      for (const [description, keyData] of dataErrorCases) {
        test(`rejects ${description}`, async () => {
          await assert.rejects(importKey('raw-private', keyData, name, true, ['sign']), {
            name: 'DataError',
          });
        });
      }

      test('accepts a Set of usages', async () => {
        const key = await importKey(
          'raw-private',
          privateKey,
          name,
          true,
          new Set(['sign']) as unknown as ['sign'],
        );

        assert.deepEqual(key.usages, ['sign']);
      });
    });

    describe('format "jwk", public key', () => {
      const pub = b64url(fromHex(vector.publicKey));

      /**
       * A minimal public AKP JWK for the vector key, with `overrides` merged in. Overrides may hold
       * invalid values on purpose, so the result is cast rather than type-checked.
       */
      const publicJWK = (overrides: Record<string, unknown> = {}) =>
        ({ kty: 'AKP', alg: name, pub, ...overrides }) as JsonWebKeyComposite;

      // -----------------------------------------------------------------------
      // Accepted
      // -----------------------------------------------------------------------

      test('imports a minimal public JWK', async () => {
        const key = await importKey('jwk', publicJWK(), name, true, ['verify']);

        assert.ok(key instanceof CompositeCryptoKey);
        assert.deepEqual(key.algorithm, { name });
        assert.equal(key.type, 'public');
        assert.equal(key.extractable, true);
        assert.deepEqual(key.usages, ['verify']);
      });

      test('imports the same key as the raw format', async () => {
        const key = await importKey('jwk', publicJWK(), name, true, ['verify']);

        const exported = await exportKey('raw-public', key);

        assert.equal(toHex(exported), vector.publicKey);
      });

      test('accepts a JWK with use, key_ops and ext set', async () => {
        const jwk = publicJWK({ use: 'sig', key_ops: ['verify'], ext: true });

        const key = await importKey('jwk', jwk, name, true, ['verify']);

        assert.deepEqual(key.usages, ['verify']);
      });

      test('accepts key_ops listing more operations than requested', async () => {
        const jwk = publicJWK({ key_ops: ['sign', 'verify'] });

        const key = await importKey('jwk', jwk, name, true, ['verify']);

        assert.deepEqual(key.usages, ['verify']);
      });

      test('accepts empty usages for a public key', async () => {
        const key = await importKey('jwk', publicJWK(), name, true, []);

        assert.deepEqual(key.usages, []);
      });

      test('accepts ext: false when extractable is false', async () => {
        const key = await importKey('jwk', publicJWK({ ext: false }), name, false, ['verify']);

        assert.equal(key.extractable, false);
      });

      // -----------------------------------------------------------------------
      // SyntaxError: usages not allowed for the key type (step 2)
      // -----------------------------------------------------------------------

      test('rejects "sign" usage for a public key', async () => {
        await assert.rejects(
          importKey('jwk', publicJWK(), name, true, ['sign'] as unknown as ['verify']),
          {
            name: 'SyntaxError',
          },
        );
      });

      test('rejects "sign" alongside "verify" for a public key', async () => {
        await assert.rejects(
          importKey('jwk', publicJWK(), name, true, ['verify', 'sign'] as unknown as ['verify']),
          { name: 'SyntaxError' },
        );
      });

      test('treats an empty priv as present, rejecting "verify" usage', async () => {
        await assert.rejects(importKey('jwk', publicJWK({ priv: '' }), name, true, ['verify']), {
          name: 'SyntaxError',
        });
      });

      // -----------------------------------------------------------------------
      // DataError: malformed or mismatched JWK fields (steps 3-8)
      // -----------------------------------------------------------------------

      const dataErrorCases: [string, Record<string, unknown>][] = [
        ['kty is not "AKP"', { kty: 'EC' }],
        ['alg does not match the algorithm', { alg: otherAlgorithm[name] }],
        ['use is not "sig"', { use: 'enc' }],
        ['use is present but not a string', { use: 1 }],
        ['key_ops does not include "verify"', { key_ops: ['sign'] }],
        ['key_ops contains duplicates', { key_ops: ['verify', 'verify'] }],
        ['key_ops is not an array', { key_ops: 'verify' }],
        ['key_ops contains a non-string', { key_ops: ['verify', 1] }],
        ['ext is false but extractable is true', { ext: false }],
        ['pub is missing', { pub: undefined }],
        ['pub has invalid base64url characters', { pub: `${pub.slice(0, -4)}!!!!` }],
        ['pub decodes to the wrong length', { pub: pub.slice(0, -8) }],
      ];

      for (const [description, overrides] of dataErrorCases) {
        test(`rejects a JWK where ${description}`, async () => {
          await assert.rejects(importKey('jwk', publicJWK(overrides), name, true, ['verify']), {
            name: 'DataError',
          });
        });
      }

      test('accepts a Set of usages', async () => {
        const key = await importKey('jwk', publicJWK(), name, true, new Set<KeyUsage>(['verify']));

        assert.deepEqual(key.usages, ['verify']);
      });
    });

    describe('format "jwk", private key', () => {
      const privateJWK = (overrides: Partial<JsonWebKeyComposite> = {}): JsonWebKeyComposite => ({
        kty: 'AKP',
        alg: name,
        pub: b64url(fromHex(vector.publicKey)),
        priv: b64url(fromHex(vector.privateKey)),
        ...overrides,
      });

      /** The public key of some other, freshly generated key pair of the same algorithm */
      const otherPublicKeyBytes = async () => {
        const { publicKey } = await generateKey(name, true, ['sign', 'verify']);
        return new Uint8Array(await exportKey('raw-public', publicKey));
      };
      const otherPublicKey = async () => b64url(await otherPublicKeyBytes());

      /**
       * Split a composite public key into its ML-DSA part and its P-384 point, so one part can be
       * swapped for another key's (valid) part
       */
      const splitPublicKey = (bytes: Uint8Array<ArrayBuffer>) => {
        const mldsaLength = bytes.length - P384_POINT_LENGTH;
        return { mldsa: bytes.subarray(0, mldsaLength), ecdsa: bytes.subarray(mldsaLength) };
      };

      test('accepts a private JWK whose pub matches priv', async () => {
        const key = await importKey('jwk', privateJWK(), name, true, ['sign']);

        assert.equal(key.type, 'private');
      });

      test('accepts a private JWK whose pub matches priv, as a non-extractable key', async () => {
        const key = await importKey('jwk', privateJWK(), name, false, ['sign']);

        assert.equal(key.type, 'private');
        assert.equal(key.extractable, false);
        await assert.rejects(exportKey('raw-private', key), { name: 'InvalidAccessError' });
      });

      /**
       * Match the message too, not just the name: the import throws DataError for many reasons, and
       * these tests need it to come from the pub/priv comparison specifically
       */
      const pubMismatch = { name: 'DataError', message: 'pub did not belong to priv' };

      test('throws a DataError when pub belongs to a different key', async () => {
        const jwk = privateJWK({ pub: await otherPublicKey() });

        await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), pubMismatch);
      });

      test('throws a DataError when pub belongs to a different key, even if not extractable', async () => {
        const jwk = privateJWK({ pub: await otherPublicKey() });

        await assert.rejects(importKey('jwk', jwk, name, false, ['sign']), pubMismatch);
      });

      test('throws a DataError when only the ECDSA part of pub of a private key JWK differs', async () => {
        const vectorPub = splitPublicKey(fromHex(vector.publicKey));
        const otherPub = splitPublicKey(await otherPublicKeyBytes());

        // The vector's ML-DSA public key with another key pair's P-384 point
        const jwk = privateJWK({ pub: b64url(concat([vectorPub.mldsa, otherPub.ecdsa])) });

        await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), pubMismatch);
      });

      test('throws a DataError when only the ML-DSA part of pub of a private key JWK differs', async () => {
        const vectorPub = splitPublicKey(fromHex(vector.publicKey));
        const otherPub = splitPublicKey(await otherPublicKeyBytes());

        // Another key pair's ML-DSA public key with the vector's P-384 point
        const jwk = privateJWK({ pub: b64url(concat([otherPub.mldsa, vectorPub.ecdsa])) });

        await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), pubMismatch);
      });

      test('throws a DataError when pub is missing', async () => {
        const { pub: _pub, ...jwk } = privateJWK();

        await assert.rejects(importKey('jwk', jwk as JsonWebKeyComposite, name, true, ['sign']), {
          name: 'DataError',
        });
      });

      test('throws a DataError when pub is not valid base64url', async () => {
        const jwk = privateJWK({ pub: 'not base64url!!' });

        await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), { name: 'DataError' });
      });

      test('throws a DataError when pub is the wrong length', async () => {
        const jwk = privateJWK({ pub: b64url(fromHex(vector.publicKey).subarray(1)) });

        await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), { name: 'DataError' });
      });

      for (const [label, priv] of [
        ['contains characters outside base64url', 'not base64url!!'],
        ['is padded', `${b64url(fromHex(vector.privateKey))}==`],
        ['is empty', ''],
      ] as const) {
        test(`throws a DataError when priv ${label}`, async () => {
          const jwk = privateJWK({ priv });

          await assert.rejects(importKey('jwk', jwk, name, true, ['sign']), { name: 'DataError' });
        });
      }

      test('accepts a Set of usages', async () => {
        const key = await importKey('jwk', privateJWK(), name, true, new Set<KeyUsage>(['sign']));

        assert.deepEqual(key.usages, ['sign']);
      });
    });
  });
}

describe('importKey(): non-composite algorithms', () => {
  const ecdsa = { name: 'ECDSA', namedCurve: 'P-384' } as const;
  const ecdsaSign = { name: 'ECDSA', hash: 'SHA-384' } as const;

  const generateECDSA = () => crypto.subtle.generateKey(ecdsa, true, ['sign', 'verify']);
  const generateMLDSA = () => subtleFuture.generateKey('ML-DSA-65', true, ['sign', 'verify']);

  /** Make sure the result is WebCrypto's own key, not one of ours */
  const assertNative = (key: unknown) => {
    assert.ok(!(key instanceof CompositeCryptoKey), 'got a CompositeCryptoKey');
    assert.ok(key instanceof CryptoKey, 'did not get a CryptoKey');
  };

  // -------------------------------------------------------------------------
  // Successful pass-through
  // -------------------------------------------------------------------------

  test('passes an ECDSA "raw" public key through', async () => {
    const { publicKey } = await generateECDSA();
    const raw = await crypto.subtle.exportKey('raw', publicKey);

    const key = await importKey('raw', raw, ecdsa, true, ['verify']);

    assertNative(key);
    assert.deepEqual(key.algorithm, ecdsa);
    assert.equal(toHex(await crypto.subtle.exportKey('raw', key)), toHex(raw));
  });

  test('passes an ECDSA "pkcs8" private key through, and it signs', async () => {
    const { publicKey, privateKey } = await generateECDSA();
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey);
    const data = new TextEncoder().encode('hello');

    const key = await importKey('pkcs8', pkcs8, ecdsa, false, ['sign']);
    const signature = await crypto.subtle.sign(ecdsaSign, key, data);

    assertNative(key);
    assert.equal(key.type, 'private');
    assert.equal(await crypto.subtle.verify(ecdsaSign, publicKey, signature, data), true);
  });

  test('passes an ECDSA "jwk" key through', async () => {
    const { publicKey } = await generateECDSA();
    const jwk = await crypto.subtle.exportKey('jwk', publicKey);

    const key = await importKey('jwk', jwk, ecdsa, true, ['verify']);

    assertNative(key);
    assert.deepEqual(await crypto.subtle.exportKey('jwk', key), jwk);
  });

  // ML-DSA shares format names (and, for JWKs, kty: 'AKP') with composite keys, so these show that
  // dispatch is decided by the algorithm alone

  test('passes an ML-DSA "raw-public" key through', async () => {
    const { publicKey } = await generateMLDSA();
    const raw = await subtleFuture.exportKey('raw-public', publicKey);

    const key = await importKey('raw-public', raw, 'ML-DSA-65', true, ['verify']);

    assertNative(key);
    assert.equal(key.algorithm.name, 'ML-DSA-65');
    assert.equal(toHex(await subtleFuture.exportKey('raw-public', key)), toHex(raw));
  });

  test('passes an ML-DSA "raw-seed" key through', async () => {
    const { privateKey } = await generateMLDSA();
    const seed = await subtleFuture.exportKey('raw-seed', privateKey);

    const key = await importKey('raw-seed', seed, 'ML-DSA-65', true, ['sign']);

    assertNative(key);
    assert.equal(key.type, 'private');
    assert.equal(toHex(await subtleFuture.exportKey('raw-seed', key)), toHex(seed));
  });

  test('passes an ML-DSA "jwk" key (kty "AKP") through', async () => {
    const { privateKey } = await generateMLDSA();
    const jwk = await subtleFuture.exportKey('jwk', privateKey);

    const key = await importKey('jwk', jwk, 'ML-DSA-65', true, ['sign']);

    assertNative(key);
    assert.equal(jwk.kty, 'AKP');
    assert.deepEqual(await subtleFuture.exportKey('jwk', key), jwk);
  });

  test('passes a secret key through', async () => {
    const hmac = { name: 'HMAC', hash: 'SHA-256' } as const;

    const key = await importKey('raw', crypto.getRandomValues(new Uint8Array(32)), hmac, false, [
      'sign',
      'verify',
    ]);

    assertNative(key);
    assert.equal(key.type, 'secret');
    assert.equal(key.algorithm.name, 'HMAC');
  });

  test('passes keyUsages through as given, including as a Set', async () => {
    const { publicKey } = await generateECDSA();
    const raw = await crypto.subtle.exportKey('raw', publicKey);

    const key = await importKey('raw', raw, ecdsa, true, new Set<KeyUsage>(['verify']));

    assertNative(key);
    assert.deepEqual(key.usages, ['verify']);
  });

  // -------------------------------------------------------------------------
  // Errors come from WebCrypto, unchanged
  // -------------------------------------------------------------------------

  /** Run the same call through importKey() and crypto.subtle.importKey() and compare rejections */
  const assertSameRejection = async (expectedName: string, ...args: unknown[]) => {
    const call = (fn: unknown) => (fn as (...a: unknown[]) => Promise<CryptoKey>)(...args);
    const nativeError = await call(subtleFuture.importKey.bind(subtleFuture)).then(
      () => assert.fail('native importKey() unexpectedly resolved'),
      (error: Error) => error,
    );

    assert.equal(nativeError.name, expectedName, 'native error was not the expected one');
    await assert.rejects(call(importKey), { name: nativeError.name });
  };

  test('rejects an unknown algorithm like WebCrypto (NotSupportedError)', async () => {
    await assertSameRejection('NotSupportedError', 'raw', new Uint8Array(97), 'NOT-AN-ALG', true, [
      'verify',
    ]);
  });

  test('rejects invalid usages like WebCrypto (SyntaxError)', async () => {
    const { publicKey } = await generateECDSA();
    const raw = await crypto.subtle.exportKey('raw', publicKey);

    await assertSameRejection('SyntaxError', 'raw', raw, ecdsa, true, ['sign']);
  });

  test('rejects malformed key data like WebCrypto (DataError)', async () => {
    await assertSameRejection('DataError', 'raw', new Uint8Array(97), ecdsa, true, ['verify']);
  });

  test('rejects the composite-only "raw-private" format for ECDSA like WebCrypto', async () => {
    const { privateKey } = await generateECDSA();
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey);

    // The error name differs between runtimes, so take whatever WebCrypto throws as expected
    const nativeName = await subtleFuture
      .importKey('raw-private' as 'raw', pkcs8, ecdsa, true, ['sign'])
      .then(
        () => assert.fail('native importKey() unexpectedly resolved'),
        (error: Error) => error.name,
      );

    await assertSameRejection(nativeName, 'raw-private', pkcs8, ecdsa, true, ['sign']);
  });

  test('does not treat an ML-DSA JWK as composite just because its alg says so', async () => {
    const { publicKey } = await generateMLDSA();
    const jwk = { ...(await subtleFuture.exportKey('jwk', publicKey)), alg: 'ML-DSA-65-ES384' };

    // The algorithm argument says ML-DSA-65, so WebCrypto handles it and rejects the alg mismatch
    await assertSameRejection('DataError', 'jwk', jwk, 'ML-DSA-65', true, ['verify']);
  });
});
