/**
 * Conformance tests against the draft-ietf-jose-pq-composite-sigs-07 example vectors.
 *
 * The "reference construction" suites use raw WebCrypto to pin down exactly how the
 * composite algorithms work, so the library implementation has a known-good target.
 * The "library" suite lists the same checks against SimpleHybridSigs's public API.
 */

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fromHex, protectedHeader, sigStructure, toHex } from '../__fixtures__/helpers.ts';
import { vectorEntries } from '../__fixtures__/ietf-vectors.ts';
import {
  ML_DSA_SEED_LENGTH,
  P384_POINT_LENGTH,
  P384_SCALAR_LENGTH,
  params,
} from '../__fixtures__/params.ts';
import { concat } from '../helpers/uint8array.ts';

const PREFIX = 'CompositeAlgorithmSignatures2025';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * TypeScript's DOM/WebWorker lib doesn't yet type the WebCrypto "modern algorithms"
 * additions (ML-DSA key formats `raw-public`/`raw-seed`, JWK `pub`), so widen them here.
 */
const importKey = crypto.subtle.importKey.bind(crypto.subtle) as (
  format: 'raw' | 'raw-public' | 'raw-seed' | 'pkcs8',
  keyData: BufferSource,
  algorithm: AlgorithmIdentifier | EcKeyImportParams,
  extractable: boolean,
  keyUsages: KeyUsage[],
) => Promise<CryptoKey>;
type ModernJsonWebKey = JsonWebKey & { pub?: string };

const utf8 = (s: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(s);

/** M' = Prefix || Label || len(ctx) || ctx || PH(M), with an empty ctx */
async function messageRepresentative(label: string, m: Uint8Array<ArrayBuffer>) {
  const ph = new Uint8Array(await crypto.subtle.digest('SHA-512', m));
  return concat([utf8(PREFIX), utf8(label), Uint8Array.of(0), ph]);
}

/** DER ECDSA-Sig-Value -> raw r || s (WebCrypto's format) */
function ecdsaDerToRaw(der: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  assert.equal(der[0], 0x30, 'expected DER SEQUENCE');
  let i = 2;
  const ints: Uint8Array<ArrayBuffer>[] = [];
  for (let n = 0; n < 2; n++) {
    assert.equal(der[i], 0x02, 'expected DER INTEGER');
    const len = der[i + 1]!;
    let int = der.subarray(i + 2, i + 2 + len);
    while (int.length > P384_SCALAR_LENGTH && int[0] === 0) int = int.subarray(1);
    ints.push(concat([new Uint8Array(P384_SCALAR_LENGTH - int.length), int]));
    i += 2 + len;
  }
  return concat(ints);
}

/** Wrap a SEC1 ECPrivateKey (P-384) in PKCS#8 so WebCrypto can import it */
function sec1ToPkcs8(sec1: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const algorithmIdentifier = fromHex(
    '3010' + '06072a8648ce3d0201' /* id-ecPublicKey */ + '06052b81040022' /* secp384r1 */,
  );
  const body = concat([
    fromHex('020100'),
    algorithmIdentifier,
    Uint8Array.of(0x04, sec1.length),
    sec1,
  ]);
  return concat([Uint8Array.of(0x30, body.length), body]);
}

/** Split a composite key or signature into its ML-DSA and ECDSA components */
function split(bytes: Uint8Array<ArrayBuffer>, mlDsaLength: number) {
  return { mlDsa: bytes.slice(0, mlDsaLength), ecdsa: bytes.slice(mlDsaLength) };
}

// ---------------------------------------------------------------------------
// Reference construction (raw WebCrypto)
// ---------------------------------------------------------------------------

for (const [name, vector] of vectorEntries) {
  const p = params[name];

  describe(`${name} (Figure ${vector.figure}): reference construction`, () => {
    const publicKey = split(fromHex(vector.publicKey), p.mldsaPublicKeyLength);
    const privateKey = split(fromHex(vector.privateKey), ML_DSA_SEED_LENGTH);
    const signature = split(fromHex(vector.signature), p.mldsaSignatureLength);
    const payload = fromHex(vector.payload);
    const expectedMPrime = fromHex(vector.messageRepresentative);

    const importMlDsaPublic = () =>
      importKey('raw-public', publicKey.mlDsa, { name: p.mldsa }, true, ['verify']);
    const importEcdsaPublic = () =>
      importKey('raw', publicKey.ecdsa, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['verify']);

    test('composite public key is ML-DSA public key || uncompressed P-384 point', () => {
      assert.equal(publicKey.mlDsa.length, p.mldsaPublicKeyLength);
      assert.equal(publicKey.ecdsa.length, P384_POINT_LENGTH);
      assert.equal(publicKey.ecdsa[0], 0x04);
    });

    test('composite private key is ML-DSA seed || SEC1 ECPrivateKey(d)', () => {
      assert.equal(toHex(privateKey.mlDsa), vector.seed);
      // SEC1 ECPrivateKey { version 1, privateKey d, [0] secp384r1 } with no public key
      assert.equal(toHex(privateKey.ecdsa), `303e0201010430${vector.d}a00706052b81040022`);
    });

    test('ML-DSA seed derives the ML-DSA public key component', async () => {
      const key = await importKey('raw-seed', privateKey.mlDsa, { name: p.mldsa }, true, ['sign']);
      const jwk = await crypto.subtle.exportKey('jwk', key);
      assert.equal(
        toHex(Buffer.from((jwk as ModernJsonWebKey).pub!, 'base64url')),
        toHex(publicKey.mlDsa),
      );
    });

    test('ECDSA private key derives the ECDSA public key component', async () => {
      const key = await importKey(
        'pkcs8',
        sec1ToPkcs8(privateKey.ecdsa),
        { name: 'ECDSA', namedCurve: 'P-384' },
        true,
        ['sign'],
      );
      const jwk = await crypto.subtle.exportKey('jwk', key);
      const point = concat([
        Uint8Array.of(0x04),
        Buffer.from(jwk.x!, 'base64url'),
        Buffer.from(jwk.y!, 'base64url'),
      ]);
      assert.equal(toHex(point), toHex(publicKey.ecdsa));
    });

    test("COSE Sig_structure produces the expected message representative M'", async () => {
      const m = sigStructure(protectedHeader(vector.coseAlg, fromHex(vector.kid)), payload);
      const mPrime = await messageRepresentative(p.label, m);
      assert.equal(toHex(mPrime), vector.messageRepresentative);
    });

    test("ML-DSA signature component verifies over M' with context = Label", async () => {
      const ok = await crypto.subtle.verify(
        { name: p.mldsa, context: utf8(p.label) } as Algorithm,
        await importMlDsaPublic(),
        signature.mlDsa,
        expectedMPrime,
      );
      assert.ok(ok);
    });

    test("ECDSA signature component (DER) verifies over M' with SHA-384", async () => {
      const ok = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-384' },
        await importEcdsaPublic(),
        ecdsaDerToRaw(signature.ecdsa),
        expectedMPrime,
      );
      assert.ok(ok);
    });

    test('both components reject a tampered payload', async () => {
      const tampered = payload.slice();
      tampered[0]! ^= 0x01;
      const m = sigStructure(protectedHeader(vector.coseAlg, fromHex(vector.kid)), tampered);
      const mPrime = await messageRepresentative(p.label, m);

      assert.equal(
        await crypto.subtle.verify(
          { name: p.mldsa, context: utf8(p.label) } as Algorithm,
          await importMlDsaPublic(),
          signature.mlDsa,
          mPrime,
        ),
        false,
      );
      assert.equal(
        await crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-384' },
          await importEcdsaPublic(),
          ecdsaDerToRaw(signature.ecdsa),
          mPrime,
        ),
        false,
      );
    });
  });
}
