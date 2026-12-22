import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fromHex, toHex } from '../__fixtures__/helpers.ts';
import { ecdsaSigDERToRaw } from './ecdsaSigDERToRaw.ts';
import { ecdsaSigRawToDER } from './ecdsaSigRawToDER.ts';

/** Build a 48-byte scalar from a hex prefix, padded on the right or left with zeros */
const scalar = (hex: string, pad: 'left' | 'right' = 'right') =>
  pad === 'right' ? hex.padEnd(96, '0') : hex.padStart(96, '0');

describe('ecdsaSigRawToDER()', () => {
  test('encodes scalars without the high bit set as-is', () => {
    const r = scalar('01');
    const s = scalar('7f');

    const der = toHex(ecdsaSigRawToDER(fromHex(r + s)));

    // 30 || 0x64 (100) || 02 || 0x30 (48) || r || 02 || 0x30 (48) || s
    assert.equal(der, `30640230${r}0230${s}`);
  });

  test('prepends 0x00 to a scalar whose first byte is >= 0x80', () => {
    const r = scalar('80');
    const s = scalar('ff');

    const der = toHex(ecdsaSigRawToDER(fromHex(r + s)));

    // Each INTEGER grows to 49 bytes (0x31): 0x00 || the 48 scalar bytes
    assert.equal(der, `3066023100${r}023100${s}`);
  });

  test('strips leading zero bytes from a scalar', () => {
    const r = scalar('0102', 'left'); // 46 zero bytes, then 01 02
    const s = scalar('01');

    const der = toHex(ecdsaSigRawToDER(fromHex(r + s)));

    assert.equal(der, `3036020201020230${s}`);
  });

  test('strips leading zeros, then pads if the next byte has its high bit set', () => {
    const r = scalar('80', 'left'); // 47 zero bytes, then 80
    const s = scalar('01');

    const der = toHex(ecdsaSigRawToDER(fromHex(r + s)));

    assert.equal(der, `3036020200800230${s}`);
  });

  test('encodes an all-zero scalar as a single 0x00 byte', () => {
    const r = scalar('');
    const s = scalar('01');

    const der = toHex(ecdsaSigRawToDER(fromHex(r + s)));

    assert.equal(der, `30350201000230${s}`);
  });

  test('produces at most 104 bytes', () => {
    const der = ecdsaSigRawToDER(fromHex('ff'.repeat(96)));

    assert.equal(der.length, 104);
    assert.equal(der[1], 102);
  });

  test('round-trips through ecdsaSigDERToRaw()', () => {
    const cases = [
      scalar('01') + scalar('7f'),
      scalar('80') + scalar('ff'),
      scalar('0102', 'left') + scalar('80', 'left'),
      scalar('') + scalar(''),
      'ff'.repeat(96),
    ];

    for (const raw of cases) {
      const back = ecdsaSigDERToRaw(ecdsaSigRawToDER(fromHex(raw)));
      assert.ok(back, `DER for ${raw} did not parse`);
      assert.equal(toHex(back), raw);
    }
  });

  test('round-trips real WebCrypto signatures', async () => {
    const { privateKey } = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign'],
    );

    for (let i = 0; i < 20; i++) {
      const raw = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, privateKey, Uint8Array.of(i)),
      );

      const back = ecdsaSigDERToRaw(ecdsaSigRawToDER(raw));
      assert.ok(back);
      assert.equal(toHex(back), toHex(raw));
    }
  });

  test('throws an OperationError for input that is not exactly 96 bytes', () => {
    for (const length of [0, 95, 97, 104]) {
      assert.throws(() => ecdsaSigRawToDER(new Uint8Array(length)), {
        name: 'OperationError',
      });
    }
  });
});

/** DER INTEGER `02 || len || bytes` from a hex string */
const derInt = (hex: string) => `02${(hex.length / 2).toString(16).padStart(2, '0')}${hex}`;

/** DER SEQUENCE `30 || len || contents` from hex strings */
const derSeq = (...parts: string[]) => {
  const contents = parts.join('');
  return `30${(contents.length / 2).toString(16).padStart(2, '0')}${contents}`;
};

describe('ecdsaSigDERToRaw()', () => {
  test('left-pads short integers to 48 bytes each', () => {
    const raw = ecdsaSigDERToRaw(fromHex(derSeq(derInt('01'), derInt('0203'))));

    assert.ok(raw);
    assert.equal(toHex(raw), scalar('01', 'left') + scalar('0203', 'left'));
  });

  test('drops the 0x00 that keeps a high-bit integer positive', () => {
    const r = scalar('80');
    const s = scalar('ff');

    const raw = ecdsaSigDERToRaw(fromHex(derSeq(derInt(`00${r}`), derInt(`00${s}`))));

    assert.ok(raw);
    assert.equal(toHex(raw), r + s);
  });

  test('parses an integer of exactly 0x00', () => {
    const raw = ecdsaSigDERToRaw(fromHex(derSeq(derInt('00'), derInt('01'))));

    assert.ok(raw);
    assert.equal(toHex(raw), scalar('') + scalar('01', 'left'));
  });

  test('accepts a superfluous leading 0x00 (BER); verify() enforces canonical DER separately', () => {
    const raw = ecdsaSigDERToRaw(fromHex(derSeq(derInt('0001'), derInt('01'))));

    assert.ok(raw);
    assert.equal(toHex(raw), scalar('01', 'left') + scalar('01', 'left'));
  });

  const valid = derSeq(derInt('01'), derInt('01'));

  const malformed: [string, string][] = [
    ['empty input', ''],
    ['a lone SEQUENCE tag', '30'],
    ['a SET tag instead of SEQUENCE', `31${valid.slice(2)}`],
    ['a long-form SEQUENCE length', `3081${valid.slice(2)}`],
    ['a SEQUENCE length longer than the input', `30${'07'}${valid.slice(4)}`],
    ['a SEQUENCE length shorter than the input', `30${'05'}${valid.slice(4)}`],
    ['bytes after the SEQUENCE', `${valid}00`],
    ['bytes after s inside the SEQUENCE', derSeq(derInt('01'), derInt('01'), '00')],
    ['an empty SEQUENCE', derSeq()],
    ['s missing', derSeq(derInt('01'))],
    ['a non-INTEGER tag for r', derSeq(`03${derInt('01').slice(2)}`, derInt('01'))],
    ['a non-INTEGER tag for s', derSeq(derInt('01'), `04${derInt('01').slice(2)}`)],
    ['a zero-length r', derSeq('0200', derInt('01'))],
    ['a zero-length s', derSeq(derInt('01'), '0200')],
    ['an INTEGER length past the end', derSeq(derInt('01'), '020201')],
    ['a negative r', derSeq(derInt('80'), derInt('01'))],
    ['a negative s', derSeq(derInt('01'), derInt('ff'))],
    ['a 49-byte r without a leading 0x00', derSeq(derInt(`01${scalar('')}`), derInt('01'))],
    ['a 49-byte s without a leading 0x00', derSeq(derInt('01'), derInt(`01${scalar('')}`))],
    ['a 50-byte r with two leading 0x00', derSeq(derInt(`0000${scalar('80')}`), derInt('01'))],
  ];

  for (const [label, hex] of malformed) {
    test(`returns null for ${label}`, () => {
      assert.equal(ecdsaSigDERToRaw(fromHex(hex)), null);
    });
  }
});
