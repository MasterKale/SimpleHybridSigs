# SimpleHybridSigs <!-- omit in toc -->

A helper library that makes it easy to sign data with and verify signatures using the following Post-Quantum/Traditional (PQ/T) composite algorithms:

- **ML-DSA-65-ES384** (COSE alg ID: `-56` (provisonal))
- **ML-DSA-87-ES384** (COSE alg ID: `-57` (provisonal))

> [!Important]
> Library functionality targets behavior defined in [draft-ietf-jose-pq-composite-sigs-07](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html) and the proposed standard [RFC 10073](https://www.rfc-editor.org/info/rfc10073/). The composite algorithm identifiers above are not yet finalized; they will appear in the [IANA COSE Algorithms registry](https://www.iana.org/assignments/cose#algorithms) when they are.

This zero-dependency library aims to offer **drop-in replacements** for signature-related `SubtleCrypto` methods, like `sign()` and `verify()`, to augment these calls with support for the above algorithms. Any non-composite algorithm or key is passed straight to the corresponding `crypto.subtle` method.

SimpleHybridSigs targets runtimes that implement Web APIs, most notably [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto) at `globalThis.crypto.subtle`. The package offers first-class support for Node (both CommonJS and ES Modules,) with best-effort support for other Web API-compatible platforms like Cloudflare Workers, Deno, Bun, etc...

## Table of Contents <!-- omit in toc -->

- [Installation](#installation)
- [API Examples](#api-examples)
  - [`CompositeCryptoKey`](#compositecryptokey)
  - [`generateKey()`](#generatekey)
  - [`exportKey()`](#exportkey)
  - [`importKey()`](#importkey)
  - [`sign()`](#sign)
  - [`verify()`](#verify)
  - [Drop-in replacement for `crypto.subtle` methods](#drop-in-replacement-for-cryptosubtle-methods)
  - [Additional Helpers](#additional-helpers)
- [Why make this library?](#why-make-this-library)
- [Development](#development)
  - [Build](#build)
  - [Tests](#tests)

## Installation

SimpleHybridSigs is available on [NPM](https://www.npmjs.com/package/simplehybridsigs) for projects using **Node 24.18.x and higher** and other NPM-compatible runtimes:

```
npm install simplehybridsigs
```

## API Examples

The following imports are the most common ways to use this library:

```ts
import * as SimpleHybridSigs from "simplehybridsigs";
import { CompositeCryptoKey, type JsonWebKeyComposite } from "simplehybridsigs";
```

### `CompositeCryptoKey`

The `CompositeCryptoKey` class has the same public properties as SubtleCrypto's `CryptoKey` class, but internally it manages the complexity of using PQ/T composite algorithms. Instances of this class are intended to only be used with `SimpleHybridSigs` methods; attempts to pass them into `SubtleCrypto` APIs will fail.

Projects can use `instanceof` to understand if a call to a `SimpleHybridSigs` method returned a `CompositeCryptoKey` or a typical `CryptoKey` instead.

### `generateKey()`

Create a pair of public and private `CompositeCryptoKey` that can be used to generate and verify composite signatures:

```ts
const newCompositeKeyPair = await SimpleHybridSigs.generateKey(
  "ML-DSA-65-ES384",
  true,
  ["sign", "verify"],
);
```

```ts
console.log(newCompositeKeyPair.privateKey instanceof CompositeCryptoKey);
// true
console.log(newCompositeKeyPair.publicKey instanceof CompositeCryptoKey);
// true
```

### `exportKey()`

Composite keys of the appropriate type can be exported to following formats:

- `"raw-private"`: Composite private key as (ML-DSA seed bytes || ECDSA [`ECPrivateKey`](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#name-ecprivatekey-private-keys)) (see `ecdsaPrivateKeyRawToECPrivateKey()` exported from this library)
- `"raw-public"`: Composite public key as (ML-DSA public key || uncompressed ECDSA P-384 point (`0x04 || x || y`))
- `"jwk"`: Composite private and/or public key as a JWK with `kty: 'AKP'`, and base64url-encoded `pub` (and `priv` for private keys) set to base64url-encoding of the relevant values above

```ts
const rawCompositePrivateKey: ArrayBuffer = await SimpleHybridSigs.exportKey(
  "raw-private",
  newCompositeKeyPair.privateKey,
);
```

```ts
const rawCompositePublicKey: ArrayBuffer = await SimpleHybridSigs.exportKey(
  "raw-public",
  newCompositeKeyPair.publicKey,
);
```

```ts
const jwkCompositePrivateKey: JsonWebKeyComposite =
  await SimpleHybridSigs.exportKey("jwk", newCompositeKeyPair.privateKey);
```

### `importKey()`

Similarly, composite keys can be imported from the same structures using the corresponding format:

- `"raw-private"`: ML-DSA seed || ECDSA [`ECPrivateKey`](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#name-ecprivatekey-private-keys) (see `ecdsaPrivateKeyRawToECPrivateKey()`)
- `"raw-public"`: ML-DSA public key || uncompressed ECDSA P-384 point (`0x04 || x || y`)
- `"jwk"`: `kty: 'AKP'` + `pub` and `priv` set to base64url-encoding of the relevant values above

```ts
const compositePrivateKey: CompositeCryptoKey =
  await SimpleHybridSigs.importKey(
    "raw-private",
    new Uint8Array(rawCompositePrivateKey),
    "ML-DSA-65-ES384",
    false,
    ["sign"],
  );
```

```ts
const compositePublicKey: CompositeCryptoKey = await SimpleHybridSigs.importKey(
  "raw-public",
  new Uint8Array(rawCompositePublicKey),
  "ML-DSA-65-ES384",
  true,
  ["verify"],
);
```

```ts
// If "priv" exists in the JWK, this will be a private key. Otherwise it'll be a public key
const compositePrivateKey: CompositeCryptoKey =
  await SimpleHybridSigs.importKey(
    "jwk",
    jwkCompositePrivateKey,
    "ML-DSA-65-ES384",
    true,
    ["sign", "verify"],
  );
```

### `sign()`

Generate a composite signature by passing in a `CompositeCryptoKey` and the data to sign:

```ts
const data = new TextEncoder().encode("SimpleHybridSigs");
const compositeSignature = await SimpleHybridSigs.sign(
  "ML-DSA-65-ES384",
  compositePrivateKey,
  data,
);
```

Composite signatures use the encoding from [draft-ietf-jose-pq-composite-sigs](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html): an ML-DSA signature followed by a DER-encoded ECDSA-Sig-Value, both over the same message representative `M'`. No context parameter is supported for ML-DSA signatures.

### `verify()`

Verify composite signatures as per [draft-ietf-jose-pq-composite-sigs](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html): the ML-DSA signature followed by the DER-encoded [`ECDSA-Sig-Value`](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.2.1). The signature is valid only if both components verify over the message representative M' built from `data`:

```ts
const verified = await SimpleHybridSigs.verify(
  "ML-DSA-65-ES384",
  compositePublicKey,
  compositeSignature,
  data,
);
```

This method will return `false` if either component fails to verify or the signature is malformed, and rejects only for problems with the call itself, such as a key that can't verify or an algorithm that doesn't match the key.

### Drop-in replacement for `crypto.subtle` methods

All of the methods above can replace existing `crypto.subtle` calls without breaking functionality. Calls to `SimpleHybridSigs` methods will be passed through to the corresponding `SubtleCrypto` methods when non-composite algorithms and non-`CompositeCryptoKey` arguments are specified:

```ts
const es384PublicKey = await SimpleHybridSigs.importKey(
  "raw",
  new Uint8Array(/* ... */),
  { name: "ECDSA", namedCurve: "P-384" },
  true,
  ["verify"],
);

console.log(es384PublicKey instanceof CompositeCryptoKey);
// false
console.log(es384PublicKey instanceof CryptoKey);
// true
```

### Additional Helpers

The following methods are also exported from `SimpleHybridSigs` in case they are useful to
projects using this library:

- `base64URLStringToBuffer()`: Decode a Base64URL-encoded `string` to `Uint8Array<ArrayBuffer>`
- `bufferToBase64URLString()`: Encode an `ArrayBuffer` to a Base64URL-encoded `string`
- `isValidBase64URLString()`: Determine if a `string` is a valid Base64URL-encoded string
- `assertRuntimeSupportsMLDSAWithContext()`: Await this and catch the thrown `DOMException` if the
  server runtime does not support ML-DSA contexts when signing and verifying signatures. This is a
  required capability to leverage composite signature algorithms via `SimpleHybridSigs`, so this
  method is called automatically any time `SimpleHybridSigs.sign()` and `SimpleHybridSigs.verify()`
  is called.

## Why make this library?

SimpleHybridSigs was inspired by recent work in the passkey community to migrate Relying Parties away from ECDSA using curve P-256, to using curve P-384 and ideally on to using ML-DSA instead. Some widely-used credential managers, though, may insist on using composite algorithms instead of ML-DSA alone.

Unfortunately the SubtleCrypto Web API is [unlikely to gain native support](https://github.com/WICG/webcrypto-modern-algos/issues/85) for composite signature algorithms any time soon. I therefore decided to write this library to offer my take on how the JavaScript passkeys ecosystem can support composite signature verification using existing SubtleCrypto features.

## Development

Install the following before proceeding:

- [mise](https://mise.jdx.dev)

Install mise-managed project runtimes:

```
mise install
```

Then install project dependencies:

```
npm install
```

### Build

Build CommonJS and ES Module versions of this library with the following command:

```
npm run build
```

Builds will be output to the **dist/** folder.

### Tests

All tests can be run with the following command:

```
npm run test
```

Individual test files can be run thusly:

```
node --test "src/path/to/file.test.ts"
```
