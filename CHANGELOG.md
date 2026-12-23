# CHANGELOG

## v1.0.0 - Initial Release

- The following methods support generating signatures, verifying signatures, and generating and managing cryptographic key pairs using `"ML-DSA-65-ES384"` and `"ML-DSA-87-ES384"` PQ/T composite algorithms:
  - `sign()`
  - `verify()`
  - `generateKey()`
  - `importKey()`
  - `exportKey()`
- The `CompositeCryptoKey` class has the same public properties as SubtleCrypto's `CryptoKey` class, but internally it manages the complexity of using PQ/T composite algorithms. Instances of this class are intended to only be used with `SimpleHybridSigs` methods; attempts to pass them into `SubtleCrypto` APIs will fail.
- The methods above are drop-in replacements for `SubtleCrypto` methods of the same name. When non-composite algorithms and non-`CompositeCryptoKey` values are provided, the arguments will be passed through to and return the output from the corresponding `SubtleCrypto` method. Errors raised by `SimpleHybridSigs` methods also mirror those of their matched `SubtleCrypto` methods to make use of SimpleHyridSigs as simple as possible.
- The following methods are also exported from `SimpleHybridSigs` in case they are useful to
  projects using this library:
  - `base64URLStringToBuffer()`: Decode a Base64URL-encoded `string` to `Uint8Array<ArrayBuffer>`
  - `bufferToBase64URLString()`: Encode an `ArrayBuffer` to a Base64URL-encoded `string`
  - `isValidBase64URLString()`: Determine if a `string` is a valid Base64URL-encoded string
  - `assertRuntimeSupportsMLDSAWithContext()`: Await this and catch the thrown `DOMException` if the server runtime does not support ML-DSA contexts when signing and verifying signatures. This is a required capability to leverage composite signature algorithms via `SimpleHybridSigs`, so this method is called automatically any time `SimpleHybridSigs.sign()` and `SimpleHybridSigs.verify()` is called.
- See [README.md](./README.md) for more info
