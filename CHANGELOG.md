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
- See [README.md](./README.md) for more info
