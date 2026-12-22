import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import { isCompositeAlgorithm } from './helpers/isCompositeAlgorithm.ts';
import type { CompositeAlgorithm, JsonWebKeyComposite } from './helpers/types.ts';
import { type SubtleCryptoFuture, subtleFuture } from './helpers/webcrypto.ts';

interface CompositeImportKey {
  /**
   * Import a composite public key from `(ML-DSA public key bytes || uncompressed ECDSA P-384 point
   * (0x04 || x || y))`.
   *
   * Other formats and algorithms are passed through to `crypto.subtle.importKey()` unchanged.
   */
  (
    format: 'raw-public',
    keyData: BufferSource,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: readonly 'verify'[],
  ): Promise<CompositeCryptoKey>;
  /**
   * Import a composite private key from `(ML-DSA seed || ECDSA ECPrivateKey)` (see
   * `ecdsaPrivateKeyRawToECPrivateKey()`.)
   *
   * Other formats and algorithms are passed through to `crypto.subtle.importKey()` unchanged.
   */
  (
    format: 'raw-private',
    keyData: BufferSource,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: readonly 'sign'[],
  ): Promise<CompositeCryptoKey>;
  /**
   * Import a composite key from a JWK with `kty: 'AKP'`, and base64url-encoded `pub` (and `priv`
   * for private keys):
   *
   * - (REQUIRED) `pub`: `(ML-DSA public key bytes || uncompressed ECDSA P-384 point
   * (0x04 || x || y))`
   * - (OPTIONAL) `priv`: `(ML-DSA seed || ECDSA ECPrivateKey)` (see
   * `ecdsaPrivateKeyRawToECPrivateKey()`.)
   *
   * A JWK with `priv` will import as a private key and require that `pub` be its corresponding
   * public key. Otherwise the JWK's `pub` will be imported as a public key.
   *
   * Other formats and algorithms are passed through to `crypto.subtle.importKey()` unchanged.
   */
  (
    format: 'jwk',
    keyData: JsonWebKeyComposite,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: Iterable<KeyUsage>,
  ): Promise<CompositeCryptoKey>;
}

export const importKey = (async (...args): Promise<CryptoKey> => {
  const [format, keyData, algorithm, extractable, keyUsages] = args;

  // Check `algorithm` for a composite algorithm that we want to handle...
  if (isCompositeAlgorithm(algorithm)) {
    const usages = [...keyUsages];

    if (format === 'raw-public') {
      if (isBufferSource(keyData)) {
        return CompositeCryptoKey.importRawPublic(keyData, algorithm, extractable, usages);
      }

      throw new TypeError('keyData was not BufferSource');
    } else if (format === 'raw-private') {
      if (isBufferSource(keyData)) {
        return CompositeCryptoKey.importRawPrivate(keyData, algorithm, extractable, usages);
      }

      throw new TypeError('keyData was not BufferSource');
    } else if (format === 'jwk') {
      if (!isBufferSource(keyData)) {
        return CompositeCryptoKey.importJWK(
          keyData as JsonWebKeyComposite,
          algorithm,
          extractable,
          keyUsages as Iterable<KeyUsage>,
        );
      }

      throw new TypeError('keyData was not a JWK');
    }

    throw new DOMException(
      `Unsupported composite key import format "${format}"`,
      'NotSupportedError',
    );
  }

  // ...Otherwise pass through the call to the original SubtleCrypto.importKey()
  return (subtleFuture.importKey as (...args: unknown[]) => Promise<CryptoKey>)(...args);
}) as CompositeImportKey & SubtleCryptoFuture['importKey'];

/**
 * Understand if we've got a BufferSource on our hands, to help distinguish bytes from a JWK
 */
function isBufferSource(data: unknown): data is BufferSource {
  return data instanceof ArrayBuffer || ArrayBuffer.isView(data);
}
