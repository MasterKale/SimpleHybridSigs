import { CompositeCryptoKey } from './compositeCryptoKey.ts';
import type { JsonWebKeyComposite } from './helpers/types.ts';
import { type SubtleCryptoFuture, subtleFuture } from './helpers/webcrypto.ts';

interface CompositeExportKey {
  /**
   * Export a composite public key as `(ML-DSA public key bytes || uncompressed ECDSA P-384 point (0x04 || x || y))`.
   *
   * Other formats and keys are passed through to `crypto.subtle.exportKey()` unchanged.
   */
  (format: 'raw-public', key: CompositeCryptoKey): Promise<ArrayBuffer>;
  /**
   * Export a composite private key as `(ML-DSA seed bytes || ECDSA ECPrivateKey)`
   * (see `ecdsaPrivateKeyRawToECPrivateKey()`.)
   *
   * Other formats and keys are passed through to `crypto.subtle.exportKey()` unchanged.
   */
  (format: 'raw-private', key: CompositeCryptoKey): Promise<ArrayBuffer>;
  /**
   * Export a composite private and/or public key as a JWK with `kty: 'AKP'`, and base64url-encoded
   * `pub` (and `priv` for private keys):
   *
   * - (REQUIRED) `pub`: `(ML-DSA public key bytes || uncompressed ECDSA P-384 point
   * (0x04 || x || y))`
   * - (OPTIONAL) `priv`: `(ML-DSA seed || ECDSA ECPrivateKey)` (see
   * `ecdsaPrivateKeyRawToECPrivateKey()`.)
   *
   * Other formats and keys are passed through to `crypto.subtle.exportKey()` unchanged.
   */
  (format: 'jwk', key: CompositeCryptoKey): Promise<JsonWebKeyComposite>;
}

export const exportKey = (async (format, key) => {
  if (key instanceof CompositeCryptoKey) {
    if (format === 'raw-public') {
      return key.exportRaw('public');
    } else if (format === 'jwk') {
      return key.exportJWK();
    } else if (format === 'raw-private') {
      return key.exportRaw('private');
    }

    throw new DOMException(
      `Unsupported composite key export format "${format}"`,
      'NotSupportedError',
    );
  }

  return subtleFuture.exportKey(format as KeyFormat, key);
}) as CompositeExportKey & SubtleCryptoFuture['exportKey'];
