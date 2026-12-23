import { SimpleHybridSigsError } from './errors.ts';
import { assertRuntimeSupportsMLDSAWithContext } from './helpers/assertRuntimeSupportsMLDSAWithContext.ts';
import {
  base64URLStringToBuffer,
  bufferToBase64URLString,
  isValidBase64URLString,
} from './helpers/base64url.ts';
import { buildMPrime } from './helpers/buildMPrime.ts';
import { ecdsaPrivateKeyRawToECPrivateKey } from './helpers/ecdsaPrivateKeyRawToECPrivateKey.ts';
import { ecdsaSigDERToRaw } from './helpers/ecdsaSigDERToRaw.ts';
import { ecdsaSigRawToDER } from './helpers/ecdsaSigRawToDER.ts';
import { isCompositeAlgorithm } from './helpers/isCompositeAlgorithm.ts';
import { normalizeAlgorithm } from './helpers/normalizeAlgorithm.ts';
import {
  type CompositeAlgorithm,
  type CompositeAlgorithmName,
  ECPRIVATEKEY_P384_LEN,
  type JsonWebKeyComposite,
  MLDSA_65_PK_LEN,
  MLDSA_65_SIG_LEN,
  MLDSA_87_PK_LEN,
  MLDSA_87_SIG_LEN,
  MLDSA_SEED_LEN,
  P384_D_LEN,
  P384_PK_LEN,
  PKCS8_P384_PREFIX,
  SEC1_PREFIX,
  SEC1_SUFFIX,
} from './helpers/types.ts';
import { areEqual, concat } from './helpers/uint8array.ts';
import { type MlDsaAlgorithmName, subtleFuture } from './helpers/webcrypto.ts';

export type CompositeCryptoKeyPair = {
  privateKey: CompositeCryptoKey;
  publicKey: CompositeCryptoKey;
};

export class CompositeCryptoKey {
  // Public elements
  readonly algorithm: { name: CompositeAlgorithmName };
  readonly extractable: boolean;
  readonly type: KeyType;
  readonly usages: KeyUsage[];
  // Private elements
  #mldsaKey: CryptoKey;
  #ecdsaKey: CryptoKey;

  private constructor(
    algorithm: { name: CompositeAlgorithmName },
    extractable: boolean,
    type: KeyType,
    usages: KeyUsage[],
    mldsaKey: CryptoKey,
    ecdsaKey: CryptoKey,
  ) {
    // Reject "secret" key types
    if (type === 'secret') {
      throw new SimpleHybridSigsError({ message: 'Invalid composite key type "secret"' });
    }

    if (['ML-DSA-65-ES384', 'ML-DSA-87-ES384'].indexOf(algorithm.name) < 0) {
      throw new SimpleHybridSigsError({
        message: `Unsupported composite key algorithm ${algorithm.name}`,
      });
    }

    // Assign properties, making non-primitive values immutable
    this.algorithm = Object.freeze({ ...algorithm });
    this.extractable = extractable;
    this.type = type;
    this.usages = Object.freeze([...usages]) as KeyUsage[];
    this.#mldsaKey = mldsaKey;
    this.#ecdsaKey = ecdsaKey;

    /**
     * Prevent an instance of this from being passed into structuredClone(), postMessage(), for now
     * as those'll strip out the private #mldsaKey and #ecdsaKey and make the instance useless. We
     * can support cloning later, and then use this guard to communicate the proper way to clone.
     */
    Object.defineProperty(this, '__noclone', {
      value: Symbol('CompositeCryptoKey cannot be cloned'),
      enumerable: true,
    });

    // Now make every property immutable
    Object.freeze(this);
  }

  /**
   * Import a composite public key from a raw format (`"raw-public"`)
   */
  static async importRawPublic(
    keyData: BufferSource,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: KeyUsage[],
  ): Promise<CompositeCryptoKey> {
    if (keyUsages.some((usage) => usage !== 'verify')) {
      throw new DOMException('keyUsages contained values other than "verify"', 'SyntaxError');
    }

    const alg = { name: normalizeAlgorithm(algorithm) as CompositeAlgorithmName };

    let mlDSALen = 0;
    if (alg.name === 'ML-DSA-65-ES384') {
      mlDSALen = MLDSA_65_PK_LEN;
    } else if (alg.name === 'ML-DSA-87-ES384') {
      mlDSALen = MLDSA_87_PK_LEN;
    } else {
      throw new SimpleHybridSigsError({ message: 'algorithm was an unexpected value' });
    }

    const keyBytes = toBytes(keyData);
    const totalLength = mlDSALen + P384_PK_LEN;
    if (keyBytes.byteLength !== totalLength) {
      throw new DOMException(
        `Composite key length ${keyBytes.byteLength} was not expected ${totalLength}`,
        'DataError',
      );
    }

    const [mldsaKey, ecdsaKey] = await Promise.all([
      subtleFuture.importKey(
        'raw-public',
        keyBytes.subarray(0, mlDSALen),
        alg.name === 'ML-DSA-65-ES384' ? 'ML-DSA-65' : 'ML-DSA-87',
        extractable,
        keyUsages,
      ),
      subtleFuture.importKey(
        'raw',
        keyBytes.subarray(mlDSALen),
        { name: 'ECDSA', namedCurve: 'P-384' },
        extractable,
        keyUsages,
      ),
    ]);

    return new CompositeCryptoKey(
      alg,
      extractable,
      'public',
      keyUsages,
      mldsaKey,
      ecdsaKey,
    ) satisfies CryptoKey;
  }

  /**
   * Import a composite private key from a raw format (`"raw-private"`)
   */
  static async importRawPrivate(
    keyData: BufferSource,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: KeyUsage[],
  ): Promise<CompositeCryptoKey> {
    if (keyUsages.some((usage) => usage !== 'sign')) {
      throw new DOMException('keyUsages contained values other than "sign"', 'SyntaxError');
    }

    const keyBytes = toBytes(keyData);
    const totalLength = MLDSA_SEED_LEN + ECPRIVATEKEY_P384_LEN;
    if (keyBytes.byteLength !== totalLength) {
      throw new DOMException(
        `Composite key length ${keyBytes.byteLength} was not expected ${totalLength}`,
        'DataError',
      );
    }

    const alg = { name: normalizeAlgorithm(algorithm) as CompositeAlgorithmName };

    const mldsaSeed = keyBytes.subarray(0, MLDSA_SEED_LEN);
    const ecdsaSEC1PrivateKey = keyBytes.subarray(MLDSA_SEED_LEN);

    // Make sure the constant bytes wrapping the "d" parameter are expected values
    const privateKeyPrefix = ecdsaSEC1PrivateKey.subarray(0, SEC1_PREFIX.byteLength);
    const privateKeySuffix = ecdsaSEC1PrivateKey.subarray(SEC1_PREFIX.byteLength + P384_D_LEN);
    if (!areEqual(SEC1_PREFIX, privateKeyPrefix) || !areEqual(SEC1_SUFFIX, privateKeySuffix)) {
      throw new DOMException('ECDSA private key was not in expected format', 'DataError');
    }

    const [mldsaKey, ecdsaKey] = await Promise.all([
      subtleFuture.importKey(
        'raw-seed',
        mldsaSeed,
        alg.name === 'ML-DSA-65-ES384' ? 'ML-DSA-65' : 'ML-DSA-87',
        extractable,
        keyUsages,
      ),
      subtleFuture.importKey(
        'pkcs8',
        concat([PKCS8_P384_PREFIX, ecdsaSEC1PrivateKey]),
        { name: 'ECDSA', namedCurve: 'P-384' },
        extractable,
        keyUsages,
      ),
    ]);

    return new CompositeCryptoKey(
      alg,
      extractable,
      'private',
      keyUsages,
      mldsaKey,
      ecdsaKey,
    ) satisfies CryptoKey;
  }

  /**
   * Import a composite private key or public key from a JWK format (`"jwk"`)
   */
  static async importJWK(
    keyData: JsonWebKeyComposite,
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: Iterable<KeyUsage>,
  ): Promise<CompositeCryptoKey> {
    const { kty, alg, pub, priv, ext, use, key_ops } = keyData;

    const _usages = [...keyUsages];

    if (priv !== undefined && _usages.some((usage) => usage !== 'sign')) {
      throw new DOMException(
        'priv was defined and keyUsages contained values other than "sign"',
        'SyntaxError',
      );
    }

    if (priv === undefined && _usages.some((usage) => usage !== 'verify')) {
      throw new DOMException(
        'priv was missing and keyUsages contained values other than "verify"',
        'SyntaxError',
      );
    }

    if (kty !== 'AKP') {
      throw new DOMException('kty was not "AKP"', 'DataError');
    }

    if (alg !== normalizeAlgorithm(algorithm)) {
      throw new DOMException('alg did not match algorithm', 'DataError');
    }

    if (_usages.length > 0 && use !== undefined && use !== 'sig') {
      throw new DOMException('keyUsages was defined and use was not "sig"', 'DataError');
    }

    if (key_ops !== undefined) {
      const isValid =
        Array.isArray(key_ops) &&
        key_ops.every((op) => typeof op === 'string') &&
        new Set(key_ops).size === key_ops.length;

      if (!isValid || !_usages.every((usage) => key_ops.includes(usage))) {
        throw new DOMException(
          'key_ops was defined but did not contain all items in keyUsages',
          'DataError',
        );
      }
    }

    if (ext === false && extractable === true) {
      throw new DOMException('ext was defined and did not match extractable', 'DataError');
    }

    /**
     * Make sure `pub` is well-formed
     */
    if (!isValidBase64URLString(pub)) {
      throw new DOMException('pub was not a valid base64url string', 'DataError');
    }

    let pubKeyBytes: Uint8Array<ArrayBuffer>;
    try {
      pubKeyBytes = base64URLStringToBuffer(pub);
    } catch (_err) {
      throw new DOMException('could not decode pub to bytes', 'DataError');
    }

    let mlDSALen = 0;
    if (alg === 'ML-DSA-65-ES384') {
      mlDSALen = MLDSA_65_PK_LEN;
    } else if (alg === 'ML-DSA-87-ES384') {
      mlDSALen = MLDSA_87_PK_LEN;
    } else {
      throw new SimpleHybridSigsError({ message: 'algorithm was an unexpected value' });
    }

    const totalLength = mlDSALen + P384_PK_LEN;
    if (pubKeyBytes.byteLength !== totalLength) {
      throw new DOMException(
        `pub key bytes length ${pubKeyBytes.byteLength} was not expected length ${totalLength}`,
        'DataError',
      );
    }

    // The existence of `priv` will turn this into a private key import
    if (priv !== undefined) {
      if (!isValidBase64URLString(priv)) {
        throw new DOMException('priv was not a valid base64url string', 'DataError');
      }

      /**
       * Attempt an import > export of the "priv" parameter to make sure it's otherwise valid.
       * `extractable` and `_usages` are intentionally overwritten here because this is NOT
       * intended to be the key that's ultimately returned, assuming everything else is fine. This
       * import is solely to check that "pub" and "priv" belong to each other.
       */
      let _privKey: CompositeCryptoKey;
      const privKeyBytes = base64URLStringToBuffer(priv);
      try {
        _privKey = await CompositeCryptoKey.importRawPrivate(privKeyBytes, algorithm, true, [
          'sign',
        ]);
      } catch (_err) {
        throw new DOMException(`priv was not valid`, 'DataError');
      }

      const _privKeyJWK = await _privKey.exportJWK();
      if (!areEqual(base64URLStringToBuffer(_privKeyJWK.pub), base64URLStringToBuffer(pub))) {
        throw new DOMException('pub did not belong to priv', 'DataError');
      }

      // Now return a proper import of the private key
      return CompositeCryptoKey.importRawPrivate(privKeyBytes, algorithm, extractable, _usages);
    }

    return CompositeCryptoKey.importRawPublic(pubKeyBytes, algorithm, extractable, _usages);
  }

  /**
   * Export a composite private key or public key to a raw format
   */
  async exportRaw(type: KeyType = this.type): Promise<ArrayBuffer> {
    if (type === 'public') {
      if (this.#mldsaKey.type !== 'public' || this.#ecdsaKey.type !== 'public') {
        throw new DOMException(
          'Cannot export composite private key as a public key',
          'InvalidAccessError',
        );
      }

      const [mldsaRaw, ecdsaRaw] = await Promise.all([
        subtleFuture.exportKey('raw-public', this.#mldsaKey),
        subtleFuture.exportKey('raw', this.#ecdsaKey),
      ]);

      const toReturn = new Uint8Array(mldsaRaw.byteLength + ecdsaRaw.byteLength);
      toReturn.set(new Uint8Array(mldsaRaw), 0);
      toReturn.set(new Uint8Array(ecdsaRaw), mldsaRaw.byteLength);

      return toReturn.buffer;
    }

    if (type === 'private') {
      if (this.#mldsaKey.type !== 'private' || this.#ecdsaKey.type !== 'private') {
        throw new DOMException(
          'Cannot export composite public key as a private key',
          'InvalidAccessError',
        );
      }

      const [mldsaSeed, ecdsaJWK] = await Promise.all([
        subtleFuture.exportKey('raw-seed', this.#mldsaKey),
        subtleFuture.exportKey('jwk', this.#ecdsaKey),
      ]);

      if (ecdsaJWK.d === undefined) {
        throw new SimpleHybridSigsError({
          message: 'ECDSA private key JWK was unexpectedly missing "d"',
        });
      }

      const ecPrivateKey = concat([SEC1_PREFIX, base64URLStringToBuffer(ecdsaJWK.d), SEC1_SUFFIX]);

      return concat([new Uint8Array(mldsaSeed), ecPrivateKey]).buffer;
    }

    throw new SimpleHybridSigsError({ message: `Unexpected composite key type ${type}` });
  }

  async exportJWK(): Promise<JsonWebKeyComposite> {
    const [mldsaJWK, ecdsaJWK] = await Promise.all([
      subtleFuture.exportKey('jwk', this.#mldsaKey),
      subtleFuture.exportKey('jwk', this.#ecdsaKey),
    ]);

    if (ecdsaJWK.x === undefined || ecdsaJWK.y === undefined) {
      throw new SimpleHybridSigsError({
        message: 'ECDSA private key JWK was unexpectedly missing "x" or "y"',
      });
    }

    const pubBytes = concat([
      // ML-DSA public key
      base64URLStringToBuffer(mldsaJWK.pub),
      // ECDSA public key in uncompressed format
      concat([
        Uint8Array.of(0x04),
        base64URLStringToBuffer(ecdsaJWK.x),
        base64URLStringToBuffer(ecdsaJWK.y),
      ]),
    ]);
    const pub = bufferToBase64URLString(pubBytes.buffer);

    const toReturn: JsonWebKeyComposite = {
      kty: 'AKP',
      alg: this.algorithm.name,
      pub,
      ext: this.extractable,
      key_ops: [...this.usages], // Create a new array
    };

    // Add `priv` to the JWK if we're exporting a private key
    if (this.#mldsaKey.type === 'private' && this.#ecdsaKey.type === 'private') {
      if (mldsaJWK.priv === undefined) {
        throw new SimpleHybridSigsError({
          message: 'ML-DSA private key JWK was unexpectedly missing "priv"',
        });
      }

      if (ecdsaJWK.d === undefined) {
        throw new SimpleHybridSigsError({
          message: 'ECDSA private key JWK was unexpectedly missing "d"',
        });
      }

      const privBytes = concat([
        base64URLStringToBuffer(mldsaJWK.priv),
        ecdsaPrivateKeyRawToECPrivateKey(base64URLStringToBuffer(ecdsaJWK.d).buffer),
      ]);
      toReturn.priv = bufferToBase64URLString(privBytes.buffer);
    }

    return toReturn;
  }

  /**
   * Sign over the provided data with the two halves of this composite key. `algorithm` must be a
   * match for the key
   *
   * @throws an `InvalidAccessError` DOMException if the key isn't a private key, or there's an
   * algorithm mismatch
   */
  async sign(algorithm: CompositeAlgorithm, data: BufferSource): Promise<ArrayBuffer> {
    if (this.type !== 'private' || this.usages.indexOf('sign') < 0) {
      throw new DOMException(
        'Composite key cannot be used for signature generation',
        'InvalidAccessError',
      );
    }

    if (!isCompositeAlgorithm(algorithm)) {
      throw new DOMException(`Unsupported composite signature algorithm`, 'InvalidAccessError');
    }

    const algName = normalizeAlgorithm(algorithm);

    // Like crypto.subtle.sign(), refuse to use a key with an algorithm other than its own
    if (algName !== this.algorithm.name) {
      throw new DOMException(
        `Algorithm "${algName}" does not match key algorithm "${this.algorithm.name}"`,
        'InvalidAccessError',
      );
    }

    let mldsaAlgName: 'ML-DSA-65' | 'ML-DSA-87' = 'ML-DSA-65';
    if (algName === 'ML-DSA-87-ES384') {
      mldsaAlgName = 'ML-DSA-87';
    }

    await assertRuntimeSupportsMLDSAWithContext();

    const { mPrime, label } = await buildMPrime(mldsaAlgName, data);

    const [mldsaSigned, ecdsaSigned] = await Promise.all([
      subtleFuture.sign({ name: mldsaAlgName, context: label }, this.#mldsaKey, mPrime),
      subtleFuture.sign({ name: 'ECDSA', hash: 'SHA-384' }, this.#ecdsaKey, mPrime),
    ]);

    const ecdsaSignedDER = ecdsaSigRawToDER(new Uint8Array(ecdsaSigned));

    return concat([new Uint8Array(mldsaSigned), ecdsaSignedDER]).buffer;
  }

  /**
   * Verify a signature with this composite key. `algorithm` must be a match for the key
   */
  async verify(
    algorithm: CompositeAlgorithm,
    signature: BufferSource,
    data: BufferSource,
  ): Promise<boolean> {
    if (this.type !== 'public' || this.usages.indexOf('verify') < 0) {
      throw new DOMException(
        'Composite key cannot be used for signature verification',
        'InvalidAccessError',
      );
    }

    if (!isCompositeAlgorithm(algorithm)) {
      throw new DOMException(`Unsupported composite verification algorithm`, 'InvalidAccessError');
    }

    const algName = normalizeAlgorithm(algorithm);

    // Like crypto.subtle.verify(), refuse to use a key with an algorithm other than its own
    if (algName !== this.algorithm.name) {
      throw new DOMException(
        `Algorithm "${algName}" does not match key algorithm "${this.algorithm.name}"`,
        'InvalidAccessError',
      );
    }

    let mldsaAlgName: 'ML-DSA-65' | 'ML-DSA-87' = 'ML-DSA-65';
    let mldsaSigLength = MLDSA_65_SIG_LEN;
    if (algName === 'ML-DSA-87-ES384') {
      mldsaAlgName = 'ML-DSA-87';
      mldsaSigLength = MLDSA_87_SIG_LEN;
    }

    /**
     * Malformed signature bytes make the signature invalid, not the call. Return `false` rather
     * than throwing, the same as `crypto.subtle.verify()` does.
     */

    // The ML-DSA component is fixed-length, so there must be at least that many bytes
    const signatureBytes = toBytes(signature);
    if (signatureBytes.byteLength <= mldsaSigLength) {
      return false;
    }

    const mldsaSig = signatureBytes.subarray(0, mldsaSigLength);
    // Whatever follows is the DER-encoded ECDSA signature, which WebCrypto needs as raw `r || s`
    const ecdsaSigDER = signatureBytes.subarray(mldsaSigLength);
    const ecdsaSigRaw = ecdsaSigDERToRaw(ecdsaSigDER);
    if (!ecdsaSigRaw) {
      return false;
    }

    /**
     * DER allows exactly one encoding of each value, but the parser above also accepts some BER
     * encodings (e.g. an INTEGER with a superfluous leading 0x00). Re-encode and compare so that
     * only the canonical encoding verifies, otherwise anyone could pad a valid signature into a
     * different byte string that also verifies (signature malleability).
     */
    if (!areEqual(ecdsaSigRawToDER(ecdsaSigRaw), ecdsaSigDER)) {
      return false;
    }

    await assertRuntimeSupportsMLDSAWithContext();

    const { mPrime, label } = await buildMPrime(mldsaAlgName, data);

    const [mldsaVerified, ecdsaVerified] = await Promise.all([
      subtleFuture.verify({ name: mldsaAlgName, context: label }, this.#mldsaKey, mldsaSig, mPrime),
      subtleFuture.verify({ name: 'ECDSA', hash: 'SHA-384' }, this.#ecdsaKey, ecdsaSigRaw, mPrime),
    ]);

    return mldsaVerified && ecdsaVerified;
  }

  /**
   * Generate a new composite key pair by generating an ML-DSA key pair and a P-384 ECDSA key pair
   * with WebCrypto, then pairing up the public halves and the private halves.
   *
   * Both component key pairs are generated with the caller's `extractable` and `keyUsages`, so the
   * composite keys' usages and extractability mirror the components'.
   *
   * @throws a `SyntaxError` DOMException when `keyUsages` contains anything other than `'sign'` or
   * `'verify'`, or doesn't contain `'sign'` (the private key would have no usages)
   */
  static async generateKey(
    algorithm: CompositeAlgorithm,
    extractable: boolean,
    keyUsages: KeyUsage[],
  ): Promise<CompositeCryptoKeyPair> {
    if (keyUsages.some((usage) => ['sign', 'verify'].indexOf(usage) < 0)) {
      throw new DOMException(
        'keyUsages contained values other than "sign" or "verify"',
        'SyntaxError',
      );
    }

    if (keyUsages.indexOf('sign') < 0) {
      throw new DOMException('keyUsages must contain at least "sign"', 'SyntaxError');
    }

    const alg = { name: normalizeAlgorithm(algorithm) as CompositeAlgorithmName };

    let mldsaAlgName: MlDsaAlgorithmName;
    if (alg.name === 'ML-DSA-65-ES384') {
      mldsaAlgName = 'ML-DSA-65';
    } else if (alg.name === 'ML-DSA-87-ES384') {
      mldsaAlgName = 'ML-DSA-87';
    } else {
      throw new SimpleHybridSigsError({ message: 'algorithm was an unexpected value' });
    }

    const [mldsaKeyPair, ecdsaKeyPair] = await Promise.all([
      subtleFuture.generateKey(mldsaAlgName, extractable, keyUsages),
      subtleFuture.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, extractable, keyUsages),
    ]);

    const compositePrivateKey = new CompositeCryptoKey(
      alg,
      extractable,
      'private',
      mldsaKeyPair.privateKey.usages,
      mldsaKeyPair.privateKey,
      ecdsaKeyPair.privateKey,
    );

    const compositePublicKey = new CompositeCryptoKey(
      alg,
      true, // 8.4.3 Generate Key: Set the [[extractable]] internal slot of publicKey to true.
      'public',
      mldsaKeyPair.publicKey.usages,
      mldsaKeyPair.publicKey,
      ecdsaKeyPair.publicKey,
    );

    return {
      privateKey: compositePrivateKey,
      publicKey: compositePublicKey,
    };
  }
}

function toBytes(data: BufferSource): Uint8Array<ArrayBuffer> {
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
  }

  return new Uint8Array(data).slice();
}
