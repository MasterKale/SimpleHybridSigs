const SimpleHybridSigs = require('simplehybridsigs');

/**
 * End-to-end use of SimpleHybridSigs in a CommonJS file
 */

(async () => {
  // generateKey
  const { privateKey, publicKey } = await SimpleHybridSigs.generateKey('ML-DSA-65-ES384', true, [
    'sign',
    'verify',
  ]);

  // exportKey
  const rawPrivate = await SimpleHybridSigs.exportKey('raw-private', privateKey);
  const rawPublic = await SimpleHybridSigs.exportKey('raw-public', publicKey);
  const jwkPrivate = await SimpleHybridSigs.exportKey('jwk', privateKey);

  // importKey
  const importedPrivate = await SimpleHybridSigs.importKey(
    'raw-private',
    rawPrivate,
    'ML-DSA-65-ES384',
    true,
    ['sign'],
  );

  const importedPublic = await SimpleHybridSigs.importKey(
    'raw-public',
    rawPublic,
    'ML-DSA-65-ES384',
    true,
    ['verify'],
  );

  const _importedJWK = await SimpleHybridSigs.importKey(
    'jwk',
    jwkPrivate,
    'ML-DSA-65-ES384',
    true,
    ['sign'],
  );

  // sign + verify
  const data = new Uint8Array([0, 1, 2, 3, 4, 5]);

  const signature = await SimpleHybridSigs.sign('ML-DSA-65-ES384', importedPrivate, data);
  const verified = await SimpleHybridSigs.verify(
    'ML-DSA-65-ES384',
    importedPublic,
    signature,
    data,
  );

  console.log(verified);
})();
