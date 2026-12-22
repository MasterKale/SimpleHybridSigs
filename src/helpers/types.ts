export const CompositeAlgorithmNames = ['ML-DSA-65-ES384', 'ML-DSA-87-ES384'] as const;
export type CompositeAlgorithmName = (typeof CompositeAlgorithmNames)[number];
export type CompositeAlgorithm = CompositeAlgorithmName | { name: CompositeAlgorithmName };

export interface JsonWebKeyComposite extends JsonWebKey {
  kty: 'AKP';
  alg: CompositeAlgorithmName;
  pub: string;
  priv?: string;
}

// https://www.rfc-editor.org/info/rfc10073/#section-4
export const MLDSA_65_PK_LEN = 1952;
export const MLDSA_87_PK_LEN = 2592;

// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
export const MLDSA_65_SIG_LEN = 3309;
export const MLDSA_87_SIG_LEN = 4627;

// https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.2.3
export const P384_PK_LEN = 97; // 0x04 || x (48 bytes) || y (48 bytes)

// Byte length of each P-384 signature scalar (`r` and `s`)
export const P384_SCALAR_LEN = 48;

export const MLDSA_SEED_LEN = 32;
/**
 * DER-encoded information that wraps an ECDSA P-384 private key bytes "d"
 *
 * https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html#section-4.2.2
 */
//
// biome-ignore format: keep the bytes readable
export const SEC1_PREFIX = Uint8Array.of(
  0x30, 0x3e,        // SEQUENCE (length 0x3e = 62)
  0x02, 0x01, 0x01,  // version (INTEGER, value 1)
  0x04, 0x30,        // private key (OCTET STRING, D1...D48 to follow)
);
// biome-ignore format: keep the bytes readable
export const SEC1_SUFFIX = Uint8Array.of(
  0xa0, 0x07,                                // parameters (A0: explicit tag 0)
  0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,  // OID (OBJECT IDENTIFIER, P-384)
);
export const P384_D_LEN = 48;
export const ECPRIVATEKEY_P384_LEN = SEC1_PREFIX.byteLength + P384_D_LEN + SEC1_SUFFIX.byteLength;

/**
 * The DER-encoded prefix of PKCS #8's PrivateKeyInfo that can be prepended to the 64 bytes of
 * ECPrivateKey:
 *
 * PrivateKeyInfo ::= SEQUENCE {
 *   version 0,
 *   AlgorithmIdentifier {
 *     id-ecPublicKey,
 *     secp384r1
 *   },
 *   privateKey OCTET STRING (the 64-byte ECPrivateKey)
 * }
 */
// biome-ignore format: keep the bytes readable
export const PKCS8_P384_PREFIX = Uint8Array.of(
  0x30, 0x57,                                            // SEQUENCE, 87 bytes
  0x02, 0x01, 0x00,                                      // version 0
  0x30, 0x10,                                            // AlgorithmIdentifier
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,  //   id-ecPublicKey
  0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,              //   secp384r1
  0x04, 0x40,                                            // OCTET STRING, 64 bytes
);
