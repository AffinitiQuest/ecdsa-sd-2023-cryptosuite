/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc. All rights reserved.
 */

// The ECDSA curves of `ecdsa-sd-2023` and the hash each one selects.
//
// Per the ECDSA-SD cryptosuite table of Data Integrity ECDSA Cryptosuites
// v1.1, the hash for the curve of the issuer's key is used throughout the
// selective disclosure algorithms: the proof and mandatory hashes, the HMAC
// that randomizes blank node identifiers (with a key the length of the digest,
// per RFC 2104) and RDF Dataset Canonicalization. The proof-scoped key pair
// uses the same signature algorithm, so the same curve, as the issuer's key.
//
// `publicKeyLength` is the length of a multikey-encoded (2-byte multicodec
// header + compressed point) public key, which is how a verifier tells the
// curve of a proof from its `proofValue`.
const CURVES = new Map([
  ['P-256', {
    curve: 'P-256',
    hashName: 'SHA-256',
    // `messageDigestAlgorithm` of rdf-canonize
    rdfcHashName: 'sha256',
    hashLength: 32,
    hmacKeyLength: 32,
    signatureLength: 64,
    publicKeyLength: 35
  }],
  ['P-384', {
    curve: 'P-384',
    hashName: 'SHA-384',
    rdfcHashName: 'sha384',
    hashLength: 48,
    hmacKeyLength: 48,
    signatureLength: 96,
    publicKeyLength: 51
  }]
]);

export const supportedCurves = [...CURVES.keys()];

/**
 * Gets the parameters of a supported curve.
 *
 * @param {string} curve - The curve name, e.g., 'P-256' or 'P-384'.
 *
 * @returns {object} The curve parameters.
 */
export function getCurveParameters(curve) {
  const parameters = CURVES.get(curve);
  if(!parameters) {
    throw new Error(
      `Unsupported curve "${curve}"; supported curves are: ` +
      `${supportedCurves.join(', ')}.`);
  }
  return parameters;
}

/**
 * Gets the parameters of the curve of a multikey-encoded public key from its
 * length.
 *
 * @param {Uint8Array} publicKey - The multikey-encoded public key.
 *
 * @returns {object} The curve parameters.
 */
export function getCurveParametersForPublicKey(publicKey) {
  if(publicKey instanceof Uint8Array) {
    for(const parameters of CURVES.values()) {
      if(publicKey.length === parameters.publicKeyLength) {
        return parameters;
      }
    }
  }
  throw new TypeError(
    '"publicKey" must be a Uint8Array of length ' +
    [...CURVES.values()].map(p => p.publicKeyLength).join(' or ') + '.');
}

/**
 * Creates the canonicalization options of a curve: the RDFC-1.0 hash is the
 * curve's hash.
 *
 * @param {object} options - The options to use.
 * @param {object} options.parameters - The curve parameters.
 * @param {Function} options.documentLoader - The JSON-LD document loader.
 *
 * @returns {object} The options.
 */
export function createCanonicalizeOptions({parameters, documentLoader}) {
  return {documentLoader, messageDigestAlgorithm: parameters.rdfcHashName};
}

/**
 * Creates a one-shot hasher interface with the hash of a curve.
 *
 * @param {object} options - The options to use.
 * @param {object} options.parameters - The curve parameters.
 *
 * @returns {object} The hasher interface.
 */
export function createHasher({parameters}) {
  const {hashName} = parameters;
  return {
    async hash(bytes) {
      return new Uint8Array(
        await globalThis.crypto.subtle.digest(hashName, bytes));
    }
  };
}

/**
 * Creates a one-shot HMAC interface with the hash of a curve, from a raw HMAC
 * key the length of the digest, or a new one.
 *
 * @param {object} options - The options to use.
 * @param {object} options.parameters - The curve parameters.
 * @param {Uint8Array} options.key - The key or `null` to generate one.
 *
 * @returns {object} The HMAC interface.
 */
export async function createHmac({parameters, key}) {
  const {hashName, hmacKeyLength} = parameters;
  const crypto = globalThis.crypto;
  if(key === null) {
    key = crypto.getRandomValues(new Uint8Array(hmacKeyLength));
  }
  if(!(key instanceof Uint8Array && key.length === hmacKeyLength)) {
    throw new TypeError(
      `"key" must be null or a Uint8Array of length ${hmacKeyLength}.`);
  }
  const cryptoKey = await crypto.subtle.importKey(
    'raw', key, {name: 'HMAC', hash: {name: hashName}}, true,
    ['sign', 'verify']);
  return {
    async export() {
      return new Uint8Array(await crypto.subtle.exportKey('raw', cryptoKey));
    },
    async sign(bytes) {
      return new Uint8Array(
        await crypto.subtle.sign('HMAC', cryptoKey, bytes));
    }
  };
}
