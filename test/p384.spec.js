/*!
 * Copyright (c) 2026 Digital Bazaar, Inc. All rights reserved.
 */
import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey';
import * as ecdsaSd2023Cryptosuite from '../lib/index.js';
import {
  alumniCredential,
  dlCredentialNoIds,
  ecdsaMultikeyKeyPair
} from './mock-data.js';
import {
  parseBaseProofValue,
  parseDisclosureProofValue
} from '../lib/proofValue.js';
import {DataIntegrityProof} from '@digitalbazaar/data-integrity';
import {expect} from 'chai';
import jsigs from 'jsonld-signatures';
import {klona} from 'klona';
import {loader} from './documentLoader.js';

const {
  createConfirmCryptosuite,
  createDiscloseCryptosuite,
  createSignCryptosuite,
  createVerifyCryptosuite
} = ecdsaSd2023Cryptosuite;

const {purposes: {AssertionProofPurpose}} = jsigs;

// a P-384 issuer key, controlled by a did:key, added to the shared loader
async function _createP384KeyPair() {
  const keyPair = await EcdsaMultikey.generate({curve: 'P-384'});
  const controller = `did:key:${keyPair.publicKeyMultibase}`;
  keyPair.controller = controller;
  keyPair.id = `${controller}#${keyPair.publicKeyMultibase}`;
  const publicKey = await keyPair.export(
    {publicKey: true, includeContext: true});
  loader.addStatic(publicKey.id, publicKey);
  loader.addStatic(controller, {
    '@context': [
      'https://www.w3.org/ns/did/v1',
      'https://w3id.org/security/multikey/v1'
    ],
    id: controller,
    assertionMethod: [publicKey]
  });
  return keyPair;
}

async function _sign({document, signer, mandatoryPointers, documentLoader}) {
  return jsigs.sign(klona(document), {
    suite: new DataIntegrityProof({
      signer,
      date: '2023-03-01T21:29:24Z',
      cryptosuite: createSignCryptosuite({mandatoryPointers})
    }),
    purpose: new AssertionProofPurpose(),
    documentLoader
  });
}

async function _derive({document, selectivePointers, documentLoader}) {
  return jsigs.derive(document, {
    suite: new DataIntegrityProof({
      cryptosuite: createDiscloseCryptosuite({selectivePointers})
    }),
    purpose: new AssertionProofPurpose(),
    documentLoader
  });
}

async function _verify({document, cryptosuite, documentLoader}) {
  return jsigs.verify(document, {
    suite: new DataIntegrityProof({cryptosuite}),
    purpose: new AssertionProofPurpose(),
    documentLoader
  });
}

describe('P-384', () => {
  let keyPair;
  let documentLoader;
  before(async () => {
    keyPair = await _createP384KeyPair();
    documentLoader = loader.build();
  });

  describe('sign()', () => {
    it('should create a base proof with P-384 / SHA-384 sizes', async () => {
      const signed = await _sign({
        document: alumniCredential,
        signer: keyPair.signer(),
        mandatoryPointers: ['/issuer'],
        documentLoader
      });
      const {
        baseSignature, publicKey, hmacKey, signatures
      } = parseBaseProofValue({proof: signed.proof});
      // ES384 signature, multikey P-384 public key, 48-byte HMAC-SHA-384 key
      baseSignature.length.should.equal(96);
      publicKey.length.should.equal(51);
      // multicodec header of a P-384 public key (0x1201)
      [...publicKey.subarray(0, 2)].should.eql([0x81, 0x24]);
      hmacKey.length.should.equal(48);
      signatures.length.should.be.greaterThan(0);
      signatures.every(s => s.length === 96).should.equal(true);
    });

    it('should still create P-256 base proofs with a P-256 key', async () => {
      const p256KeyPair = await EcdsaMultikey.from({...ecdsaMultikeyKeyPair});
      const signed = await _sign({
        document: alumniCredential,
        signer: p256KeyPair.signer(),
        mandatoryPointers: ['/issuer'],
        documentLoader
      });
      const {
        baseSignature, publicKey, hmacKey, signatures
      } = parseBaseProofValue({proof: signed.proof});
      baseSignature.length.should.equal(64);
      publicKey.length.should.equal(35);
      hmacKey.length.should.equal(32);
      signatures.every(s => s.length === 64).should.equal(true);
    });
  });

  describe('confirm, derive and verify', () => {
    let signedAlumni;
    let signedDl;
    before(async () => {
      signedAlumni = await _sign({
        document: alumniCredential,
        signer: keyPair.signer(),
        mandatoryPointers: ['/issuer'],
        documentLoader
      });
      signedDl = await _sign({
        document: dlCredentialNoIds,
        signer: keyPair.signer(),
        mandatoryPointers: ['/issuer'],
        documentLoader
      });
    });

    it('should confirm a P-384 base proof', async () => {
      const result = await _verify({
        document: signedAlumni,
        cryptosuite: createConfirmCryptosuite(),
        documentLoader
      });
      expect(result.error).to.not.exist;
      result.verified.should.equal(true);
    });

    it('should derive and verify a P-384 disclosure proof', async () => {
      const derived = await _derive({
        document: signedAlumni,
        selectivePointers: ['/credentialSubject/id'],
        documentLoader
      });
      const {
        baseSignature, publicKey, labelMap
      } = parseDisclosureProofValue({proof: derived.proof});
      baseSignature.length.should.equal(96);
      publicKey.length.should.equal(51);

      const result = await _verify({
        document: derived,
        cryptosuite: createVerifyCryptosuite(),
        documentLoader
      });
      expect(result.error).to.not.exist;
      result.verified.should.equal(true);
      // a blank node free document has no HMAC labels to reveal
      labelMap.should.be.an.instanceof(Map);
    });

    it('should use 48-byte HMAC-SHA-384 blank node labels', async () => {
      const derived = await _derive({
        document: signedDl,
        selectivePointers: ['/credentialSubject/driverLicense/dateOfBirth'],
        documentLoader
      });
      const {labelMap} = parseDisclosureProofValue({proof: derived.proof});
      labelMap.size.should.be.greaterThan(0);
      for(const label of labelMap.values()) {
        Buffer.from(label.slice(1), 'base64url').length.should.equal(48);
      }

      const result = await _verify({
        document: derived,
        cryptosuite: createVerifyCryptosuite(),
        documentLoader
      });
      expect(result.error).to.not.exist;
      result.verified.should.equal(true);
    });

    it('should not verify a tampered P-384 disclosure', async () => {
      const derived = await _derive({
        document: signedAlumni,
        selectivePointers: ['/credentialSubject/id'],
        documentLoader
      });
      derived.credentialSubject.id = 'urn:uuid:tampered';
      const result = await _verify({
        document: derived,
        cryptosuite: createVerifyCryptosuite(),
        documentLoader
      });
      result.verified.should.equal(false);
    });
  });

  it('should refuse to sign when the signer is not on its stated curve',
    async () => {
      // a P-256 key presented as P-384: its 64-byte signature does not fit
      // the P-384 base proof
      const p256KeyPair = await EcdsaMultikey.from({...ecdsaMultikeyKeyPair});
      const p256Signer = p256KeyPair.signer();
      const signer = {
        id: p256Signer.id,
        algorithm: 'P-384',
        sign: p256Signer.sign
      };
      let error;
      try {
        await _sign({
          document: alumniCredential,
          signer,
          mandatoryPointers: ['/issuer'],
          documentLoader
        });
      } catch(e) {
        error = e;
      }
      expect(error).to.exist;
      error.message.should.match(/"baseSignature" must be .* length 96/);
    });

  it('should reject a P-384 proof whose verification method is a P-256 key',
    async () => {
      const signed = await _sign({
        document: alumniCredential,
        signer: keyPair.signer(),
        mandatoryPointers: ['/issuer'],
        documentLoader
      });
      signed.proof.verificationMethod = ecdsaMultikeyKeyPair.id;
      const result = await _verify({
        document: signed,
        cryptosuite: createConfirmCryptosuite(),
        documentLoader
      });
      result.verified.should.equal(false);
      String(result.error?.errors?.[0] ?? result.error)
        .should.match(/does not match the verification method's curve/);
    });
});
