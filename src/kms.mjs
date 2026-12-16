import { signDigest, keccak } from './eip712.mjs';
import { secp256k1 } from '@noble/curves/secp256k1';

/**
 * A signer never exposes its key to the application. The service only ever
 * hands it a 32 byte digest and gets a 65 byte signature back.
 *
 * In production this is backed by a KMS key (AWS KMS with an ECC_SECG_P256K1
 * key, GCP KMS HSM, or an HSM behind a small signing service). The private key
 * never leaves the HSM.
 */
export class KmsSigner {
  constructor({ address, sign }) {
    if (!address || typeof sign !== 'function') throw new Error('KmsSigner needs address and sign()');
    this.address = address.toLowerCase();
    this._sign = sign;
  }
  async signDigest(d) {
    return this._sign(d);
  }
}

/** Development only: a local key from the environment. Never use in production. */
export class LocalDevSigner {
  constructor(privateKey) {
    if (!privateKey) throw new Error('LocalDevSigner needs a private key');
    this.privateKey = privateKey;
    const pub = secp256k1.getPublicKey(Uint8Array.from(Buffer.from(privateKey.replace(/^0x/, ''), 'hex')));
    this.address = ('0x' + keccak(Buffer.from(pub.slice(1))).slice(-40)).toLowerCase();
  }
  async signDigest(d) {
    return signDigest(this.privateKey, d);
  }
}

/** Placeholder that documents the production shape without inventing a dependency. */
export class AwsKmsSigner extends KmsSigner {
  constructor({ keyId, address }) {
    if (!keyId) throw new Error('AwsKmsSigner needs a keyId');
    super({
      address,
      sign: async () => {
        throw new Error(
          'AWS KMS call not wired in this reference build. Inject a sign() that calls kms.sign({ KeyId, Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" }).',
        );
      },
    });
  }
}
