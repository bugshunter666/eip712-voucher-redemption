import { keccak_256 } from '@noble/hashes/sha3';
import { secp256k1 } from '@noble/curves/secp256k1';

export const CLAIM_TYPE =
  'Claim(address account,uint256 amount,uint256 nonce,uint256 expiry,bytes32 campaignId)';

const DOMAIN_TYPE =
  'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';

const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));

export function keccak(hexOrBytes) {
  const input = typeof hexOrBytes === 'string' ? bytes(hexOrBytes) : hexOrBytes;
  return hex(keccak_256(input));
}

function pad32(hexValue) {
  return hexValue.replace(/^0x/, '').padStart(64, '0');
}

export function typeHash(type) {
  return keccak(Buffer.from(type, 'utf8'));
}

export function domainSeparator({ chainId, verifyingContract, name = 'ClaimVault', version = '1' }) {
  const encoded =
    pad32(typeHash(DOMAIN_TYPE)) +
    pad32(typeHash('' + name)) +
    pad32(typeHash('' + version)) +
    pad32('0x' + chainId.toString(16)) +
    pad32(verifyingContract.toLowerCase());
  return keccak('0x' + encoded);
}

export function hashClaim(c) {
  const encoded =
    pad32(typeHash(CLAIM_TYPE)) +
    pad32(c.account.toLowerCase()) +
    pad32('0x' + BigInt(c.amount).toString(16)) +
    pad32('0x' + BigInt(c.nonce).toString(16)) +
    pad32('0x' + BigInt(c.expiry).toString(16)) +
    pad32(c.campaignId);
  return keccak('0x' + encoded);
}

export function digest(domain, claim) {
  return keccak('0x1901' + domainSeparator(domain).replace(/^0x/, '') + hashClaim(claim).replace(/^0x/, ''));
}

export function signDigest(privateKey, d) {
  const sig = secp256k1.sign(bytes(d), bytes(privateKey));
  const r = pad32('0x' + sig.r.toString(16));
  const s = pad32('0x' + sig.s.toString(16));
  const v = (sig.recovery + 27).toString(16).padStart(2, '0');
  return '0x' + r + s + v;
}

export function recoverAddress(d, signature) {
  const raw = signature.replace(/^0x/, '');
  const r = BigInt('0x' + raw.slice(0, 64));
  const s = BigInt('0x' + raw.slice(64, 128));
  const v = parseInt(raw.slice(128, 130), 16);
  const sig = new secp256k1.Signature(r, s).addRecoveryBit(v >= 27 ? v - 27 : v);
  const pub = sig.recoverPublicKey(bytes(d));
  return ('0x' + keccak(pub.toRawBytes().slice(1)).slice(-40)).toLowerCase();
}
