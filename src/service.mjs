import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { digest as computeDigest, recoverAddress, keccak } from './eip712.mjs';

export class VoucherError extends Error {
  constructor(code, message) {
    super(message || code);
    this.code = code;
  }
}

/**
 * Issues and redeems EIP-712 reward vouchers.
 *
 * Guarantees enforced here and again on chain:
 *  - a nonce can be redeemed once, per campaign
 *  - a voucher expires
 *  - the signature must come from the configured signer
 *  - the voucher is bound to one chain id and one contract address
 *  - per-account daily and global daily budgets
 * Every issue and every redeem is appended to a hash chained audit log.
 */
export class VoucherService {
  constructor({ domain, signer, perAccountDailyCap, globalDailyCap, ttlSeconds = 900, auditPath }) {
    if (!domain || !domain.chainId || !domain.verifyingContract) throw new VoucherError('BAD_DOMAIN');
    if (!signer) throw new VoucherError('NO_SIGNER');
    this.domain = { name: 'ClaimVault', version: '1', ...domain };
    this.signer = signer;
    this.perAccountDailyCap = perAccountDailyCap ?? 0n;
    this.globalDailyCap = globalDailyCap ?? 0n;
    this.ttlSeconds = ttlSeconds;
    this.auditPath = auditPath || null;
    this.nonces = new Map();
    this.issuedToday = new Map();
    this.issuedGlobalToday = 0n;
    this.day = this._today();
    this.lastHash = '0x' + '00'.repeat(32);
  }

  _today() {
    return Math.floor(Date.now() / 1000 / 86400);
  }

  _rollDay() {
    const d = this._today();
    if (d !== this.day) {
      this.day = d;
      this.issuedToday.clear();
      this.issuedGlobalToday = 0n;
    }
  }

  _audit(event) {
    const entry = { ...event, prev: this.lastHash, at: new Date().toISOString() };
    const body = JSON.stringify(entry);
    this.lastHash = keccak(Buffer.from(body, 'utf8'));
    entry.hash = this.lastHash;
    if (this.auditPath) appendFileSync(this.auditPath, JSON.stringify(entry) + '\n');
    return entry;
  }

  async issue({ account, amount, campaignId }) {
    this._rollDay();
    if (!account || !/^0x[0-9a-fA-F]{40}$/.test(account)) throw new VoucherError('BAD_ACCOUNT');
    if (BigInt(amount) <= 0n) throw new VoucherError('BAD_AMOUNT');
    if (!/^0x[0-9a-fA-F]{64}$/.test(campaignId)) throw new VoucherError('BAD_CAMPAIGN');

    const key = account.toLowerCase();
    const already = this.issuedToday.get(key) || 0n;
    if (this.perAccountDailyCap && already + BigInt(amount) > this.perAccountDailyCap) {
      throw new VoucherError('PER_ACCOUNT_CAP');
    }
    if (this.globalDailyCap && this.issuedGlobalToday + BigInt(amount) > this.globalDailyCap) {
      throw new VoucherError('GLOBAL_CAP');
    }

    const nonce = crypto.randomUUID().replace(/-/g, '').slice(0, 15);
    const claim = {
      account,
      amount: BigInt(amount).toString(),
      nonce: BigInt('0x' + nonce).toString(),
      expiry: Math.floor(Date.now() / 1000) + this.ttlSeconds,
      campaignId,
    };
    const d = computeDigest(this.domain, claim);
    const signature = await this.signer.signDigest(d);

    this.issuedToday.set(key, already + BigInt(amount));
    this.issuedGlobalToday += BigInt(amount);
    this._audit({ type: 'issued', claim, digest: d });

    return { claim, signature, digest: d };
  }

  verify(voucher) {
    const { claim, signature } = voucher;
    if (Number(claim.expiry) < Math.floor(Date.now() / 1000)) throw new VoucherError('EXPIRED');
    const nonceKey = claim.campaignId.toLowerCase() + ':' + claim.nonce;
    if (this.nonces.has(nonceKey)) throw new VoucherError('ALREADY_REDEEMED');
    const d = computeDigest(this.domain, claim);
    const signer = recoverAddress(d, signature);
    if (signer !== this.signer.address.toLowerCase()) throw new VoucherError('BAD_SIGNATURE');
    return d;
  }

  redeem(voucher) {
    const d = this.verify(voucher);
    const { claim } = voucher;
    this.nonces.set(claim.campaignId.toLowerCase() + ':' + claim.nonce, {
      at: new Date().toISOString(),
      account: claim.account,
    });
    return this._audit({ type: 'redeemed', claim, digest: d });
  }

  /** Recompute the hash chain over the audit file and compare with the recorded hashes. */
  static verifyAudit(filePath) {
    if (!existsSync(filePath)) return { ok: true, entries: 0 };
    const lines = readFileSync(filePath, 'utf8').trim().split('\n').filter(Boolean);
    let prev = '0x' + '00'.repeat(32);
    for (const line of lines) {
      const entry = JSON.parse(line);
      const claimed = entry.hash;
      const copy = { ...entry };
      delete copy.hash;
      const recomputed = keccak(Buffer.from(JSON.stringify(copy), 'utf8'));
      if (copy.prev !== prev || recomputed !== claimed) return { ok: false, entries: lines.length };
      prev = claimed;
    }
    return { ok: true, entries: lines.length };
  }
}
