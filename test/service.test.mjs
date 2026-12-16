import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VoucherService, VoucherError } from '../src/service.mjs';
import { LocalDevSigner } from '../src/kms.mjs';
import { digest, signDigest } from '../src/eip712.mjs';

const SIGNER_KEY = '0x' + '22'.repeat(32);
const OTHER_KEY = '0x' + '33'.repeat(32);
const VAULT = '0x00000000000000000000000000000000000000aa';
const OTHER_VAULT = '0x00000000000000000000000000000000000000cc';
const PLAYER = '0x00000000000000000000000000000000000000bb';
const CAMPAIGN = '0x' + '11'.repeat(32);

function makeService(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'vouchers-'));
  return new VoucherService({
    domain: { chainId: 8453, verifyingContract: VAULT },
    signer: new LocalDevSigner(SIGNER_KEY),
    perAccountDailyCap: 1000n,
    globalDailyCap: 5000n,
    ttlSeconds: 900,
    auditPath: join(dir, 'audit.jsonl'),
    ...overrides,
  });
}

test('issue then redeem succeeds and writes two audit entries', async () => {
  const svc = makeService();
  const v = await svc.issue({ account: PLAYER, amount: 250n, campaignId: CAMPAIGN });
  const entry = svc.redeem(v);
  assert.equal(entry.type, 'redeemed');
  const check = VoucherService.verifyAudit(svc.auditPath);
  assert.equal(check.ok, true);
  assert.equal(check.entries, 2);
});

test('replay of the same voucher is rejected', async () => {
  const svc = makeService();
  const v = await svc.issue({ account: PLAYER, amount: 10n, campaignId: CAMPAIGN });
  svc.redeem(v);
  assert.throws(() => svc.redeem(v), (e) => e instanceof VoucherError && e.code === 'ALREADY_REDEEMED');
});

test('expired voucher is rejected', async () => {
  const svc = makeService({ ttlSeconds: -1 });
  const v = await svc.issue({ account: PLAYER, amount: 10n, campaignId: CAMPAIGN });
  assert.throws(() => svc.redeem(v), (e) => e.code === 'EXPIRED');
});

test('voucher signed by another key is rejected', async () => {
  const svc = makeService();
  const claim = {
    account: PLAYER,
    amount: '10',
    nonce: '42',
    expiry: Math.floor(Date.now() / 1000) + 600,
    campaignId: CAMPAIGN,
  };
  const d = digest(svc.domain, claim);
  const forged = signDigest(OTHER_KEY, d);
  assert.throws(() => svc.redeem({ claim, signature: forged }), (e) => e.code === 'BAD_SIGNATURE');
});

test('voucher for another chain is rejected', async () => {
  const svc = makeService();
  const claim = {
    account: PLAYER,
    amount: '10',
    nonce: '43',
    expiry: Math.floor(Date.now() / 1000) + 600,
    campaignId: CAMPAIGN,
  };
  const foreignDigest = digest({ chainId: 1, verifyingContract: VAULT }, claim);
  const sig = signDigest(SIGNER_KEY, foreignDigest);
  assert.throws(() => svc.redeem({ claim, signature: sig }), (e) => e.code === 'BAD_SIGNATURE');
});

test('voucher for another contract is rejected', async () => {
  const svc = makeService();
  const claim = {
    account: PLAYER,
    amount: '10',
    nonce: '44',
    expiry: Math.floor(Date.now() / 1000) + 600,
    campaignId: CAMPAIGN,
  };
  const foreignDigest = digest({ chainId: 8453, verifyingContract: OTHER_VAULT }, claim);
  const sig = signDigest(SIGNER_KEY, foreignDigest);
  assert.throws(() => svc.redeem({ claim, signature: sig }), (e) => e.code === 'BAD_SIGNATURE');
});

test('per account daily cap blocks issuance', async () => {
  const svc = makeService({ perAccountDailyCap: 100n });
  await svc.issue({ account: PLAYER, amount: 100n, campaignId: CAMPAIGN });
  await assert.rejects(
    () => svc.issue({ account: PLAYER, amount: 1n, campaignId: CAMPAIGN }),
    (e) => e.code === 'PER_ACCOUNT_CAP',
  );
});

test('global daily cap blocks issuance across accounts', async () => {
  const svc = makeService({ perAccountDailyCap: 1000n, globalDailyCap: 150n });
  await svc.issue({ account: PLAYER, amount: 100n, campaignId: CAMPAIGN });
  await assert.rejects(
    () => svc.issue({ account: '0x00000000000000000000000000000000000000dd', amount: 60n, campaignId: CAMPAIGN }),
    (e) => e.code === 'GLOBAL_CAP',
  );
});

test('tampering with the audit log is detected', async () => {
  const svc = makeService();
  await svc.issue({ account: PLAYER, amount: 5n, campaignId: CAMPAIGN });
  const lines = readFileSync(svc.auditPath, 'utf8').trim().split('\n');
  const first = JSON.parse(lines[0]);
  first.claim.amount = '999999';
  lines[0] = JSON.stringify(first);
  writeFileSync(svc.auditPath, lines.join('\n') + '\n');
  const check = VoucherService.verifyAudit(svc.auditPath);
  assert.equal(check.ok, false);
});
