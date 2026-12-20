# claim-voucher

[![ci](https://github.com/bugshunter666/eip712-voucher-redemption/actions/workflows/ci.yml/badge.svg)](https://github.com/bugshunter666/eip712-voucher-redemption/actions/workflows/ci.yml)

Signed reward vouchers for an off-chain game economy, with replay protection.

A player earns tokens in the game, then claims them on chain. The claim endpoint used to trust
whatever the client sent, which is how reward pools get drained. This repository is the fix:
the backend issues an EIP-712 voucher that is bound to one account, one amount, one nonce, an
expiry, a campaign, one chain and one vault contract, and the vault refuses anything that does
not verify.

## What is here

- `contracts/ClaimVault.sol` redemption contract. Verifies the voucher signature, keeps a
  per-campaign nonce map, enforces a per-account daily cap and a global daily cap, and can be
  paused by the owner. The EIP-712 domain separator includes `chainId` and `verifyingContract`,
  so a voucher signed for Base cannot be replayed on another chain or against another vault.
- `src/eip712.mjs` typed data encoding, digest, signing and address recovery. Keccak is
  `@noble/hashes`, secp256k1 is `@noble/curves`, both audited and small.
- `src/kms.mjs` the signing boundary. The service never holds a key: it passes a 32 byte digest
  to a signer and gets a 65 byte signature back. `AwsKmsSigner` is the production shape
  (`ECC_SECG_P256K1` key, `MessageType: DIGEST`); `LocalDevSigner` exists for tests only.
- `src/service.mjs` issuance and redemption. Per-account and global daily budgets, nonce
  tracking, expiry, signature recovery, and a hash chained audit log of every issued and every
  redeemed voucher. `VoucherService.verifyAudit(path)` recomputes the chain, so deleting,
  reordering or editing a line shows up immediately.

## Run it

```bash
npm install          # @noble/hashes, @noble/curves
node --test test/service.test.mjs
forge test           # needs foundry, contract tests
```

Both suites are green: 9 service tests, 11 contract tests.

## What the tests prove

Contract: a valid voucher pays, a replay reverts, an expired voucher reverts, a voucher signed by
another key reverts, a tampered amount reverts, the same voucher against a second vault reverts,
the same voucher signed on another chain id reverts, per-account and global caps revert, caps
reset the next day, pause blocks.

Service: issue then redeem writes two chained audit entries, replay is rejected, expiry is
enforced, forged signatures are rejected, a voucher signed for another chain or another
contract is rejected, both caps block issuance, and an edited audit line fails verification.

## Deploying it for real

1. Create an asymmetric KMS key on the secp256k1 curve. Put its address in the vault constructor
   as `signer_`. The private key never leaves the KMS.
2. Point `VoucherService` at the same `chainId` and `verifyingContract`. If they disagree with
   the deployment, every redemption fails closed.
3. Fund the vault with the reward token and set the two daily caps.
4. Rotate the signer with `setSigner` if the key is ever suspected. Old vouchers stop verifying,
   which is the intended behaviour.

## Limits worth stating

Nonces are tracked per campaign in a mapping, which is simple and cheap but not gas optimal at
very high volume. Above roughly a million claims per campaign, switch to a bitmap. The daily caps
are wall clock day boundaries in UTC on chain; if the game's day boundary differs, pass the
campaign day in the voucher and cap on that instead.
