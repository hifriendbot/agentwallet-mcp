/**
 * 1.14.18 regression tests for a report received against 1.14.17 (reported
 * privately 2026-11-30).
 *
 * A. Claimed: calldata of one to three bytes skips the classifier and is
 *    passed as a plain native send, so unknown_calls "refuse" and
 *    contracts.deny never see it. Not reproduced: the 4-byte test gates only
 *    the table lookup, and any non-empty calldata below it is an unknown
 *    contract call. These checks pin that down so it stays true.
 * B. Aave Pool.withdraw (0x69328dec) names its token in word 0. Since 1.14.16
 *    the contract called must be one the operator listed, but the check was
 *    skipped when word 0 was the called contract itself, so the selector still
 *    passed at every contract on the chain under unknown_calls "refuse",
 *    booked as a transfer of that contract. A pool is never its own reserve,
 *    so the listing is now required whatever word 0 says.
 *
 * Run: node test/audit-11418.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11418-'));
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEAD = '0x000000000000000000000000000000000000dEaD';
const STRANGER = '0xcacacacacacacacacacacacacacacacacacacaca';

function callTools(calls, env, { waitMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['build/index.js'], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    calls.forEach((c, i) => send({ jsonrpc: '2.0', id: 100 + i, method: 'tools/call', params: c }));
    const want = calls.length;
    const answered = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length >= want;
    const poll = setInterval(() => { if (answered()) { clearInterval(poll); child.kill(); } }, 50);
    const timer = setTimeout(() => { child.kill(); }, waitMs);
    child.on('exit', (code) => {
      clearTimeout(timer); clearInterval(poll);
      const responses = out.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      resolve({ responses, stderr: err, code });
    });
    child.on('error', reject);
  });
}
const byId = (r, id = 100) => r.responses.find((x) => x.id === id);
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp ?? null);
const textOf = (resp) => { try { return JSON.parse(resp?.result?.content?.[0]?.text); } catch { return null; } };
// One session per call: the SDK runs a session's calls concurrently.
const one = (call, env, waitMs = 8000) => callTools([call], env, { waitMs });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};

const sends = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST' && req.url.startsWith('/wallets/')) sends.push({ path: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: 8453 } : { ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const base = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0' };

const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const aaveWithdraw = (asset, amt, to) => '0x69328dec' + pad32(asset) + word(amt) + pad32(to);
const send = (to, data, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value, data } });
const simulate = (to, data) => ({ name: 'simulate_transaction', arguments: { wallet_id: 1, to, value: '0', data, chain_id: 8453 } });

const budgetOnly = policyEnv('budget', { version: 1, budget: { daily: '5' } }, base);
const bare = policyEnv('bare', { version: 1 }, base);
const denied = policyEnv('denied', { version: 1, unknown_calls: 'allow', contracts: { deny: ['8453:' + STRANGER] } }, base);
const listed = policyEnv('listed', { version: 1, contracts: { allow: ['8453:' + STRANGER] } }, base);
const open = policyEnv('open', { version: 1, unknown_calls: 'allow' }, base);

/* A. short calldata is an unknown contract call, never a native send */

console.log('\nA. Calldata of one to three bytes is an unknown contract call\n');

const SHORT = ['0x00', '0x0001', '0x000102'];
const aRefused = [];
for (const data of SHORT) aRefused.push([data, await one(send(STRANGER, data), budgetOnly), await one(send(STRANGER, data), bare)]);
const aDenied = [];
for (const data of SHORT) aDenied.push([data, await one(send(STRANGER, data), denied)]);
const aSim = await one(simulate(STRANGER, '0x00'), budgetOnly);
const aSimDenied = await one(simulate(STRANGER, '0x00'), denied);
const sendsAfterA = sends.length;
const aListed = await one(send(STRANGER, '0x00'), listed);
const aOpen = await one(send(STRANGER, '0x00'), open);
const aEmpty = await one(send(DEAD, '0x'), bare);
const sendsAfterAControls = sends.length;

check('short calldata to an unlisted contract is refused under unknown_calls "refuse" (the default)', () => {
  for (const [data, withBudget, noBudget] of aRefused) {
    for (const r of [withBudget, noBudget]) {
      assert.match(rawText(byId(r)), /contracts\.allow/, `${data}: ${rawText(byId(r))}`);
      assert.match(rawText(byId(r)), /Nothing was signed/, data);
      assert.doesNotMatch(rawText(byId(r)), /tx_hash/, data);
    }
  }
});
check('short calldata to a contract in contracts.deny is refused, even under unknown_calls "allow"', () => {
  for (const [data, r] of aDenied) {
    assert.match(rawText(byId(r)), /contracts\.deny/, `${data}: ${rawText(byId(r))}`);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, data);
  }
});
check('simulate_transaction reports both refusals', () => {
  const s = textOf(byId(aSim));
  assert.ok(s, rawText(byId(aSim)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /contracts\.allow/);
  const d = textOf(byId(aSimDenied));
  assert.ok(d, rawText(byId(aSimDenied)));
  assert.equal(d.ok, false);
  assert.match(d.policy, /contracts\.deny/);
});
check('none of the refused short-calldata calls reached the custodian', () => {
  assert.equal(sendsAfterA, 0, JSON.stringify(sends));
});
check('controls: short calldata goes out to a listed contract and under unknown_calls "allow"; empty calldata is a plain send', () => {
  for (const [name, r] of [['listed', aListed], ['unknown_calls allow', aOpen], ['empty calldata', aEmpty]]) assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
  assert.equal(sendsAfterAControls - sendsAfterA, 3);
});

/* B. Pool.withdraw naming the called contract as its own token */

console.log('\nB. Aave Pool.withdraw needs its contract listed, whatever token word it carries\n');

const sendsBeforeB = sends.length;
const bZeroBudget = await one(send(STRANGER, aaveWithdraw(STRANGER, 0, DEAD)), budgetOnly);
const bZeroBare = await one(send(STRANGER, aaveWithdraw(STRANGER, 0, DEAD)), bare);
const bAmountBare = await one(send(STRANGER, aaveWithdraw(STRANGER, 1000000, DEAD)), bare);
const bUpperBare = await one(send(STRANGER, aaveWithdraw(STRANGER.toUpperCase().replace('0X', '0x'), 1000000, DEAD)), bare);
const bSim = await one(simulate(STRANGER, aaveWithdraw(STRANGER, 0, DEAD)), bare);
const sendsAfterBRefused = sends.length;
const bListed = await one(send(STRANGER, aaveWithdraw(STRANGER, 1000000, DEAD)), listed);
const bOpen = await one(send(STRANGER, aaveWithdraw(STRANGER, 1000000, DEAD)), open);
const bNoPolicy = await one(send(STRANGER, aaveWithdraw(STRANGER, 1000000, DEAD)), base);
const bOtherToken = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), bare);
const bTransfer = await one(send(USDC_BASE, '0xa9059cbb' + pad32(DEAD) + word(1000000)), budgetOnly);
api.close();

check('Pool.withdraw whose token word is the called contract is refused at an unlisted contract', () => {
  for (const [name, r] of [['amount 0, budget', bZeroBudget], ['amount 0, no budget', bZeroBare], ['amount 1000000', bAmountBare], ['upper-case token word', bUpperBare]]) {
    assert.match(rawText(byId(r)), /contracts\.allow/, `${name}: ${rawText(byId(r))}`);
    assert.match(rawText(byId(r)), /Nothing was signed/, name);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/, name);
  }
});
check('simulate_transaction reports the same refusal', () => {
  const s = textOf(byId(bSim));
  assert.ok(s, rawText(byId(bSim)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /contracts\.allow/);
});
check('none of the refused calls reached the custodian', () => {
  assert.equal(sendsAfterBRefused - sendsBeforeB, 0, JSON.stringify(sends.slice(sendsBeforeB)));
});
check('controls: the same call goes out when the contract is in contracts.allow, under unknown_calls "allow", and with no policy', () => {
  for (const [name, r] of [['listed', bListed], ['unknown_calls allow', bOpen], ['no policy', bNoPolicy]]) assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
});
check('control: Pool.withdraw naming another token at an unlisted contract is still refused (1.14.16)', () => {
  assert.match(rawText(byId(bOtherToken)), /contracts\.allow/, rawText(byId(bOtherToken)));
});
check('control: a plain ERC-20 transfer needs no listing', () => {
  assert.match(rawText(byId(bTransfer)), /tx_hash/, rawText(byId(bTransfer)));
});

console.log(`\naudit-11418: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
