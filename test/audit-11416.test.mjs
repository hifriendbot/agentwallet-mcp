/**
 * 1.14.16 regression tests for two findings reported privately 2026-11-27
 * against 1.14.15 (the third, the local token cap's increaseApproval total,
 * is in allowance-total-cap.test.mjs).
 *
 * 1. A wildcard per_host entry ("*.example.com": daily 1) was summed per exact
 *    host, so every subdomain had the whole ceiling to itself, and whoever
 *    serves a wildcard DNS zone has as many subdomains as they like. And only
 *    the first matching entry applied, so a stricter exact-host entry listed
 *    after a wildcard was never enforced. Now every matching entry binds, and
 *    a wildcard entry is one ceiling shared by every host it matches.
 * 2. contracts.deny and recipients.deny were checked against the token a call
 *    names, not the contract it is sent to, for the three shapes whose token
 *    is a calldata word: Aave Pool.withdraw, Permit2.approve, Permit2.permit.
 *
 * Run: node test/audit-11416.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { parsePolicy, perHostRules, perPaymentLimit, human } = await import('../build/policy.js');
const { Ledger } = await import('../build/ledger.js');

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${e.message}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11416-'));
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEAD = '0x000000000000000000000000000000000000dEaD';
const POOL = '0xdadadadadadadadadadadadadadadadadadadada';
const OTHER_POOL = '0xbabababababababababababababababababababa';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';

console.log('\nper_host: every matching entry binds, and a wildcard entry is one shared ceiling\n');

const spend = (host, usd = '0.8') => ({
  tool: 'pay_x402', mode: 'local', wallet: 'local', chainId: 8453, asset: USDC_BASE, assetLabel: 'USDC',
  raw: String(Math.round(Number(usd) * 1e6)), decimals: 6, usd, to: DEAD, host, resource: `https://${host}/x`, method: 'eip3009',
});
const limitsOf = (policy, host) => ({ usd: policy.budget, native: undefined, hosts: perHostRules(policy, host), unpriced: 'refuse' });
let ledgerNo = 0;
const freshLedger = () => new Ledger(join(dir, `ledger-${++ledgerNo}.jsonl`));

check('a wildcard ceiling is shared by its subdomains: 0.80 at a, then 0.80 at b is refused and 0.20 fits', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { daily: '1.00' } } }));
  const L = freshLedger();
  L.reserve(spend('a.example.com'), limitsOf(p, 'a.example.com'));
  assert.throws(() => L.reserve(spend('b.example.com'), limitsOf(p, 'b.example.com')), /per_host\["\*\.example\.com"\] daily budget of 1\.00 would be exceeded: 0\.8 already spent/);
  assert.throws(() => L.reserve(spend('c.example.com'), limitsOf(p, 'c.example.com')), /per_host\["\*\.example\.com"\] daily budget/);
  assert.equal(L.check(spend('b.example.com', '0.2'), limitsOf(p, 'b.example.com')).ok, true, 'exactly the remainder fits');
  assert.equal(human(L.spentUsd(Date.now(), '*.example.com').daily), '0.8');
});
check('the monthly window of a wildcard entry is shared the same way', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { monthly: '1' } } }));
  const L = freshLedger();
  L.reserve(spend('a.example.com'), limitsOf(p, 'a.example.com'));
  assert.throws(() => L.reserve(spend('b.example.com'), limitsOf(p, 'b.example.com')), /per_host\["\*\.example\.com"\] monthly budget of 1 would be exceeded/);
});
check('a wildcard does not match its apex, a sibling zone or a look-alike suffix, and their spends are not in its sum', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { daily: '1' } } }));
  const L = freshLedger();
  for (const h of ['example.com', 'api.example.org', 'notexample.com']) {
    assert.deepEqual(perHostRules(p, h), [], h);
    L.reserve(spend(h), limitsOf(p, h));
  }
  assert.equal(human(L.spentUsd(Date.now(), '*.example.com').daily), '0');
  assert.equal(L.check(spend('a.example.com'), limitsOf(p, 'a.example.com')).ok, true);
});
check('a spelling with the DNS root dot or upper case is the same host to a wildcard sum', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { daily: '1' } } }));
  const L = freshLedger();
  L.reserve(spend('A.Example.com.'), limitsOf(p, 'A.Example.com.'));
  assert.equal(L.check(spend('b.example.com'), limitsOf(p, 'b.example.com')).ok, false);
});
for (const order of ['wildcard first', 'exact first']) {
  check(`an exact entry beside a wildcard binds whichever is listed first (${order})`, () => {
    const wild = ['*.example.com', { daily: '5' }];
    const exact = ['api.example.com', { daily: '1' }];
    const p = parsePolicy(JSON.stringify({ version: 1, per_host: Object.fromEntries(order === 'wildcard first' ? [wild, exact] : [exact, wild]) }));
    assert.deepEqual(perHostRules(p, 'api.example.com').map((r) => r.pattern).sort(), ['*.example.com', 'api.example.com']);
    const L = freshLedger();
    L.reserve(spend('api.example.com'), limitsOf(p, 'api.example.com'));
    assert.throws(() => L.reserve(spend('api.example.com'), limitsOf(p, 'api.example.com')), /per_host\["api\.example\.com"\] daily budget of 1 would be exceeded/);
    // The exact host's spend is also in the wildcard's sum: 0.8 + 4 + 0.8 would pass 5.
    L.reserve(spend('b.example.com', '4'), limitsOf(p, 'b.example.com'));
    assert.throws(() => L.reserve(spend('c.example.com'), limitsOf(p, 'c.example.com')), /per_host\["\*\.example\.com"\] daily budget of 5 would be exceeded: 4\.8 already spent/);
  });
}
check('a looser exact entry does not lift a wildcard ceiling: the host is bound by both', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '5' }, '*.example.com': { daily: '1' } } }));
  const L = freshLedger();
  L.reserve(spend('api.example.com'), limitsOf(p, 'api.example.com'));
  assert.throws(() => L.reserve(spend('api.example.com'), limitsOf(p, 'api.example.com')), /per_host\["\*\.example\.com"\] daily budget of 1 would be exceeded/);
});
check('per_payment is the lowest among the matching entries, in either order', () => {
  const a = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { per_payment: '0.50' }, 'api.example.com': { per_payment: '0.10' } } }));
  const b = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { per_payment: '0.10' }, '*.example.com': { per_payment: '0.50' } } }));
  for (const p of [a, b]) {
    assert.deepEqual(perPaymentLimit(p, 'api.example.com'), { pattern: 'api.example.com', per_payment: '0.10' });
    assert.deepEqual(perPaymentLimit(p, 'other.example.com'), { pattern: '*.example.com', per_payment: '0.50' });
    assert.equal(perPaymentLimit(p, 'example.org'), null);
  }
  const c = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { per_payment: '0.05' }, 'api.example.com': { daily: '1' } } }));
  assert.deepEqual(perPaymentLimit(c, 'api.example.com'), { pattern: '*.example.com', per_payment: '0.05' });
});
check('an exact-host entry still sums that host alone, and a host with no entry has no host ceiling', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '1' } } }));
  const L = freshLedger();
  L.reserve(spend('api.example.com'), limitsOf(p, 'api.example.com'));
  for (let i = 0; i < 3; i++) L.reserve(spend('other.example.com'), limitsOf(p, 'other.example.com'));
  assert.equal(human(L.spentUsd(Date.now(), 'api.example.com').daily), '0.8');
  assert.equal(human(L.spentUsd().daily), '3.2');
  assert.equal(L.check(spend('api.example.com', '0.2'), limitsOf(p, 'api.example.com')).ok, true);
  assert.equal(L.check(spend('api.example.com', '0.3'), limitsOf(p, 'api.example.com')).ok, false);
});

/* ── Over stdio ───────────────────────────────────────────────────── */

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
    // Every answer in: stop the server rather than wait out the clock.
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
const first = (r) => r.responses.find((x) => x.id === 100);
const textOf = (resp) => { const c = resp?.result?.content?.[0]?.text; return c ? JSON.parse(c) : null; };
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp);

console.log('\nspend_policy reports what a wildcard entry has spent\n');
{
  const policyFile = join(dir, 'wild-policy.json');
  const ledgerFile = join(dir, 'wild-ledger.jsonl');
  const policy = { version: 1, per_host: { '*.example.com': { daily: '2' }, 'api.example.com': { daily: '1' } } };
  writeFileSync(policyFile, JSON.stringify(policy));
  const seed = new Ledger(ledgerFile);
  for (const h of ['a.example.com', 'api.example.com']) seed.settle(seed.reserve(spend(h, '0.5'), limitsOf(policy, h)), 'settled', null);
  const r = await callTools([{ name: 'spend_policy', arguments: {} }], { AGENTWALLET_API_URL: 'http://127.0.0.1:1', AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_POLICY: policyFile, AGENTWALLET_LEDGER: ledgerFile });
  check('the wildcard line carries the sum over its subdomains, the exact line its own host', () => {
    const sp = textOf(first(r));
    assert.ok(sp, rawText(first(r)) + r.stderr);
    assert.equal(sp.budgets.per_host['*.example.com'].daily.spent, '1');
    assert.equal(sp.budgets.per_host['*.example.com'].daily.remaining, '1');
    assert.equal(sp.budgets.per_host['api.example.com'].daily.spent, '0.5');
  });
}

console.log('\ncontracts.deny and recipients.deny bind the contract a call is sent to\n');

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
const hosted = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0' };
const withPolicy = (name, policy) => { const f = join(dir, `deny-${name}.json`); writeFileSync(f, JSON.stringify(policy)); return { ...hosted, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `deny-${name}-ledger.jsonl`) }; };
const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const aaveWithdraw = (asset, amt, to) => '0x69328dec' + pad32(asset) + word(amt) + pad32(to);
const permit2Approve = (token, spender, amt) => '0x87517c45' + pad32(token) + pad32(spender) + word(amt) + word(4102444800n);
const permit2Permit = (owner, token, amount, spender) => '0x2b67b570' + pad32(owner) + pad32(token) + word(amount) + word(4102444800n) + word(0) + pad32(spender) + word(4102444800n) + word(256) + word(65) + '1b'.repeat(65).padEnd(192, '0');
const transfer = (to, amt) => '0xa9059cbb' + pad32(to) + word(amt);
const send = (to, data, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value, data } });
const one = (call, env) => callTools([call], env);

// The controls list the pools they call: a Pool.withdraw is priced only at a
// contract in contracts.allow (audit-11416b.test.mjs), and deny is checked first.
const denyPool = withPolicy('pool', { version: 1, contracts: { deny: ['8453:' + POOL], allow: ['8453:' + OTHER_POOL] } });
const denyPoolBare = withPolicy('pool-bare', { version: 1, contracts: { deny: [POOL] } });
const denyPoolAsRecipient = withPolicy('pool-recipient', { version: 1, recipients: { deny: [POOL] } });
const denyPermit2 = withPolicy('permit2', { version: 1, contracts: { deny: ['8453:' + PERMIT2] } });
const denyOtherChain = withPolicy('pool-chain-1', { version: 1, contracts: { deny: ['1:' + POOL], allow: ['8453:' + POOL] } });

const rPool = await one(send(POOL, aaveWithdraw(USDC_BASE, 1000, DEAD)), denyPool);
const rPoolBare = await one(send(POOL, aaveWithdraw(USDC_BASE, 1000, DEAD)), denyPoolBare);
const rPoolRecipient = await one(send(POOL, aaveWithdraw(USDC_BASE, 1000, DEAD)), denyPoolAsRecipient);
const rP2Approve = await one(send(PERMIT2, permit2Approve(USDC_BASE, DEAD, 1000)), denyPermit2);
const rP2Permit = await one(send(PERMIT2, permit2Permit(DEAD, USDC_BASE, 1000, DEAD)), denyPermit2);
const rSim = await one({ name: 'simulate_transaction', arguments: { wallet_id: 1, to: POOL, value: '0', data: aaveWithdraw(USDC_BASE, 1000, DEAD), chain_id: 8453 } }, denyPool);
const sendsAfterDenied = sends.length;
// Controls: the deny list refuses what it names and nothing beside it.
const cOtherPool = await one(send(OTHER_POOL, aaveWithdraw(USDC_BASE, 1000, DEAD)), denyPool);
const cOtherChain = await one(send(POOL, aaveWithdraw(USDC_BASE, 1000, DEAD)), denyOtherChain);
const cTransfer = await one(send(USDC_BASE, transfer(DEAD, 1000)), denyPool);
const cP2Approve = await one(send(PERMIT2, permit2Approve(USDC_BASE, DEAD, 1000)), denyPool);
const sendsAfterControls = sends.length;
api.close();

check('Aave Pool.withdraw to a pool in contracts.deny is refused (chain-scoped or bare entry) and never reaches the custodian', () => {
  assert.match(rawText(first(rPool)), /policy denies contract 0xdada[a-f0-9]+ on chain 8453 \(contracts\.deny\)/i);
  assert.match(rawText(first(rPoolBare)), /policy denies contract 0xdada[a-f0-9]+ on chain 8453 \(contracts\.deny\)/i);
  assert.doesNotMatch(rawText(first(rPool)), /tx_hash/);
});
check('the same call to a pool in recipients.deny is refused as a denied contract target', () => {
  assert.match(rawText(first(rPoolRecipient)), /policy denies contract target 0xdada[a-f0-9]+ \(recipients\.deny\)/i);
});
check('Permit2.approve and Permit2.permit are refused when Permit2 is in contracts.deny', () => {
  assert.match(rawText(first(rP2Approve)), /policy denies contract 0x000000000022d473030f116ddee9f6b43ac78ba3 on chain 8453 \(contracts\.deny\)/i);
  assert.match(rawText(first(rP2Permit)), /policy denies contract 0x000000000022d473030f116ddee9f6b43ac78ba3 on chain 8453 \(contracts\.deny\)/i);
});
check('simulate_transaction reports the same refusal and signs nothing', () => {
  const s = textOf(first(rSim));
  assert.ok(s, rawText(first(rSim)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /contracts\.deny/);
  assert.equal(s.signed, false);
});
check('none of the denied calls reached the custodian', () => {
  assert.equal(sendsAfterDenied, 0, JSON.stringify(sends));
});
check('controls: another pool, the same pool denied on another chain, a plain transfer and a Permit2 approve the policy does not deny all go out', () => {
  for (const [name, r] of [['other pool', cOtherPool], ['other chain', cOtherChain], ['transfer', cTransfer], ['permit2 approve', cP2Approve]]) assert.match(rawText(first(r)), /tx_hash/, `${name}: ${rawText(first(r))}`);
  assert.equal(sendsAfterControls, sendsAfterDenied + 4, JSON.stringify(sends));
});

console.log(`\naudit-11416: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
