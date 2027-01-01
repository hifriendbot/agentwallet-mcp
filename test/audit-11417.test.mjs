/**
 * 1.14.17 regression tests for the reports received against 1.14.16
 * (reported privately 2026-11-30).
 *
 * N. A native_budget key written with leading zeros ("08453") parsed, was
 *    reported by spend_policy and bounded nothing: the lookup asks for
 *    "8453". A key that is not the plain decimal chain id stops the server.
 * H. per_host is a dollar ceiling on payments to a host, and the host names
 *    the asset. A chain with a native_budget entry skipped the "cannot price
 *    it" refusal, so a host under a ceiling was paid in the chain's coin,
 *    held by native_budget alone. And per_payment was checked by pay_x402
 *    only, so the hosted 402 auto-pay ignored it.
 * D. A signed x402 payment (EIP-3009 "exact", Permit2 "upto") never passed
 *    the deny lists: a token in contracts.deny was refused on a transfer and
 *    still signed for by pay_x402. An SPL mint was not checked on a send.
 * P. With AGENTWALLET_PERMIT2_AUTO_APPROVE=1 an "upto" payment reserved the
 *    approval and then the payment: counted twice, and with room for it once
 *    the approval was broadcast and the payment then refused.
 * R. Avalanche USDC is a registry stablecoin with no pinned decimals.
 *
 * D and P drive pay_x402 against a paywall on 127.0.0.1, which the SSRF guard
 * refuses by design; those child processes preload
 * test/helpers/open-fetch-preload.mjs (see the note in that file).
 *
 * Run: node test/audit-11417.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { parsePolicy, perHostRules } = await import('../build/policy.js');
const { Ledger } = await import('../build/ledger.js');
const { KNOWN_ASSETS, TRUSTED_DECIMALS, lookupTrustedDecimals } = await import('../build/x402-payment.js');

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11417-'));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const USDC_AVAX = '0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E';
const USDC_SOL = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const USDT_SOL = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
const SOL_RECIPIENT = '11111111111111111111111111111111';
const DEAD = '0x000000000000000000000000000000000000dEaD';
const OTHER = '0x00000000000000000000000000000000000000A1';
const PAYER = '0x1111111111111111111111111111111111111111';
const FAC = '0x00000000000000000000000000000000000000FA';
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const UPTO_PROXY = '0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002';
const SIG = '0x' + 'a1'.repeat(65);

function callTools(calls, env, { waitMs = 8000, open = false } = {}) {
  return new Promise((resolve, reject) => {
    const args = open ? ['--import', PRELOAD, 'build/index.js'] : ['build/index.js'];
    const child = spawn(process.execPath, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    child.stdin.on('error', () => {}); // a server that refuses to start closes its end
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
const one = (call, env, opts = {}) => callTools([call], env, { waitMs: 15000, ...opts });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerOf = (env) => new Ledger(env.AGENTWALLET_LEDGER);
const hostedEnv = (url, extra = {}) => ({ AGENTWALLET_API_URL: url, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', ...extra });
const E18 = 10n ** 18n;

/** A loopback API host that meters /send and /sign (as in audit-11416b): 402 with `accept` until the fee is paid. */
async function meteredApi(accept) {
  const seen = { fees: [], sends: [], signs: [] };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      const m = /^\/wallets\/1\/(send|sign)$/.exec(req.url);
      if (req.method === 'POST' && m) {
        if (req.headers['x-agw-skip-x402'] === 'true') { seen.fees.push(body); return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'fe'.repeat(32), chain_id: 8453 })); }
        if (!req.headers['x-payment']) { res.statusCode = 402; return res.end(JSON.stringify({ error: 'metered route', x402Version: 1, accepts: [accept] })); }
        if (m[1] === 'send') { seen.sends.push(body); return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'bb'.repeat(32), chain_id: 8453 })); }
        seen.signs.push(body);
        return res.end(JSON.stringify({ success: true, signed_tx: '0xdead', chain_id: 8453 }));
      }
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}

/**
 * A loopback custodian for the signed x402 paths: the wallet's address, the
 * Permit2 allowance it reports, the sends it is asked to broadcast and the
 * authorizations it is asked to sign. `resetSend` drops the connection after
 * a /send has arrived, the way a custodian that may have broadcast does.
 */
async function custodian({ allowance = 0n, resetSend = false } = {}) {
  const seen = { sends: [], authorize: [], permit2: [] };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      if (req.method === 'GET' && req.url === '/wallets/1') return res.end(JSON.stringify({ id: 1, address: PAYER }));
      if (req.method === 'POST' && req.url === '/eth-get-code') return res.end(JSON.stringify({ code: '0x' }));
      if (req.method === 'POST' && req.url === '/eth-call') {
        const isAllowance = String(body.data || '').toLowerCase().startsWith('0xdd62ed3e');
        return res.end(JSON.stringify({ result: isAllowance ? '0x' + allowance.toString(16).padStart(64, '0') : '0x' }));
      }
      if (req.method === 'POST' && req.url === '/wallets/1/send') {
        seen.sends.push(body);
        if (resetSend) return res.socket.destroy();
        if (/^0x095ea7b3/.test(String(body.data))) allowance = BigInt('0x' + body.data.slice(74, 138)); // mined at once: pay_x402 reads it before it signs (1.14.50)
        return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'ab'.repeat(32), signature: SOL_SIG, chain_id: body.chain_id }));
      }
      if (req.method === 'POST' && req.url === '/wallets/1/x402/authorize') { seen.authorize.push(body); return res.end(JSON.stringify({ signature: SIG })); }
      if (req.method === 'POST' && req.url === '/wallets/1/x402/permit2') { seen.permit2.push(body); return res.end(JSON.stringify({ signature: SIG })); }
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}
const SOL_SIG = '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW';

/** A loopback paywall: 402 with `accept` until a payment header arrives, then the paid answer. */
async function paywall(accept) {
  const seen = { asked: 0, paid: [] };
  const srv = createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const pay = req.headers['x-payment'] || req.headers['payment-signature'];
      if (!pay) { seen.asked++; res.statusCode = 402; return res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [accept] })); }
      seen.paid.push(String(pay));
      res.end(JSON.stringify({ ok: true, data: 'the paid answer' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}/paid`, close: () => srv.close() };
}

/* N. native_budget keys */

console.log('\nN. a native_budget key is the plain decimal chain id, or the server does not start\n');

check('a zero-padded, zero or otherwise non-canonical chain key is refused when the policy is parsed', () => {
  for (const k of ['08453', '008453', '0', '00', '0900']) {
    assert.throws(() => parsePolicy(JSON.stringify({ version: 1, native_budget: { [k]: { daily: '0.01' } } })), /native_budget\.0\d*: the key must be the chain id in plain decimal with no leading zeros/, k);
  }
  assert.throws(() => parsePolicy('{"version":1,"native_budget":{"8453":{"daily":"0.01"},"08453":{"daily":"5"}}}'), /native_budget\.08453/, 'a padded twin of a canonical key');
  assert.throws(() => parsePolicy(JSON.stringify({ version: 1, native_budget: { '99999999999999999999': { daily: '1' } } })), /plain decimal/, 'not a chain id any lookup can spell');
});
check('control: the canonical key parses, for an EVM chain and for Solana', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, native_budget: { 8453: { daily: '0.01' }, 900: { daily: '1' } } }));
  assert.deepEqual(Object.keys(p.native_budget), ['900', '8453']);
});

const cN = await custodian();
const envN = hostedEnv(cN.url);
const padded = policyEnv('n-padded', { version: 1, native_budget: { '08453': { daily: '0.01' } } }, envN);
const canonical = policyEnv('n-canonical', { version: 1, native_budget: { 8453: { daily: '0.01' } } }, envN);
const sendEth = (amount) => ({ name: 'transfer', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, amount } });
const nPadded = await one(sendEth('0.02'), padded);
const sendsAfterPadded = cN.seen.sends.length;
const nOver = await one(sendEth('0.02'), canonical);
const sendsAfterOver = cN.seen.sends.length;
const spentAfterOver = ledgerOf(canonical).spentNative(8453).daily;
const nUnder = await one(sendEth('0.005'), canonical);
const sendsAfterUnder = cN.seen.sends.length;
cN.close();

check('a policy with native_budget "08453" stops the server at startup and names the field; nothing is sent', () => {
  assert.equal(nPadded.code, 1, `exit code ${nPadded.code}; ${nPadded.stderr}`);
  assert.match(nPadded.stderr, /policy field native_budget\.08453: the key must be the chain id in plain decimal/);
  assert.equal(byId(nPadded), undefined, 'no tool call is answered');
  assert.equal(sendsAfterPadded, 0);
});
check('control: under "8453" a 0.02 ETH send is refused by the 0.01 daily budget before the custodian is asked', () => {
  assert.match(rawText(byId(nOver)), /native_budget\.8453 daily budget of 0\.01 would be exceeded/, rawText(byId(nOver)) + nOver.stderr);
  assert.equal(sendsAfterOver - sendsAfterPadded, 0);
  assert.equal(spentAfterOver, 0n);
});
check('control: a 0.005 ETH send fits, reaches the custodian once and is counted', () => {
  assert.equal(sendsAfterUnder - sendsAfterOver, 1, rawText(byId(nUnder)) + nUnder.stderr);
  assert.equal(ledgerOf(canonical).spentNative(8453).daily, 5n * E18 / 1000n);
});

/* H. per_host and the chain's coin; per_payment at the ledger */

console.log('\nH. a per_host ceiling refuses the chain\'s coin whatever native_budget says, and per_payment binds every path\n');

const nativeLine = (host, method = 'native', raw = '250000000000000000') => ({ tool: 't', mode: 'hosted', wallet: '1', chainId: 8453, asset: '', assetLabel: 'ETH', raw, decimals: 18, usd: null, to: DEAD, host, resource: null, method });
const usdLine = (host, usd, raw) => ({ tool: 't', mode: 'hosted', wallet: '1', chainId: 8453, asset: USDC_BASE, assetLabel: 'USDC', raw, decimals: 6, usd, to: DEAD, host, resource: null, method: 'autopay' });
const limitsOf = (p, host) => ({ usd: p.budget, native: p.native_budget?.['8453'], hosts: host ? perHostRules(p, host) : [], unpriced: p.unpriced_spends ?? 'refuse' });

check('ledger: a native payment to a host with a ceiling is refused even with native_budget for the chain', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '2', per_payment: '0.25' } }, native_budget: { 8453: { daily: '0.3' } } }));
  const L = new Ledger(join(dir, 'h-unit-1.jsonl'));
  const v = L.check(nativeLine('api.example.com'), limitsOf(p, 'api.example.com'));
  assert.equal(v.ok, false);
  assert.match(v.reason, /the dollar ceiling per_host\["api\.example\.com"\] cannot price; refused/);
  assert.match(v.reason, /Nothing was signed/);
});
check('ledger controls: a host with no entry and a plain transfer are counted by native_budget as before', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '2' } }, native_budget: { 8453: { daily: '0.3' } } }));
  const L = new Ledger(join(dir, 'h-unit-2.jsonl'));
  assert.equal(L.check(nativeLine('other.example.org'), limitsOf(p, 'other.example.org')).ok, true);
  assert.equal(L.check(nativeLine(null), limitsOf(p, null)).ok, true);
  L.reserve(nativeLine(null), limitsOf(p, null));
  assert.match(L.check(nativeLine(null), limitsOf(p, null)).reason, /native_budget\.8453 daily budget of 0\.3 would be exceeded/);
});
check('ledger control: unpriced_spends "allow" lets the host be paid in the coin, still counted by native_budget', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '2' } }, native_budget: { 8453: { daily: '0.3' } }, unpriced_spends: 'allow' }));
  const L = new Ledger(join(dir, 'h-unit-3.jsonl'));
  L.reserve(nativeLine('api.example.com'), limitsOf(p, 'api.example.com'));
  assert.match(L.check(nativeLine('api.example.com'), limitsOf(p, 'api.example.com')).reason, /native_budget\.8453 daily budget of 0\.3 would be exceeded/);
});
check('ledger control: the rent line of an SPL payment to a host with a ceiling is counted by native_budget, not refused', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '2', per_payment: '0.001' } }, native_budget: { 900: { daily: '0.01' } } }));
  const L = new Ledger(join(dir, 'h-unit-4.jsonl'));
  const rent = { tool: 'pay_x402', mode: 'local', wallet: 'local', chainId: 900, asset: '', assetLabel: 'SOL', raw: '2039280', decimals: 9, usd: null, to: SOL_RECIPIENT, host: 'api.example.com', resource: null, method: 'rent' };
  const limits = { usd: undefined, native: p.native_budget['900'], hosts: perHostRules(p, 'api.example.com'), unpriced: 'refuse' };
  assert.equal(L.check(rent, limits).ok, true, JSON.stringify(L.check(rent, limits)));
});
check('ledger: per_payment refuses a spend that names the host, on the lowest matching entry, and nothing else', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { '*.example.com': { per_payment: '0.05' }, 'api.example.com': { per_payment: '0.005' } } }));
  const L = new Ledger(join(dir, 'h-unit-5.jsonl'));
  const over = L.check(usdLine('api.example.com', '0.01', '10000'), limitsOf(p, 'api.example.com'));
  assert.equal(over.ok, false);
  assert.match(over.reason, /per_host\["api\.example\.com"\]\.per_payment is 0\.005, below the 0\.01 USDC of this payment; refused/);
  assert.equal(L.check(usdLine('api.example.com', '0.005', '5000'), limitsOf(p, 'api.example.com')).ok, true, 'at the ceiling');
  assert.equal(L.check(usdLine('www.example.com', '0.01', '10000'), limitsOf(p, 'www.example.com')).ok, true, 'the wildcard alone allows 0.05');
  assert.match(L.check(usdLine('www.example.com', '0.06', '60000'), limitsOf(p, 'www.example.com')).reason, /per_host\["\*\.example\.com"\]\.per_payment is 0\.05/);
  assert.equal(L.check(usdLine(null, '5', '5000000'), limitsOf(p, null)).ok, true, 'a transfer names no host');
});
check('ledger: under unpriced_spends "allow" an unpriced payment is compared with per_payment in its own units', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { per_payment: '0.25' } }, unpriced_spends: 'allow' }));
  const L = new Ledger(join(dir, 'h-unit-6.jsonl'));
  assert.equal(L.check(nativeLine('api.example.com', 'native', '250000000000000000'), limitsOf(p, 'api.example.com')).ok, true);
  assert.match(L.check(nativeLine('api.example.com', 'native', '300000000000000000'), limitsOf(p, 'api.example.com')).reason, /per_payment is 0\.25, below the 0\.3 ETH/);
});

const nativeFee = { scheme: 'exact', network: 'base', maxAmountRequired: '250000000000000000', asset: '', payTo: DEAD }; // 0.25 ETH
const apiH = await meteredApi(nativeFee);
const envH = hostedEnv(apiH.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1', AGENTWALLET_AUTOPAY_ASSETS: 'native' });
const signCall = { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, value: '0', data: '' } };
const ceilingAndNative = policyEnv('h-ceiling-native', { version: 1, per_host: { '127.0.0.1': { daily: '0.50', per_payment: '0.25' } }, native_budget: { 8453: { daily: '0.3' } } }, envH);
const ceilingAllow = policyEnv('h-ceiling-allow', { version: 1, per_host: { '127.0.0.1': { daily: '0.50' } }, native_budget: { 8453: { daily: '0.3' } }, unpriced_spends: 'allow' }, envH);
const hRefused = await one(signCall, ceilingAndNative);
const feesAfterRefused = apiH.seen.fees.length;
const hAllowed1 = await one(signCall, ceilingAllow);
const hAllowed2 = await one(signCall, ceilingAllow);
const feesAfterAllowed = apiH.seen.fees.length;
apiH.close();

check('a 0.25 ETH fee to a host under a 0.25 dollar per_payment ceiling is refused, native_budget or not, and nothing is paid', () => {
  assert.match(rawText(byId(hRefused)), /the dollar ceiling per_host\["127\.0\.0\.1"\] cannot price; refused/, rawText(byId(hRefused)) + hRefused.stderr);
  assert.equal(feesAfterRefused, 0, 'no fee may reach the custodian');
  assert.equal(ledgerOf(ceilingAndNative).spentNative(8453).daily, 0n);
});
check('control: with unpriced_spends "allow" the fee is paid and native_budget counts it: 0.25 fits 0.3 once, not twice', () => {
  assert.match(rawText(byId(hAllowed1)), /autopay_payment/, rawText(byId(hAllowed1)) + hAllowed1.stderr);
  assert.match(rawText(byId(hAllowed2)), /native_budget\.8453 daily budget of 0\.3 would be exceeded/, rawText(byId(hAllowed2)));
  assert.equal(feesAfterAllowed - feesAfterRefused, 1);
});

const usdcFee = { scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC_BASE, payTo: DEAD }; // 0.01 USDC
const apiP = await meteredApi(usdcFee);
const envP = hostedEnv(apiP.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1' });
const perPayLow = policyEnv('h-per-payment-low', { version: 1, per_host: { '127.0.0.1': { per_payment: '0.005' } } }, envP);
const perPayRoom = policyEnv('h-per-payment-room', { version: 1, per_host: { '127.0.0.1': { per_payment: '0.02' } } }, envP);
const pLow = await one(signCall, perPayLow);
const feesAfterLow = apiP.seen.fees.length;
const pRoom = await one(signCall, perPayRoom);
const feesAfterRoom = apiP.seen.fees.length;
apiP.close();

check('the hosted 402 auto-pay honours per_payment: a 0.01 USDC fee under a 0.005 ceiling is refused and nothing is paid', () => {
  assert.match(rawText(byId(pLow)), /per_host\["127\.0\.0\.1"\]\.per_payment is 0\.005, below the 0\.01 USDC of this payment; refused/, rawText(byId(pLow)) + pLow.stderr);
  assert.equal(feesAfterLow, 0, 'no fee may reach the custodian');
  assert.equal(ledgerOf(perPayLow).spentUsd().daily, 0n);
});
check('control: under a 0.02 ceiling the same fee is paid once', () => {
  assert.match(rawText(byId(pRoom)), /autopay_payment/, rawText(byId(pRoom)) + pRoom.stderr);
  assert.equal(feesAfterRoom - feesAfterLow, 1);
  assert.equal(ledgerOf(perPayRoom).spentUsd().daily, E18 / 100n);
});

/* D. the deny lists on a signed payment, and on an SPL mint */

console.log('\nD. pay_x402 asks the deny lists about the token it signs for, and about Permit2, the proxy and the facilitator for "upto"\n');

const exactAccept = { scheme: 'exact', network: 'base', maxAmountRequired: '600000', asset: USDC_BASE, payTo: DEAD, maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' } }; // 0.60 USDC
const uptoAccept = { scheme: 'upto', network: 'base', maxAmountRequired: '600000', asset: USDC_BASE, payTo: DEAD, maxTimeoutSeconds: 60, extra: { facilitatorAddress: FAC } };
const wallExact = await paywall(exactAccept);
const wallUpto = await paywall(uptoAccept);
const cD = await custodian({ allowance: 10n ** 12n });
const envD = hostedEnv(cD.url, { AGENTWALLET_MAX_AUTOPAY: '1' });
const pay = (url) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1 } });
const quote = (url) => ({ name: 'quote_x402', arguments: { url } });

const denyToken = policyEnv('d-deny-token', { version: 1, contracts: { deny: ['8453:' + USDC_BASE] } }, envD);
const denyTokenBare = policyEnv('d-deny-token-bare', { version: 1, recipients: { deny: [USDC_BASE.toLowerCase()] } }, envD);
const denyOther = policyEnv('d-deny-other', { version: 1, contracts: { deny: ['8453:' + OTHER, '1:' + USDC_BASE] } }, envD);
const denyPermit2 = policyEnv('d-deny-permit2', { version: 1, contracts: { deny: [PERMIT2] } }, envD);
const denyFacilitator = policyEnv('d-deny-facilitator', { version: 1, contracts: { deny: ['8453:' + FAC] } }, envD);
const denyProxy = policyEnv('d-deny-proxy', { version: 1, recipients: { deny: [UPTO_PROXY] } }, envD);

const dExact = await one(pay(wallExact.url), denyToken, { open: true });
const dExactBare = await one(pay(wallExact.url), denyTokenBare, { open: true });
const dQuote = await one(quote(wallExact.url), denyToken, { open: true });
const signedAfterDenied = cD.seen.authorize.length;
const paidAfterDenied = wallExact.seen.paid.length;
const dControl = await one(pay(wallExact.url), denyOther, { open: true });
const signedAfterControl = cD.seen.authorize.length;
const paidAfterControl = wallExact.seen.paid.length;
const dPermit2 = await one(pay(wallUpto.url), denyPermit2, { open: true });
const dFacilitator = await one(pay(wallUpto.url), denyFacilitator, { open: true });
const dProxy = await one(pay(wallUpto.url), denyProxy, { open: true });
const dUptoQuote = await one(quote(wallUpto.url), denyPermit2, { open: true });
const permit2AfterDenied = cD.seen.permit2.length;
const dUptoControl = await one(pay(wallUpto.url), denyOther, { open: true });
const permit2AfterControl = cD.seen.permit2.length;
wallExact.close();
wallUpto.close();

check('an "exact" payment in a token on contracts.deny is refused as a policy refusal and nothing is signed', () => {
  const r = textOf(byId(dExact));
  assert.ok(r, rawText(byId(dExact)) + dExact.stderr);
  assert.equal(r.policy_refusal, true, JSON.stringify(r));
  assert.equal(r.payment_made, false);
  assert.match(r.error, /policy denies contract 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 on chain 8453 \(contracts\.deny\)\. Nothing was signed/);
  assert.equal(ledgerOf(denyToken).size(), 0);
});
check('the same through recipients.deny, which has always bound a contract target', () => {
  const r = textOf(byId(dExactBare));
  assert.equal(r?.policy_refusal, true, rawText(byId(dExactBare)));
  assert.match(r.error, /policy denies contract target .* \(recipients\.deny\)/);
});
check('quote_x402 says the same before anything is attempted', () => {
  const r = textOf(byId(dQuote));
  assert.ok(r, rawText(byId(dQuote)) + dQuote.stderr);
  assert.equal(r.would_pay, false, JSON.stringify(r));
  assert.ok(r.refusals.some((x) => /contracts\.deny/.test(x)), JSON.stringify(r.refusals));
});
check('neither refused call reached the signer or the paywall with a payment', () => {
  assert.equal(signedAfterDenied, 0);
  assert.equal(paidAfterDenied, 0);
});
check('control: with another contract denied, and the token denied on another chain only, the payment is signed once and delivered', () => {
  const r = textOf(byId(dControl));
  assert.ok(r, rawText(byId(dControl)) + dControl.stderr);
  assert.equal(r.payment_made, true, JSON.stringify(r).slice(0, 600));
  assert.equal(signedAfterControl - signedAfterDenied, 1);
  assert.equal(paidAfterControl - paidAfterDenied, 1);
  const lines = ledgerOf(denyOther).payments({ limit: 10 });
  assert.equal(lines.filter((l) => l.method === 'eip3009').length, 1, JSON.stringify(lines));
});
check('an "upto" payment is refused when Permit2, the facilitator or the x402 proxy is on a deny list', () => {
  const p2 = textOf(byId(dPermit2));
  assert.equal(p2?.policy_refusal, true, rawText(byId(dPermit2)) + dPermit2.stderr);
  assert.match(p2.error, /policy denies contract 0x000000000022D473030F116dDEE9F6B43aC78BA3 on chain 8453 \(contracts\.deny\)/i);
  const f = textOf(byId(dFacilitator));
  assert.equal(f?.policy_refusal, true, rawText(byId(dFacilitator)));
  assert.match(f.error, /policy denies contract 0x00000000000000000000000000000000000000FA on chain 8453/i);
  const x = textOf(byId(dProxy));
  assert.equal(x?.policy_refusal, true, rawText(byId(dProxy)));
  assert.match(x.error, /policy denies contract target 0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002 \(recipients\.deny\)/i);
  assert.equal(textOf(byId(dUptoQuote))?.would_pay, false, rawText(byId(dUptoQuote)));
  assert.equal(permit2AfterDenied, 0, 'no Permit2 authorization may be signed');
});
check('control: the same "upto" payment with none of them denied is signed once', () => {
  const r = textOf(byId(dUptoControl));
  assert.ok(r, rawText(byId(dUptoControl)) + dUptoControl.stderr);
  assert.equal(r.payment_made, true, JSON.stringify(r).slice(0, 600));
  assert.equal(permit2AfterControl - permit2AfterDenied, 1);
});

const splSend = (mint) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 900, to: SOL_RECIPIENT, token_mint: mint, value: '500000', token_decimals: 6 } });
const denyMint = policyEnv('d-deny-mint', { version: 1, contracts: { deny: ['900:' + USDC_SOL] } }, envD);
const sendsBeforeSpl = cD.seen.sends.length;
const dMint = await one(splSend(USDC_SOL), denyMint);
const sendsAfterMint = cD.seen.sends.length;
const dMintControl = await one(splSend(USDT_SOL), denyMint);
const sendsAfterMintControl = cD.seen.sends.length;
cD.close();

check('an SPL send of a mint on contracts.deny is refused before the custodian is asked', () => {
  assert.match(rawText(byId(dMint)), /policy denies contract EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v on chain 900 \(contracts\.deny\)/, rawText(byId(dMint)) + dMint.stderr);
  assert.equal(sendsAfterMint - sendsBeforeSpl, 0);
});
check('control: another mint under the same policy goes out', () => {
  assert.equal(sendsAfterMintControl - sendsAfterMint, 1, rawText(byId(dMintControl)) + dMintControl.stderr);
});

/* P. Permit2 auto-approve: one reservation, and nothing broadcast for a payment the budget refuses */

console.log('\nP. an auto-approved "upto" payment is one reservation, made before the approval is broadcast\n');

const autoEnv = (url) => hostedEnv(url, { AGENTWALLET_MAX_AUTOPAY: '1', AGENTWALLET_PERMIT2_AUTO_APPROVE: '1' });
const listCall = { name: 'list_payments', arguments: { limit: 10 } };

// 0.60 under a daily budget of 1.00: room for the payment once, not twice.
const wallP1 = await paywall(uptoAccept);
const cP1 = await custodian({ allowance: 0n });
const tight = policyEnv('p-tight', { version: 1, budget: { daily: '1.00' } }, autoEnv(cP1.url));
const p1 = await one(pay(wallP1.url), tight, { open: true, waitMs: 25000 });
const p1List = await one(listCall, tight);
wallP1.close(); cP1.close();

check('0.60 "upto" with no allowance, under a 1.00 budget: the approval is broadcast, the authorization signed and the payment delivered', () => {
  const r = textOf(byId(p1));
  assert.ok(r, rawText(byId(p1)) + p1.stderr);
  assert.equal(r.payment_made, true, JSON.stringify(r).slice(0, 800));
  assert.equal(cP1.seen.sends.length, 1, 'one approval');
  assert.match(String(cP1.seen.sends[0].data), /^0x095ea7b3/);
  assert.equal(BigInt('0x' + String(cP1.seen.sends[0].data).slice(74, 138)), 600000n, 'for exactly the payment\'s maximum');
  assert.equal(cP1.seen.permit2.length, 1);
  assert.equal(wallP1.seen.paid.length, 1);
});
check('the ledger holds one line for it and 0.60 spent, not 1.20', () => {
  const lines = textOf(byId(p1List)).payments;
  assert.equal(lines.length, 1, JSON.stringify(lines));
  assert.equal(lines[0].method, 'permit2');
  assert.equal(lines[0].usd, '0.6');
  assert.equal(ledgerOf(tight).spentUsd().daily, 6n * E18 / 10n);
});

// The approval is still list-checked: Permit2 is the spender, and the recipient lists bind a spender.
const wallP2 = await paywall(uptoAccept);
const cP2 = await custodian({ allowance: 0n });
const allowPayeeOnly = policyEnv('p-allow-payee', { version: 1, budget: { daily: '5' }, recipients: { allow: [DEAD] } }, autoEnv(cP2.url));
const p2 = await one(pay(wallP2.url), allowPayeeOnly, { open: true, waitMs: 25000 });
wallP2.close(); cP2.close();

check('an approval the recipient lists refuse is not broadcast, and the payment\'s reservation is released', () => {
  assert.match(rawText(byId(p2)), /policy does not allow recipient 0x000000000022D473030F116dDEE9F6B43aC78BA3: it is not in recipients\.allow/i, rawText(byId(p2)) + p2.stderr);
  assert.equal(cP2.seen.sends.length, 0);
  assert.equal(cP2.seen.permit2.length, 0);
  assert.equal(wallP2.seen.paid.length, 0);
  assert.equal(ledgerOf(allowPayeeOnly).spentUsd().daily, 0n);
});

// An approval that may have been broadcast keeps the payment counted.
const wallP3 = await paywall(uptoAccept);
const cP3 = await custodian({ allowance: 0n, resetSend: true });
const maybeLive = policyEnv('p-maybe-live', { version: 1, budget: { daily: '1.00' } }, autoEnv(cP3.url));
const p3 = await one(pay(wallP3.url), maybeLive, { open: true, waitMs: 25000 });
const p3List = await one(listCall, maybeLive);
wallP3.close(); cP3.close();

check('an approval whose outcome is unknown leaves the payment\'s line counted as unknown; nothing is signed', () => {
  assert.equal(cP3.seen.sends.length, 1, rawText(byId(p3)) + p3.stderr);
  assert.equal(cP3.seen.permit2.length, 0);
  const lines = textOf(byId(p3List)).payments;
  assert.equal(lines.length, 1, JSON.stringify(lines));
  assert.equal(lines[0].outcome, 'unknown', JSON.stringify(lines[0]));
  assert.match(String(lines[0].outcome_detail), /Permit2 approval made for this payment may be live/);
  assert.equal(ledgerOf(maybeLive).spentUsd().daily, 6n * E18 / 10n);
});

// With the allowance already there nothing is broadcast, as before.
const wallP4 = await paywall(uptoAccept);
const cP4 = await custodian({ allowance: 10n ** 12n });
const funded = policyEnv('p-funded', { version: 1, budget: { daily: '1.00' } }, autoEnv(cP4.url));
const p4 = await one(pay(wallP4.url), funded, { open: true, waitMs: 25000 });
wallP4.close(); cP4.close();

check('control: with the allowance already granted no approval is sent and the payment is one line', () => {
  assert.equal(textOf(byId(p4))?.payment_made, true, rawText(byId(p4)) + p4.stderr);
  assert.equal(cP4.seen.sends.length, 0);
  assert.equal(cP4.seen.permit2.length, 1);
  assert.equal(ledgerOf(funded).spentUsd().daily, 6n * E18 / 10n);
});

/* R. the registry and the README */

console.log('\nR. every registry stablecoin has pinned decimals, and the README describes the tools as they are\n');

check('Avalanche USDC is priced at 6 decimals from the registry, with no RPC', () => {
  delete process.env.AGENTWALLET_TOKEN_DECIMALS;
  assert.equal(lookupTrustedDecimals(43114, USDC_AVAX), 6);
  assert.equal(lookupTrustedDecimals(43114, USDC_AVAX.toLowerCase()), 6);
});
check('every stablecoin in KNOWN_ASSETS has pinned decimals, so the two lists cannot drift apart', () => {
  delete process.env.AGENTWALLET_TOKEN_DECIMALS;
  const stable = KNOWN_ASSETS.filter((a) => a.stable);
  assert.ok(stable.length >= 12, `only ${stable.length} stablecoins listed`);
  for (const a of stable) assert.equal(typeof lookupTrustedDecimals(a.chainId, a.address), 'number', `${a.symbol} on chain ${a.chainId} (${a.address}) has no pinned decimals`);
});
check('every pinned EVM address is spelled in lowercase, the way it is looked up', () => {
  for (const [chain, tokens] of Object.entries(TRUSTED_DECIMALS)) for (const addr of Object.keys(tokens)) assert.equal(addr, addr.toLowerCase(), `${chain}:${addr}`);
});
check('the README tool table does not describe buy_verification_credits as a purchase, or get_usage as billing', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const row = (name) => readme.split('\n').find((l) => l.startsWith('| `' + name + '` |')) || '';
  assert.match(row('buy_verification_credits'), /nothing to buy/);
  assert.doesNotMatch(row('buy_verification_credits'), /Buy x402 verification credits/);
  assert.doesNotMatch(row('get_usage'), /billing/i);
  assert.match(readme, /no credits to buy/);
});

console.log(`\naudit-11417: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
