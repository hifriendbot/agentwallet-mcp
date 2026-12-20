/**
 * 1.14.39 regression tests. Each section has a control that held before
 * 1.14.39 and checks that 1.14.38 does not pass.
 *
 * X. An answer from a hosted x402 signing route that does not prove a
 *    refusal (a 5xx, a redirect, a 2xx that cannot be read or holds no valid
 *    signature) keeps the payment's ledger line counted.
 * R. A broadcast x402 payment that failed after it may have gone out is
 *    remembered: a named hash is sent again as the receipt, and with no
 *    hash an identical call pays nothing more until fresh_authorization.
 * Q. quote_x402 judges the token-account rent an SPL payment would pay.
 * C. A chain id is a whole number above zero.
 * A. An amount is bounded before any work is done on it.
 * S. Calldata sent to a hosted wallet's own address is refused.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11439.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair, PublicKey } from '@solana/web3.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11439-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';   // Base USDC
const SOL_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const PAYEE = '0x3333333333333333333333333333333333333333';
const SELLER = '0x5555555555555555555555555555555555555555';
const ROUTER = '0x7777777777777777777777777777777777777777';
const HOSTED_WALLET = '0x1111111111111111111111111111111111111111';
const H1 = '0x' + '11'.repeat(32);

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

async function open(env, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  const write = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  child.stdin.on('error', () => {});
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let m;
      try { m = JSON.parse(line); } catch { continue; }
      if (m.method === 'elicitation/create' && m.id !== undefined) write({ jsonrpc: '2.0', id: m.id, result: { action: 'cancel' } });
      else if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((r) => child.on('exit', r));
  const text = (r) => String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r));
  const begin = (method, params, waitMs = 45000) => {
    const n = ++id;
    const answer = new Promise((resolve) => {
      pending.set(n, (m) => resolve(text(m)));
      setTimeout(() => { if (pending.has(n)) { pending.delete(n); resolve(null); } }, waitMs); // null: no answer came
    });
    write({ jsonrpc: '2.0', id: n, method, params });
    return { id: n, answer };
  };
  await begin('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }).answer;
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  return {
    call: (tool, waitMs) => begin('tools/call', tool, waitMs).answer,
    close: async () => { child.kill(); await exited; return stderr; },
  };
}
async function session(env, calls, opts) {
  const s = await open(env, opts);
  const out = [];
  for (const c of calls) out.push(await s.call(c));
  const stderr = await s.close();
  return { out, stderr };
}

/* The hosted API. `host` changes how it answers for one check. */
const host = { authStatus: 200, authBody: null, authLocation: null, sendStatus: 200, sendBody: null, walletStatus: 200 };
const custodian = [];      // sends and signs the host carried out
const sendRequests = [];   // every send or sign that reached the host, carried out or not
const authRequests = [];
const walletReads = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (status, obj) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(typeof obj === 'string' ? obj : JSON.stringify(obj)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      sendRequests.push({ op: m[1], body });
      if (host.sendStatus !== 200) return reply(host.sendStatus, host.sendBody);
      custodian.push({ op: m[1], body });
      return reply(200, { success: true, tx_hash: '0x' + (0xa000 + custodian.length).toString(16).padStart(64, '0'), signed_tx: '0x02', chain_id: Number(body.chain_id) || 8453 });
    }
    if (req.method === 'POST' && /^\/wallets\/1\/x402\/(authorize|permit2)$/.test(path)) {
      authRequests.push(body);
      if (host.authLocation) { res.statusCode = 302; res.setHeader('location', host.authLocation); return res.end(); }
      if (host.authStatus !== 200 || host.authBody !== null) return reply(host.authStatus, host.authBody ?? { error: 'refused' });
      return reply(200, { signature: '0x' + 'ab'.repeat(65) });
    }
    if (req.method === 'POST' && path === '/eth-call') return reply(200, { chain_id: body.chain_id, to: body.to, result: String(body.data || '').startsWith('0x313ce567') ? '0x' + (6n).toString(16).padStart(64, '0') : '0x' });
    if (req.method === 'POST') return reply(200, { success: true, result: '0x', chain_id: 8453 });
    if (path === '/wallets/1') { walletReads.push(path); if (host.walletStatus !== 200) return reply(host.walletStatus, { error: 'unavailable' }); }
    reply(200, { id: 1, address: HOSTED_WALLET });
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, pol, extra = {}) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, ...pol }));
  return { env: cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`), ...extra }), ledger: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);
const word = (v) => BigInt(v).toString(16).padStart(64, '0');

/* A mock Solana node: the USDC mint, and token accounts that exist only for the owners in `existing`. */
const SOL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SOL_ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const ATA_RENT = (128 + 165) * 6960; // 2,039,280 lamports for a classic token account
const R_FRESH = Keypair.generate().publicKey.toBase58();
const R_HAS = Keypair.generate().publicKey.toBase58();
const ataOf = (owner) => PublicKey.findProgramAddressSync(
  [new PublicKey(owner).toBuffer(), new PublicKey(SOL_TOKEN_PROGRAM).toBuffer(), new PublicKey(SOL_USDC).toBuffer()],
  new PublicKey(SOL_ATA_PROGRAM),
)[0].toBase58();
const existing = new Set([ataOf(R_HAS)]);
const solRpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const slot = { context: { slot: 1 } };
    if (method === 'getGenesisHash') return reply({ result: SOL_GENESIS });
    if (method === 'getAccountInfo') {
      if (params[0] === SOL_USDC) {
        const parsed = params[1]?.encoding === 'jsonParsed';
        return reply({ result: { ...slot, value: {
          data: parsed ? { program: 'spl-token', parsed: { type: 'mint', info: { decimals: 6, supply: '1000000000', isInitialized: true, mintAuthority: null, freezeAuthority: null } }, space: 82 } : [Buffer.alloc(82).toString('base64'), 'base64'],
          executable: false, lamports: 1461600, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 82,
        } } });
      }
      if (existing.has(params[0])) return reply({ result: { ...slot, value: { data: [Buffer.alloc(165).toString('base64'), 'base64'], executable: false, lamports: ATA_RENT, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 165 } } });
      return reply({ result: { ...slot, value: null } });
    }
    if (method === 'getMinimumBalanceForRentExemption') return reply({ result: ATA_RENT });
    return reply({ error: { code: -32601, message: `mock: ${method} not served` } });
  });
});
await new Promise((r) => solRpc.listen(0, '127.0.0.1', r));
const SOL_RPC = { AGENTWALLET_SOLANA_RPC_900: `http://127.0.0.1:${solRpc.address().port}` };

/* A paywall: 402 until a payment header arrives. The path chooses what it asks for. */
const paidWith = [];
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    const path = req.url.split('?')[0];
    res.setHeader('content-type', 'application/json');
    const header = req.headers['x-payment'] || req.headers['payment-signature'];
    if (header) { paidWith.push({ path, payment: json(Buffer.from(String(header), 'base64').toString('utf8')) }); res.statusCode = 200; return res.end(JSON.stringify({ ok: true })); }
    const accept = path.startsWith('/native') ? { scheme: 'exact', network: 'base', maxAmountRequired: '10000', payTo: SELLER, maxTimeoutSeconds: 300 }
      : path.startsWith('/sol-fresh') ? { scheme: 'exact', network: 'solana', maxAmountRequired: '1000000', asset: SOL_USDC, payTo: R_FRESH, maxTimeoutSeconds: 300 }
      : path.startsWith('/sol-has') ? { scheme: 'exact', network: 'solana', maxAmountRequired: '1000000', asset: SOL_USDC, payTo: R_HAS, maxTimeoutSeconds: 300 }
      : { scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } };
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [accept] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const WALL = `http://127.0.0.1:${paywall.address().port}`;
const pay = (p, extra = {}) => ({ name: 'pay_x402', arguments: { url: WALL + p, wallet_id: 1, ...extra } });
const quote = (p) => ({ name: 'quote_x402', arguments: { url: WALL + p } });

/* X. hosted x402 signing routes */
console.log('\nX. An answer from a hosted x402 signing route that proves no refusal keeps the line counted\n');

{
  const authOutcome = async (name, set) => {
    const p = policyEnv(name, { budget: { daily: '10' } }, { AGENTWALLET_MAX_AUTOPAY: '1' });
    Object.assign(host, set);
    const mark = authRequests.length;
    const r = await session(p.env, [pay('/cheap')], { preload: true });
    Object.assign(host, { authStatus: 200, authBody: null, authLocation: null });
    const lines = ledgerOf(p.ledger);
    return { text: String(r.out[0]), last: lines[lines.length - 1], lines, asked: authRequests.length - mark };
  };
  const counted = (o) => {
    assert.equal(o.asked, 1, 'the signing route was asked once');
    assert.equal(o.last?.kind, 'settle', JSON.stringify(o.lines).slice(0, 500));
    assert.equal(o.last?.outcome, 'unknown', JSON.stringify(o.last));
    assert.match(o.text, /stays counted/, o.text.slice(0, 400));
  };
  const e500 = await authOutcome('x-500', { authStatus: 500, authBody: { error: 'Authorization signing failed.' } });
  await check('HTTP 500 from the signing route: the reservation is settled as unknown, not voided', () => counted(e500));
  const e502 = await authOutcome('x-502', { authStatus: 502, authBody: '<html>bad gateway</html>' });
  await check('HTTP 502 with a proxy page for a body: the same', () => counted(e502));
  const e302 = await authOutcome('x-302', { authLocation: 'https://elsewhere.example/sign' });
  await check('a redirect from the signing route: the same', () => counted(e302));
  const eText = await authOutcome('x-text', { authStatus: 200, authBody: 'signed, thank you' });
  await check('HTTP 200 with a body that is not JSON: the same', () => counted(eText));
  const eSig = await authOutcome('x-sig', { authStatus: 200, authBody: { signature: '0x1234' } });
  await check('HTTP 200 with no valid signature in it: the same', () => counted(eSig));
  const refused = await authOutcome('x-403', { authStatus: 403, authBody: { error: 'above the per-transaction cap' } });
  await check('control: HTTP 403 is the host\'s refusal, and the reservation is voided', () => {
    assert.equal(refused.asked, 1);
    assert.equal(refused.last?.kind, 'void', JSON.stringify(refused.last));
  });
  const good = await authOutcome('x-ok', {});
  await check('control: a signed authorization is handed over and the line is settled as paid', () => {
    assert.equal(good.last?.kind, 'settle', JSON.stringify(good.lines).slice(0, 500));
    assert.equal(good.last?.outcome, 'paid', JSON.stringify(good.last));
    assert.equal(json(good.text)?.payment_made, true, good.text.slice(0, 400));
  });
}

/* R. a broadcast payment that may be live */
console.log('\nR. A broadcast x402 payment that failed after it may have gone out is remembered\n');

{
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_AUTOPAY_ASSETS: 'native' });
  const s = await open(env, { preload: true });

  // The host answers the send with a 500 that names the transaction it broadcast.
  host.sendStatus = 500; host.sendBody = { error: 'downstream write failed', tx_hash: H1 };
  let mark = sendRequests.length;
  const first = String(await s.call(pay('/native-a')));
  host.sendStatus = 200; host.sendBody = null;
  const second = json(await s.call(pay('/native-a')));
  await check('the failure names the transaction and says it is kept as the receipt', () => {
    assert.match(first, new RegExp(H1), first.slice(0, 500));
    assert.match(first, /receipt of this purchase/, first.slice(0, 600));
  });
  await check('an identical call sends that hash to the endpoint and no second transfer to the signer', () => {
    assert.equal(sendRequests.length - mark, 1, JSON.stringify(second).slice(0, 500));
    assert.equal(second?.tx_hash, H1, JSON.stringify(second).slice(0, 500));
    assert.equal(second?.authorization_reused, true);
    assert.equal(second?.payment_made, true);
    assert.equal(paidWith.filter((p) => p.path === '/native-a')[0]?.payment?.payload?.txHash, H1, JSON.stringify(paidWith));
  });

  // The host answers the send with a 500 that names nothing.
  host.sendStatus = 500; host.sendBody = { error: 'boom' };
  mark = sendRequests.length;
  const firstB = String(await s.call(pay('/native-b')));
  host.sendStatus = 200; host.sendBody = null;
  const secondB = json(await s.call(pay('/native-b')));
  await check('with no hash named, an identical call pays nothing more and says the earlier outcome is unknown', () => {
    assert.match(firstB, /stays counted/, firstB.slice(0, 500));
    assert.equal(sendRequests.length - mark, 1, JSON.stringify(secondB).slice(0, 500));
    assert.equal(secondB?.payment_made, false, JSON.stringify(secondB).slice(0, 500));
    assert.equal(secondB?.earlier_payment_outcome, 'unknown');
    assert.match(String(secondB?.error), /fresh_authorization/);
  });
  const thirdB = json(await s.call(pay('/native-b', { fresh_authorization: true })));
  await check('fresh_authorization pays that resource again', () => {
    assert.equal(sendRequests.length - mark, 2, JSON.stringify(thirdB).slice(0, 500));
    assert.equal(thirdB?.payment_made, true, JSON.stringify(thirdB).slice(0, 500));
  });

  // Control: the host refuses the send outright.
  host.sendStatus = 400; host.sendBody = { error: 'insufficient funds' };
  mark = sendRequests.length;
  await s.call(pay('/native-c'));
  host.sendStatus = 200; host.sendBody = null;
  const secondC = json(await s.call(pay('/native-c')));
  await s.close();
  await check('control: a send the host refused (HTTP 400) is not remembered, and the next call pays', () => {
    assert.equal(sendRequests.length - mark, 2, JSON.stringify(secondC).slice(0, 500));
    assert.equal(secondC?.payment_made, true, JSON.stringify(secondC).slice(0, 500));
    assert.equal(secondC?.authorization_reused, false);
  });
}

/* Q. the quote and the token-account rent */
console.log('\nQ. quote_x402 judges the token-account rent an SPL payment would pay\n');

{
  const dollars = policyEnv('q-dollars', { budget: { daily: '10' } }, SOL_RPC);
  const before = sendRequests.length;
  const r = await session(dollars.env, [quote('/sol-fresh'), pay('/sol-fresh'), quote('/sol-has')], { preload: true });
  const q = json(r.out[0]);
  await check('a recipient with no token account: the quote refuses over the rent, as pay_x402 does', () => {
    assert.equal(q?.would_pay, false, String(r.out[0]).slice(0, 600));
    assert.match(String((q?.refusals || []).join(' ')), /native_budget/, String(r.out[0]).slice(0, 600));
    assert.match(String(r.out[1]), /native_budget/, String(r.out[1]).slice(0, 600));
    assert.equal(sendRequests.length, before, 'nothing reached the signer');
  });
  await check('control: a recipient whose token account exists is quoted as payable', () => {
    assert.equal(json(r.out[2])?.would_pay, true, String(r.out[2]).slice(0, 600));
  });
  const counted = policyEnv('q-counted', { budget: { daily: '10' }, native_budget: { 900: { daily: '1' } } }, SOL_RPC);
  const r2 = await session(counted.env, [quote('/sol-fresh')], { preload: true });
  await check('control: with a native budget that holds the rent, the quote would pay and names the rent', () => {
    const q2 = json(r2.out[0]);
    assert.equal(q2?.would_pay, true, String(r2.out[0]).slice(0, 600));
    assert.match(String(q2?.token_account_rent), /0\.00203928/, String(r2.out[0]).slice(0, 600));
  });
}

/* C. the chain id */
console.log('\nC. A chain id is a whole number above zero\n');

{
  const p = policyEnv('c-chain', { native_budget: { 1: { daily: '0.001' } } });
  const transfer = (chain_id, amount = '1') => ({ name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, amount, chain_id } });
  const before = sendRequests.length;
  const r = await session(p.env, [
    transfer(0), transfer(-1),
    { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: -8453, value: '1' } },
    { name: 'transfer_token', arguments: { wallet_id: 1, token: USDC, to: PAYEE, amount: '1', chain_id: 0 } },
  ]);
  await check('transfer with chain_id 0 or -1, a send with -8453 and a token transfer with 0 are refused before the signer', () => {
    for (const out of r.out) assert.match(String(out), /above zero/, String(out).slice(0, 300));
    assert.equal(sendRequests.length, before, JSON.stringify(sendRequests.slice(before)));
    assert.equal(ledgerOf(p.ledger).filter((l) => l?.kind === 'spend').length, 0, JSON.stringify(ledgerOf(p.ledger)).slice(0, 400));
  });
  const r2 = await session(p.env, [transfer(1), transfer(1, '0.0001'), { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 0, value: '1' } }]);
  await check('control: chain 1 is held to its native budget, a transfer within it goes out on chain 1, and a send that names 0 still runs on the default chain', () => {
    assert.match(String(r2.out[0]), /native_budget/, String(r2.out[0]).slice(0, 300));
    const sent = sendRequests.slice(before);
    assert.equal(sent.length, 2, JSON.stringify(sent));
    assert.equal(sent[0].body.chain_id, 1);
    assert.equal(sent[1].body.chain_id, 8453);
  });
}

/* A. amounts */
console.log('\nA. An amount is bounded before any work is done on it\n');

{
  const s = await open(cleanEnv({ ...HOSTED }), { preload: true });
  const digits = '9'.repeat(3_000_000);
  const before = sendRequests.length;
  const timed = async (tool) => { const t = Date.now(); const out = String(await s.call(tool, 60000)); return { out, ms: Date.now() - t }; };
  const a = await timed({ name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, amount: digits, chain_id: 8453 } });
  const b = await timed({ name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: digits } });
  const c = await timed({ name: 'pay_x402', arguments: { url: WALL + '/cheap', wallet_id: 1, max_payment: digits } });
  const d = await timed({ name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: '1', gas_limit: digits } });
  await check('a three million digit amount, value, max_payment or gas_limit is refused by its length, at once', () => {
    assert.match(a.out, /at most 100 characters/, a.out.slice(0, 300));
    assert.match(b.out, /at most 78 digits/, b.out.slice(0, 300));
    assert.match(c.out, /at most 100 characters/, c.out.slice(0, 300));
    assert.match(d.out, /at most 78 digits/, d.out.slice(0, 300));
    for (const x of [a, b, c, d]) assert.ok(x.ms < 3000, `answered in ${x.ms} ms`);
    assert.equal(sendRequests.length, before);
  });
  const ok = String(await s.call({ name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, amount: '0.001', chain_id: 8453 } }));
  const max = String(await s.call({ name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: String((1n << 256n) - 1n) } }));
  await s.close();
  await check('control: an ordinary amount goes out, and so does the largest uint256 as a value', () => {
    assert.match(ok, /tx_hash/, ok.slice(0, 300));
    assert.match(max, /tx_hash/, max.slice(0, 300));
    assert.equal(sendRequests.length, before + 2);
  });
}

/* S. calldata to the hosted wallet's own address */
console.log('\nS. Calldata sent to a hosted wallet\'s own address is refused\n');

{
  const batch = '0xe9ae5c53' + word(1) + word(64) + word(0); // an execute call a delegated account would run as itself
  const send = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', ...(data ? { data } : {}), ...extra } });
  const allow = policyEnv('s-allow', { budget: { daily: '1' }, unknown_calls: 'allow' });
  let before = sendRequests.length;
  const r = await session(allow.env, [send(HOSTED_WALLET, batch), { name: 'sign_transaction', arguments: { wallet_id: 1, to: HOSTED_WALLET.toUpperCase().replace('0X', '0x'), chain_id: 8453, value: '0', data: batch } }]);
  await check('under a policy that allows unknown calls, a send and a sign to the wallet itself are refused before the signer', () => {
    assert.match(String(r.out[0]), /wallet's own address/, String(r.out[0]).slice(0, 400));
    assert.match(String(r.out[1]), /wallet's own address/, String(r.out[1]).slice(0, 400));
    assert.equal(sendRequests.length, before, JSON.stringify(sendRequests.slice(before)));
  });
  const none = await session(cleanEnv({ ...HOSTED }), [send(HOSTED_WALLET, batch)]);
  await check('with no policy set it is refused too', () => {
    assert.match(String(none.out[0]), /wallet's own address/, String(none.out[0]).slice(0, 400));
    assert.equal(sendRequests.length, before);
  });
  host.walletStatus = 503;
  const unread = await session(cleanEnv({ ...HOSTED }), [send(ROUTER, batch)]);
  host.walletStatus = 200;
  await check('when the wallet\'s address cannot be read, a call with calldata is refused and says why', () => {
    assert.match(String(unread.out[0]), /could not be read/, String(unread.out[0]).slice(0, 400));
    assert.equal(sendRequests.length, before);
  });
  const reads = walletReads.length;
  const other = await session(allow.env, [send(ROUTER, batch), send(ROUTER, batch), { name: 'transfer', arguments: { wallet_id: 1, to: HOSTED_WALLET, amount: '0', chain_id: 8453 } }]);
  await check('control: the same calldata to another contract goes out, the address is read once, and a send with no calldata to the wallet itself is not this refusal', () => {
    assert.match(String(other.out[0]), /tx_hash/, String(other.out[0]).slice(0, 400));
    assert.match(String(other.out[1]), /tx_hash/, String(other.out[1]).slice(0, 400));
    assert.doesNotMatch(String(other.out[2]), /wallet's own address/, String(other.out[2]).slice(0, 400));
    assert.equal(walletReads.length - reads, 1, 'one read of the wallet for two sends');
  });
  before = sendRequests.length;
  const opened = await session(cleanEnv({ ...HOSTED, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), [send(HOSTED_WALLET, batch)]);
  await check('control: with no policy and unlimited approvals opened by the operator, no guard is set and it goes out, as in local mode', () => {
    assert.match(String(opened.out[0]), /tx_hash/, String(opened.out[0]).slice(0, 400));
    assert.equal(sendRequests.length, before + 1);
  });
}

api.close(); paywall.close(); solRpc.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
