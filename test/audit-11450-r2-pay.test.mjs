/**
 * 1.14.50 regression tests for payments, quotes, listings and paywalls.
 *
 * W. While an approval is awaited the allowance alone is read, with growing
 *    pauses, so a payment stays well under the hosted calls a minute; and an
 *    answer names a figure only for the time it was read at. An earlier payment
 *    that settles meanwhile is found, whatever allowance it leaves behind.
 * Z. A token that changes an allowance only from 0 gets no approval over a
 *    standing one: the payment goes out under the allowance that covers it, or
 *    the answer says to set it to 0 first.
 * Q. quote_x402 counts the whole Permit2 approval in local mode, and leaves
 *    the budget out for a payment that would only be sent again.
 * D. discover_x402 takes a user name out of every spelling of a URL, and shows
 *    a symbol only for an address or a mint.
 * P. What can never be signed is refused before anybody is asked; an answer
 *    from another origin names it; a wrapped coin has no "exact" payment; the
 *    rent of a token account is named.
 * C. create_paywall asks the token for its decimals.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway one.
 *
 * Run: node test/audit-11450-r2-pay.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keccak256, parseTransaction } from 'viem';
import { summarize } from '../build/discovery.js';
import { WRAPPED_NATIVE } from '../build/wrapped-native.js';
import * as x402 from '../build/x402-payment.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const REDIRECTS = new URL('./helpers/loopback-resolve-preload.mjs', import.meta.url).href; // the real safeFetch, which follows a redirect
const dir = mkdtempSync(join(tmpdir(), 'agw-11450-r2-pay-'));
const json = (t) => { try { return JSON.parse(t); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const show = (o) => JSON.stringify(o).slice(0, 900);
const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');

const KEY = '0x' + '42'.repeat(32);
const WALLET = '0x1111111111111111111111111111111111111111';
const PAYEE = '0x5555555555555555555555555555555555555555';
const FACILITATOR = '0x00000000000000000000000000000000000000fa';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const USDT = '0xdac17f958d2ee523a2206206994597c13d831ec7';
const WETH = '0x4200000000000000000000000000000000000006';
const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SOL_PAYEE = '9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM';
const TOKEN18 = '0x1818181818181818181818181818181818181818';
const TOKEN6 = '0x0606060606060606060606060606060606060606';
const SILENT = '0x0707070707070707070707070707070707070707';

/*
 * One chain per test. `delay` is how long an approval takes to be mined; `mined` runs when one is.
 * `limit` is a number of calls a minute, in a window every accepted call renews. `deafAfter` leaves
 * a read of the allowance unanswered from that long after the first approval.
 */
const chains = new Map();
const chain = (name, more = {}) => { const c = { name, allowance: {}, used: new Set(), approvals: [], txs: 0, signed: [], calls: 0, limited: 0, asked: [], paywalls: [], delay: 200, ...more }; chains.set(name, c); return c; };
function approve(c, token, data) {
  const amount = BigInt('0x' + data.slice(74, 138));
  c.approvals.push({ token, spender: '0x' + data.slice(34, 74), amount, at: Date.now() });
  setTimeout(() => {
    // USDT: an allowance that is not 0 can only be set to 0.
    if (token === USDT && amount > 0n && (c.allowance[token] ?? 0n) > 0n) return;
    if (!c.never) { c.allowance[token] = amount; c.mined?.(); }
  }, c.delay);
}
/** What an eth_call answers; undefined leaves it unanswered. */
function ethCall(c, to, data) {
  to = to.toLowerCase();
  if (data.startsWith('0x313ce567')) return to === TOKEN18 || to === WETH ? word(18) : to === SILENT ? '0x' : word(6);
  if (data.startsWith('0xdd62ed3e')) return c.deafAfter && c.approvals[0] && Date.now() - c.approvals[0].at > c.deafAfter ? undefined : word(c.allowance[to] ?? 0n);
  if (data.startsWith('0x4fe02b44') && to === PERMIT2) {
    const at = BigInt('0x' + data.slice(74, 138));
    return word([...c.used].map(BigInt).filter((n) => n >> 8n === at).reduce((bits, n) => bits | (1n << (n & 255n)), 0n));
  }
  return '0x';
}

/* The hosted API: /<chain>/... */
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => { raw += d; });
  req.on('end', () => {
    const body = json(raw) || {};
    const [, name, ...rest] = req.url.split('?')[0].split('/');
    const c = chains.get(name);
    const path = '/' + rest.join('/');
    const reply = (o, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (c.limit) {
      if (Date.now() - (c.lastCall ?? 0) > 60_000) c.calls = 0;
      if (c.calls >= c.limit) { c.limited++; return reply({ error: 'Too many requests' }, 429); }
      c.lastCall = Date.now();
    }
    c.calls++;
    if (path === '/wallets/1/send') { approve(c, String(body.to).toLowerCase(), String(body.data)); return reply({ success: true, tx_hash: word(0xa000 + c.approvals.length), chain_id: body.chain_id }); }
    if (path === '/wallets/1/x402/permit2' || path === '/wallets/1/x402/authorize') { c.signed.push(body); return reply({ signature: '0x' + 'ab'.repeat(65) }); }
    if (path === '/approvals') { c.asked.push(body); return reply({ success: true, id: 7, expires_at: '2030-01-01' }); }
    if (path === '/x402/paywalls') { c.paywalls.push(body); return reply({ success: true, id: 3 }); }
    if (path === '/eth-call' && String(body.data).startsWith('0x4fe02b44') && c.failNonces > 0) { c.failNonces--; return reply({ error: 'the node is busy' }, 502); }
    if (path === '/eth-call' && c.onAllowance && String(body.data).startsWith('0xdd62ed3e')) { const now = word(c.allowance[String(body.to).toLowerCase()] ?? 0n); return c.onAllowance() ? reply({ result: now }) : reply({ error: 'bad gateway' }, 502); }
    if (path === '/eth-call') { const result = ethCall(c, String(body.to), String(body.data)); return result === undefined ? undefined : reply({ result }); }
    if (path === '/eth-get-code') return reply({ code: '0x' });
    reply({ id: 1, address: WALLET });
  });
});

/* The node of local mode: /<chain>/<chain id>/ */
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => { raw += d; });
  req.on('end', () => {
    const [, name, id] = req.url.split('/');
    const c = chains.get(name);
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + Number(id).toString(16));
        case 'eth_getTransactionCount': return ok('0x' + c.txs.toString(16));
        case 'eth_getCode': return ok(['0x420000000000000000000000000000000000000f', USDC, USDT, WETH].includes(String(m.params[0]).toLowerCase()) ? '0x6080' : '0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0xea60');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': { const t = parseTransaction(m.params[0]); c.txs++; approve(c, t.to.toLowerCase(), t.data); return ok(keccak256(m.params[0])); }
        case 'eth_call': return ok(ethCall(c, m.params[0].to, String(m.params[0].data || '')) ?? word(0));
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});

/* The shop: /<what>/<amount>/<anything>. It delivers for any payment header, unless <what> starts with "never". */
const usdc = { scheme: 'exact', network: 'base', asset: USDC, payTo: PAYEE, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } };
const upto = { ...usdc, scheme: 'upto', extra: { facilitatorAddress: FACILITATOR } };
const OFFERS = {
  upto, usdt: { ...upto, network: 'ethereum', asset: USDT }, exact: usdc, 'never-exact': usdc,
  'bad-domain': { ...usdc, extra: { name: 'Evil Name', version: '9' } },
  weth: { ...usdc, asset: WETH, extra: { name: 'Wrapped Ether', version: '1' } },
  solana: { ...usdc, network: 'solana', asset: MINT, payTo: SOL_PAYEE, extra: {} },
  big: { ...usdc, outputSchema: { junk: 'x'.repeat(40_000) } },
};
const handed = [];
const wall = createServer({ maxHeaderSize: 256 * 1024 }, (req, res) => {
  req.resume();
  req.on('end', () => {
    const [, what, amount] = req.url.split('?')[0].split('/');
    const header = req.headers['x-payment'] || req.headers['payment-signature'];
    const reply = (o, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (what === 'away' || what === 'around') { res.statusCode = 302; res.setHeader('location', (what === 'away' ? AWAY : SHOP) + '/open/1'); return res.end(); }
    if (what === 'open') return reply({ hello: 'from the shop' });
    if (header) { handed.push({ url: req.url, auth: json(Buffer.from(String(header), 'base64').toString('utf8'))?.payload }); if (!what.startsWith('never')) return reply({ delivered: true }); }
    reply({ x402Version: 1, error: 'payment required', accepts: [{ ...OFFERS[what], maxAmountRequired: amount }] }, 402);
  });
});
const other = createServer((req, res) => { req.resume(); res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ hello: 'from the other origin' })); });
for (const s of [api, node, wall, other]) await new Promise((r) => s.listen(0, '127.0.0.1', r));
const SHOP = `http://127.0.0.1:${wall.address().port}`;
const AWAY = `http://127.0.0.1:${other.address().port}`;
const pay = (path, extra = {}) => ({ name: 'pay_x402', arguments: { url: SHOP + path, wallet_id: 1, ...extra } });
const quote = (path) => ({ name: 'quote_x402', arguments: { url: SHOP + path } });
const nonceOf = (path) => handed.find((h) => h.url === path).auth.permit2Authorization.nonce;

let runs = 0;
const children = new Set();
/** One server on its own chain. `elicit` makes the client declare elicitation and accept every question. */
async function open(c, { local = false, env = {}, policy = null, elicit = false, preload = PRELOAD } = {}) {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  const ledger = join(dir, `ledger-${++runs}.jsonl`);
  const rpc = (id) => `http://127.0.0.1:${node.address().port}/${c.name}/${id}/`;
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_LEDGER: ledger, AGENTWALLET_PERMIT2_AUTO_APPROVE: '1' }, local
    ? { AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: rpc(8453), AGENTWALLET_RPC_1: rpc(1), AGENTWALLET_API_URL: 'http://127.0.0.1:9' }
    : { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}/${c.name}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }, env);
  if (policy) { e.AGENTWALLET_POLICY = join(dir, `policy-${runs}.json`); writeFileSync(e.AGENTWALLET_POLICY, JSON.stringify({ version: 1, ...policy })); }
  const child = spawn(process.execPath, ['--import', preload, INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  children.add(child);
  let buf = '';
  let stderr = '';
  let id = 0;
  let asked = 0;
  const pending = new Map();
  const write = (m) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = json(buf.slice(0, i)); buf = buf.slice(i + 1);
      if (m?.method === 'elicitation/create') { asked++; write({ id: m.id, result: { action: 'accept', content: { approve: true, approved: true, confirm: true } } }); } else { pending.get(m?.id)?.(m); pending.delete(m?.id); }
    }
  });
  const exited = new Promise((r) => child.on('exit', () => { children.delete(child); for (const done of pending.values()) done({ error: { message: `the server stopped: ${stderr.slice(-400)}` } }); r(); }));
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); write({ id: n, method, params }); return p; };
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: elicit ? { elicitation: {} } : {}, clientInfo: { name: 't', version: '1' } });
  write({ method: 'notifications/initialized', params: {} });
  return {
    call: async (tool) => { const r = await ask('tools/call', tool); const t = String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)); return json(t) ?? { text: t }; },
    asked: () => asked,
    spends: () => (existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json) : []).filter((l) => l.kind === 'spend').map((l) => l.amount),
    close: async () => { child.kill(); await exited; },
  };
}
const said = (r) => String(r?.error ?? r?.text ?? '');

/** An approval that is mined after 24 s, behind four earlier payments that are still live, through an API of 60 calls a minute. */
async function slowApproval() {
  const c = chain('slow', { allowance: { [USDC]: 10_000_000n }, delay: 24_000 });
  const s = await open(c);
  for (let i = 0; i < 4; i++) assert.equal((await s.call(pay(`/upto/100000/${i}`))).payment_made, true);
  c.allowance[USDC] = 0n;
  Object.assign(c, { calls: 0, limit: 60 });
  const r = await s.call(pay('/upto/600000/slow'));
  await s.close();
  await check('an approval mined after 24 s: the payment goes out, and it took well under 60 calls of the hosted API', () => {
    assert.equal(c.limited, 0, `${c.limited} calls were refused, ${show(r)}`);
    assert.equal(r.payment_made, true, show(r));
    assert.equal(c.approvals[0].amount, 1_000_000n);
    assert.ok(c.calls <= 30, `${c.calls} calls`);
  });
}

/** With twenty live payments before it, each of which needs a look at its nonce. */
async function manyBefore() {
  const c = chain('many', { allowance: { [USDC]: 10_000_000n }, delay: 6_000 });
  const s = await open(c);
  for (let i = 0; i < 20; i++) assert.equal((await s.call(pay(`/upto/1000${i}/many`))).payment_made, true);
  c.allowance[USDC] = 0n;
  for (let i = 0; i < 3; i++) c.used.add(nonceOf(`/upto/1000${i}/many`));
  Object.assign(c, { calls: 0, limit: 60 });
  const r = await s.call(pay('/upto/600000/many'));
  const calls = c.calls;
  await s.close();
  await check('behind 20 live payments as well, and those that have settled are not covered again', () => {
    assert.equal(r.payment_made, true, show(r));
    assert.ok(calls <= 30, `${calls} calls`);
    const all = [...Array(20)].reduce((sum, _, i) => sum + BigInt(`1000${i}`), 600_000n);
    assert.equal(c.approvals[0].amount, all - 10_000n - 10_001n - 10_002n);
  });
}

/** An earlier payment settles in the moment the approval is mined, before the allowance is read. */
async function settledMeanwhile() {
  const c = chain('meanwhile', { allowance: { [USDC]: 600_000n }, delay: 3_000 });
  const s = await open(c);
  const first = await s.call(pay('/upto/600000/first'));
  c.mined = () => { c.used.add(nonceOf('/upto/600000/first')); c.allowance[USDC] -= 600_000n; };
  const from = Date.now();
  const second = await s.call(pay('/upto/500000/second'));
  await s.close();
  await check('control: an earlier payment that settles while the approval is awaited is no longer waited for', () => {
    assert.equal(first.payment_made, true, show(first));
    assert.equal(second.payment_made, true, show(second));
    assert.equal(c.approvals[0].amount, 1_100_000n);
    assert.ok(Date.now() - from < 15_000);
  });
}

/** An earlier payment settles shortly after the approval is mined. `second` and `settles` name the later payment and the one that settles. */
async function settlesLate(name, title, { amounts = ['500000'], settles = 0, second = '500000', failNonces = 0, local = false } = {}) {
  const c = chain(name, { allowance: {}, delay: 2_500 });
  const s = await open(c, { local });
  c.allowance[USDC] = amounts.reduce((sum, a) => sum + BigInt(a), 0n);
  for (const [i, a] of amounts.entries()) assert.equal((await s.call(pay(`/upto/${a}/${name}-${i}`))).payment_made, true);
  c.mined = () => { c.failNonces = failNonces; setTimeout(() => { c.used.add(nonceOf(`/upto/${amounts[settles]}/${name}-${settles}`)); c.allowance[USDC] -= BigInt(amounts[settles]); }, 500); };
  const r = await s.call(pay(`/upto/${second}/${name}-late`));
  const spends = s.spends().length;
  await s.close();
  await check(title, () => { assert.equal(r.payment_made, true, show(r)); assert.equal(c.approvals.length, 1); assert.equal(spends, amounts.length + 1); });
}

/** The approval is mined late and a payment of the same price settles just before the last reading. */
async function lastReading() {
  const c = chain('last', { allowance: { [USDC]: 500_000n }, delay: 27_000 });
  const s = await open(c);
  assert.equal((await s.call(pay('/upto/500000/last-first'))).payment_made, true);
  c.mined = () => setTimeout(() => { c.used.add(nonceOf('/upto/500000/last-first')); c.allowance[USDC] -= 500_000n; }, 1_000);
  const r = await s.call(pay('/upto/500000/last-second'));
  await s.close();
  await check('the last reading always asks which earlier payments have settled', () => assert.equal(r.payment_made, true, show(r)));
}

/** An earlier payment settles between the reading of the allowance and the nonces, and the next reading fails. */
async function unreadAfterSettling() {
  const c = chain('stale', { allowance: { [USDC]: 500_000n }, never: true });
  const s = await open(c);
  assert.equal((await s.call(pay('/upto/500000/stale-first'))).payment_made, true);
  c.onAllowance = () => { if (!c.approvals.length) return true; if (c.settled) return false; c.settled = true; setTimeout(() => { c.used.add(nonceOf('/upto/500000/stale-first')); c.allowance[USDC] = 0n; }, 0); return true; };
  const r = await s.call(pay('/upto/500000/stale-second'));
  await s.close();
  await check('an allowance read before an earlier payment settled is not taken for cover after it', () => { assert.equal(r.payment_made, undefined, show(r)); assert.match(said(r), /could not be read \(|last reading of the allowance failed \(/, show(r)); assert.equal(c.signed.length, 1); });
}

/** The hosted API refuses every reading that comes after the approval. */
async function refusedReadings() {
  const c = chain('refusing', { delay: 1_000 });
  c.mined = () => { c.calls = 60; c.limit = 60; c.lastCall = Date.now(); };
  const s = await open(c);
  const r = await s.call(pay('/upto/600000/refusing'));
  await s.close();
  await check('where the API refuses the readings, the answer says so and does not blame the node', () => {
    assert.match(said(r), /34 s later the allowance could not be read \([^)]*Too many requests[^)]*\)\. This payment was not signed/, show(r));
    assert.equal(c.signed.length, 0);
  });
}

/** A node that answers for 9 s after the approval and then no more. */
async function silentNode() {
  const c = chain('silent', { allowance: { [USDC]: 100_000n }, never: true, deafAfter: 9_000 });
  const s = await open(c);
  const r = await s.call(pay('/upto/600000/silent'));
  await s.close();
  await check('a node that stops answering: its last figure is given with the time it is from', () => {
    const m = /and 34 s later the last reading of the allowance failed \([^)]+\)\. The last answer came (\d+) s after the approval was sent and was an allowance of 0\.1, below the 0\.6 needed\. This payment was not signed/.exec(said(r));
    assert.ok(m, show(r));
    assert.ok(Number(m[1]) >= 4 && Number(m[1]) <= 10, m[1]);
    assert.equal(c.signed.length, 0);
  });
}

try {
  console.log('\nW. Waiting for an approval (about 40 s)\n');
  const waits = [slowApproval(), manyBefore(), settledMeanwhile(), silentNode(), refusedReadings(), lastReading(), unreadAfterSettling(),
    settlesLate('equal', 'an earlier payment of the same price settles while the approval is awaited: the allowance reads as before, and the payment is made'),
    settlesLate('equal-local', 'so with a local key', { local: true }),
    settlesLate('unread', 'a nonce that could not be read is asked for again', { amounts: ['600000'], failNonces: 1 }),
    settlesLate('twelve', 'behind twelve live payments the one that settled is found, though eight are looked up at a time', { amounts: Array(12).fill('1000'), settles: 5 })].map((p) => p.catch((e) => check('a wait', () => { throw e; })));

  console.log('\nZ. A token that changes an allowance only from 0\n');
  {
    const c = chain('usdt', { allowance: { [USDT]: 1_000_000n } });
    const s = await open(c);
    const a = await s.call(pay('/usdt/600000/a'));
    const b = await s.call(pay('/usdt/500000/b'));
    await check('USDT on Ethereum: a payment the allowance covers by itself is made, with no approval, and the answer says what it shares', () => {
      assert.equal(a.payment_made, true, show(a));
      assert.equal(a.permit2_allowance_note, undefined);
      assert.equal(b.payment_made, true, show(b));
      assert.equal(c.approvals.length, 0);
      assert.match(String(b.permit2_allowance_note), /allowance of USDT on chain 1 is 1\.0\. It covers this payment by itself, but it is shared with earlier "upto" authorizations .* covering them all takes 1\.1\..*No approval was sent/, show(b));
    });
    c.allowance[USDT] = 300_000n;
    const short = await s.call(pay('/usdt/700000/c'));
    await check('one it does not cover is refused, with no approval and no ledger line, and the answer says to set the allowance to 0 first', () => {
      assert.equal(short.payment_made, false, show(short));
      assert.equal(short.permit2_approval_needed, true);
      assert.match(said(short), /While the allowance is 0, and until the approval after it is mined, the earlier "upto" authorizations that share it cannot be settled/);
      assert.match(said(short), /needs a Permit2 allowance of 1\.8\. The allowance is 0\.3 now, and USDT on chain 1 lets one that is not 0 be changed only to 0: call approve_permit2 with amount 0 first\. Nothing was approved or signed/, show(short));
      assert.equal(c.approvals.length, 0);
      assert.deepEqual(s.spends(), ['0.6', '0.5']);
    });
    const again = await s.call(pay('/usdt/600000/a'));
    await check('and so does the answer for a live payment the allowance no longer covers', () => assert.match(said(again), /call approve_permit2 with amount 0 \(USDT lets an allowance that is not 0 be changed only to 0\) and, once that is mined, with amount 1\.1, which covers/, show(again)));
    const zero = await s.call({ name: 'approve_permit2', arguments: { wallet_id: 1, token: USDT, chain_id: 1, amount: '0' } });
    await sleep(400);
    const now = await s.call(pay('/usdt/700000/c'));
    await s.close();
    await check('once the allowance is 0, the payment approves what all of them need and goes out', () => {
      assert.match(show(zero), /tx_hash/);
      assert.equal(now.payment_made, true, show(now));
      assert.deepEqual(c.approvals.map((x) => x.amount), [0n, 1_800_000n]);
    });
    await check('of the registry only USDT on Ethereum is such a token', () => {
      const marked = x402.KNOWN_ASSETS.filter((k) => x402.approvesFromZeroOnly(k.chainId, k.address.startsWith('0x') ? k.address.toUpperCase().replace('0X', '0x') : k.address));
      assert.deepEqual(marked.map((k) => [k.chainId, k.address]), [[1, USDT]]);
    });
  }
  {
    const c = chain('by-hand', { allowance: { [USDT]: 300_000n } });
    const s = await open(c, { env: { AGENTWALLET_PERMIT2_AUTO_APPROVE: '0' } });
    const short = await s.call(pay('/usdt/600000/hand'));
    c.allowance[USDT] = 0n;
    const none = await s.call(pay('/usdt/600000/hand'));
    await s.close();
    await check('without automatic approval the answer names the 0 too, and only where the allowance is not 0', () => {
      assert.match(said(short), /Call approve_permit2 once for this token.*The allowance is 0\.3 now, .* call approve_permit2 with amount 0 first\./, show(short));
      assert.match(said(none), /Call approve_permit2 once for this token/, show(none));
      assert.doesNotMatch(said(none), /amount 0 first/);
    });
  }
  {
    const c = chain('usdc', { allowance: { [USDC]: 1_000_000n } });
    const s = await open(c);
    await s.call(pay('/upto/600000/a'));
    const b = await s.call(pay('/upto/500000/b'));
    await s.close();
    await check('control: for any other token the approval over a standing allowance still covers them all', () => { assert.equal(b.payment_made, true, show(b)); assert.deepEqual(c.approvals.map((x) => x.amount), [1_100_000n]); assert.equal(b.permit2_allowance_note, undefined); });
  }

  {
    const c = chain('usdt-cap', { allowance: { [USDT]: 600_000n } });
    const s = await open(c, { local: true, env: { AGENTWALLET_MAX_TX_TOKEN: '1' } });
    const first = await s.call(pay('/usdt/600000/first'));
    const q = await s.call(quote('/usdt/700000/next'));
    const p = await s.call(pay('/usdt/700000/next'));
    const shared = await s.call(pay('/usdt/500000/shared'));
    c.used.add(nonceOf('/usdt/600000/first')); c.used.add(nonceOf('/usdt/500000/shared'));
    c.allowance[USDT] = 300_000n;
    const alone = await s.call(pay('/usdt/700000/next'));
    await s.close();
    await check('local key: where the approval that has to follow is above the cap, nobody is told to set the allowance to 0', () => {
      assert.equal(first.payment_made, true, show(first));
      assert.equal(q.would_pay, false, show(q));
      for (const t of [q.refusals.join(' '), said(p)]) { assert.match(t, /AGENTWALLET_MAX_TX_TOKEN.*The amount is the Permit2 approval of 1\.3 USDT/, t); assert.doesNotMatch(t, /amount 0/, t); }
      assert.equal(shared.payment_made, true, show(shared));
      assert.match(shared.permit2_allowance_note, /No approval was sent/); assert.doesNotMatch(shared.permit2_allowance_note, /amount 0/);
      assert.equal(c.approvals.length, 0);
    });
    await check('control: with nothing live and room under the cap the answer says to, and names no earlier authorization', () => { assert.match(said(alone), /amount 0 first/, show(alone)); assert.doesNotMatch(said(alone), /cannot be settled/); });
  }

  console.log('\nQ. What quote_x402 counts\n');
  {
    const c = chain('quote-lists');
    const s = await open(c, { local: true, policy: { recipients: { allow: [PAYEE] } } });
    const q = await s.call(quote('/upto/600000/lists'));
    const p = await s.call(pay('/upto/600000/lists'));
    c.allowance[USDC] = 600_000n;
    const q2 = await s.call(quote('/upto/600000/lists'));
    await s.close();
    await check('local key: where recipients.allow leaves the Permit2 contract out, the quote refuses the approval as the payment does', () => {
      assert.match(said(p), /recipients\.allow/, show(p));
      assert.equal(q.would_pay, false, show(q)); assert.match(q.refusals.join(' '), /recipients\.allow.*That is the Permit2 approval pay_x402 would send first/);
      assert.equal(q2.would_pay, true, show(q2));
    });
  }
  {
    const c = chain('quote-cap');
    const s = await open(c, { local: true, env: { AGENTWALLET_MAX_TX_TOKEN: '1' } });
    const before = await s.call(quote('/upto/600000/one'));
    const one = await s.call(pay('/upto/600000/one'));
    const q0 = await s.call(quote('/upto/500000/fits'));
    const p0 = await s.call(pay('/upto/500000/fits'));
    const approvalsThen = c.approvals.length;
    c.used.add(nonceOf('/upto/500000/fits')); c.allowance[USDC] = 500_000n;
    const q = await s.call(quote('/upto/600000/two'));
    const p = await s.call(pay('/upto/600000/two'));
    await check('local key: a payment the allowance covers by itself goes out under it where an approval for them all is above AGENTWALLET_MAX_TX_TOKEN', () => {
      assert.equal(q0.would_pay, true, show(q0)); assert.match(q0.needs_permit2_allowance, /No approval would be sent, because one that covers them all is above AGENTWALLET_MAX_TX_TOKEN/);
      assert.equal(p0.payment_made, true, show(p0)); assert.match(p0.permit2_allowance_note, /covering them all takes 1\.1\..*because one that covers them all is above AGENTWALLET_MAX_TX_TOKEN/);
      assert.equal(approvalsThen, 1);
    });
    await check('local key: otherwise an approval that is above the cap as a whole is a refusal in the quote, as it is in the payment', () => {
      assert.equal(one.payment_made, true, show(one));
      assert.match(said(p), /AGENTWALLET_MAX_TX_TOKEN/, show(p));
      assert.equal(q.would_pay, false, show(q));
      assert.match(q.refusals.join(' '), /AGENTWALLET_MAX_TX_TOKEN.*The amount is the Permit2 approval of 1\.2 USDC that pay_x402 would send first: this payment \(at most 0\.6\) shares one allowance with earlier/, show(q.refusals));
      assert.match(q.needs_permit2_allowance, /AGENTWALLET_MAX_TX_TOKEN holds for that approval as a whole\. The allowance is 0\.5 USDC now, and 1\.2 USDC is needed\./, q.needs_permit2_allowance);
    });
    c.used.add(nonceOf('/upto/600000/one')); c.allowance[USDC] = 0n;
    const q2 = await s.call(quote('/upto/600000/two'));
    const p2 = await s.call(pay('/upto/600000/two'));
    const q3 = await s.call(quote('/upto/100000/three'));
    await s.close();
    await check('control: with nothing live, or the earlier payment settled, the quote would pay and so does the payment', () => {
      assert.equal(before.would_pay, true, show(before));
      assert.equal(q2.would_pay, true, show(q2)); assert.equal(p2.payment_made, true, show(p2));
      assert.equal(q3.would_pay, true, show(q3));
      assert.equal(c.approvals.length, 2, 'a quote approved something');
    });
  }
  {
    const c = chain('quote-usdt', { allowance: { [USDT]: 300_000n } });
    const s = await open(c, { local: true });
    const q = await s.call(quote('/usdt/600000/q'));
    c.allowance[USDT] = 700_000n;
    const fine = await s.call(quote('/usdt/600000/q'));
    await s.close();
    await check('local key: a standing USDT allowance that is too small is a refusal in the quote, and one that is enough is none', () => {
      assert.equal(q.would_pay, false, show(q)); assert.match(q.refusals.join(' '), /Call approve_permit2 with amount 0 first/);
      assert.equal(fine.would_pay, true, show(fine)); assert.match(fine.needs_permit2_allowance, /is 0\.7 USDT now, which is enough/);
    });
  }
  {
    const s = await open(chain('quote-hosted'));
    const q = await s.call(quote('/upto/600000/h'));
    const sol = await s.call(quote('/solana/1000/h'));
    const evm = await s.call(quote('/exact/1000/h'));
    await s.close();
    await check('hosted wallet: the quote says what the approval covers, and that it did not count it', () => {
      assert.equal(q.would_pay, true, show(q));
      assert.match(q.needs_permit2_allowance, /those of the wallet's earlier "upto" authorizations.*names no wallet, so it does not read the allowance or count those earlier ones/, q.needs_permit2_allowance);
    });
    await check('hosted wallet, no policy: a quote of a Solana token payment names the rent of a new token account', () => {
      assert.equal(sol.would_pay, true, show(sol));
      assert.match(String(sol.token_account_rent), /If the recipient has no token account.*about 0\.002 SOL.*did not read/, show(sol));
    });
    await check('control: a quote on an EVM chain names none', () => { assert.equal(evm.would_pay, true, show(evm)); assert.equal(evm.token_account_rent, undefined); });
  }
  {
    const s = await open(chain('budget'), { local: true, policy: { budget: { daily: '0.015' } } });
    const first = await s.call(pay('/never-exact/10000/x'));
    const q = await s.call(quote('/never-exact/10000/x'));
    const again = await s.call(pay('/never-exact/10000/x'));
    const elsewhere = await s.call(quote('/never-exact/10000/y'));
    const spends = s.spends();
    await s.close();
    await check('local key: a payment that would only be sent again is not held to the budget by the quote either', () => {
      assert.equal(first.ledger_seq, 1, show(first));
      assert.equal(again.authorization_reused, true, show(again));
      assert.deepEqual(spends, ['0.01']);
      assert.equal(q.would_pay, true, show(q));
      assert.match(String(q.live_authorizations), /pay_x402 would send the authorization signed for exactly this requirement \d+ s ago \(valid until .*\) again\. That signs and spends nothing new/, show(q));
    });
    await check('control: a new payment is still held to it', () => { assert.equal(elsewhere.would_pay, false); assert.match(elsewhere.refusals.join(' '), /budget of 0\.015 would be exceeded/); assert.equal(elsewhere.live_authorizations, undefined); });
  }
  {
    const s = await open(chain('budget-hosted'), { policy: { budget: { daily: '0.015' } } });
    await s.call(pay('/never-exact/10000/x'));
    const q = await s.call(quote('/never-exact/10000/x'));
    await s.close();
    await check('hosted: the quote names the wallet that would only send it again, and judges a new payment for the others', () => {
      assert.match(String(q.live_authorizations), /^Wallet 1: pay_x402 would send the authorization signed for exactly this requirement/, show(q));
      assert.equal(q.would_pay, false);
    });
  }

  console.log('\nD. What discover_x402 shows\n');
  {
    const item = (more) => summarize({ resource: 'https://shop.example/', accepts: [{ scheme: 'exact', network: 'base', asset: USDC, amount: '10000' }], ...more });
    await check('a user name in a text is taken out however the URL is spelled', () => {
      for (const u of ['https:/u:secret@h.example/x', 'https:u:secret@h.example/x', 'https:\\\\u:secret@h.example/x', 'https:\\u:secret@h.example/x', 'https://u"secret@h.example/x', "https://u'secret@h.example/x", 'https://<secret>@h.example/x', 'HTTPS:////secret@h.example/x', 'https://secret@secret@h.example/x', 'https://shop.example,https:secret@h.example/x', 'x://secret@h.example/x']) {
        const d = item({ description: `see ${u} now` }).description;
        assert.doesNotMatch(d, /secret/, u);
        assert.match(d, /h\.example\/x now$/, `${u}: ${d}`);
      }
    });
    await check('control: text with no such URL in it is shown as it is', () => {
      for (const t of ['write to help@shop.example', 'https://shop.example/@us and https://shop.example/a?mail=a@b.example', 'see https: a@b.example', '<a href="https://shop.example/">me@shop.example</a>', 'ratio 1:2@3, http:// and https:']) assert.equal(item({ description: t }).description, t);
    });
    await check('control: a text of 4 MB is read in well under a second', () => {
      for (const t of ['http:'.repeat(800_000), 'https://'.repeat(500_000), '@'.repeat(4_000_000), 'https:' + 'a'.repeat(4_000_000), 'https:' + '/'.repeat(4_000_000)]) { const from = performance.now(); item({ description: t }); assert.ok(performance.now() - from < 2000, t.slice(0, 12)); }
    });
    const asset = (network, a) => item({ accepts: [{ scheme: 'exact', network, asset: a, amount: '1' }] }).prices[0].asset;
    await check('a word of the seller is no symbol: only an address or a mint of the chain is an asset', () => {
      for (const [n, a] of [['base', 'USDC'], ['base', 'usdc'], ['solana', 'USDC'], ['base', MINT], ['solana', USDC], ['base', USDC + ' (USDC)'], ['mystery-chain', 'USDC'], ['base', 'WETH']]) assert.equal(asset(n, a), 'unrecognized asset', `${n} ${a}`);
    });
    await check('control: known contracts have their symbol, others their address, and no asset is the coin', () => {
      assert.equal(asset('base', USDC), 'USDC'); assert.equal(asset('ethereum', USDT), 'USDT'); assert.equal(asset('solana', MINT), 'USDC');
      assert.equal(asset('base', TOKEN18), TOKEN18); assert.equal(asset('solana', SOL_PAYEE), SOL_PAYEE); assert.equal(asset('mystery-chain', USDC), USDC); assert.equal(asset('mystery-chain', MINT), MINT);
      assert.equal(asset('base', undefined), 'native'); assert.equal(asset('mystery-chain', undefined), 'native');
    });
  }

  console.log('\nP. What pay_x402 refuses and reports\n');
  {
    const c = chain('owner');
    const s = await open(c);
    const evil = await s.call(pay('/bad-domain/2000000/a'));
    const big = await s.call(pay('/big/2000000/a'));
    await check('an over-cap payment that can never be signed sends the owner no approval request', () => {
      assert.match(said(evil), /declared EIP-712 domain "Evil Name"/, show(evil));
      assert.match(said(big), /nothing above \d+ bytes is signed/, show(big));
      assert.deepEqual(c.asked, []);
    });
    c.asked = [];
    const good = await s.call(pay('/exact/2000000/a'));
    const small = await s.call(pay('/exact/500000/a'));
    await s.close();
    await check('control: one that can be signed is asked about as before, and one under the cap is paid', () => {
      assert.equal(good.approval_pending, true, show(good)); assert.equal(c.asked.length, 1); assert.equal(c.asked[0].value, '2000000');
      assert.equal(small.payment_made, true, show(small));
    });
  }
  {
    const c = chain('human');
    const s = await open(c, { policy: { approval: { above: '0.1' } }, elicit: true });
    const evil = await s.call(pay('/bad-domain/500000/a'));
    const before = s.asked();
    const good = await s.call(pay('/exact/500000/a'));
    await check('nor is the human at the client asked about one, and a good one is asked about and paid', () => {
      assert.match(said(evil), /declared EIP-712 domain/, show(evil)); assert.equal(before, 0);
      assert.equal(good.payment_made, true, show(good)); assert.equal(s.asked(), 1);
    });
    await s.close();
  }
  {
    const s = await open(chain('redirect'), { preload: REDIRECTS });
    const away = await s.call(pay('/away/1'));
    const around = await s.call(pay('/around/1'));
    const plain = await s.call(pay('/open/1'));
    await s.close();
    await check('an answer that came from another origin names it', () => {
      assert.equal(away.status, 200, show(away)); assert.equal(away.response?.hello, 'from the other origin');
      assert.equal(away.final_url, AWAY + '/open/1', show(away));
      assert.match(String(away.note), /redirected to another origin \(http:\/\/127\.0\.0\.1:\d+\)/);
    });
    await check('control: a redirect inside the origin, and no redirect, carry no such note', () => { for (const r of [around, plain]) { assert.equal(r.response?.hello, 'from the shop', show(r)); assert.equal('final_url' in r || 'note' in r, false, show(r)); } });
  }
  {
    const c = chain('weth');
    const s = await open(c, { env: { AGENTWALLET_AUTOPAY_ASSETS: `8453:${WETH}` } });
    const q = await s.call(quote('/weth/10000/a'));
    const p = await s.call(pay('/weth/10000/a'));
    await s.close();
    await check('an "exact" payment in WETH is refused by the quote and by the payment, and nothing is signed or recorded', () => {
      assert.equal(q.would_pay, false, show(q)); assert.match(q.refusals.join(' '), /WETH on chain 8453 does not implement EIP-3009/);
      assert.match(said(p), /WETH on chain 8453 does not implement EIP-3009/, show(p));
      assert.equal(c.signed.length, 0); assert.deepEqual(s.spends(), []);
    });
    await check('so is one in the wrapped coin of any other chain', () => { for (const [id, w] of Object.entries(WRAPPED_NATIVE)) assert.equal(x402.assetSupportsExact(Number(id), w.address), false, id); });
    await check('control: USDC, and a token that is not known, are not refused for it', () => { for (const k of x402.KNOWN_ASSETS.filter((a) => a.symbol === 'USDC')) assert.equal(x402.assetSupportsExact(k.chainId, k.address), true); assert.equal(x402.assetSupportsExact(8453, TOKEN18), true); assert.equal(x402.assetSupportsExact(1, WETH), true); });
  }

  console.log('\nC. The decimals of a paywall\n');
  {
    const c = chain('paywall');
    const s = await open(c);
    const make = async (more) => { const n = c.paywalls.length; const r = await s.call({ name: 'create_paywall', arguments: { wallet_id: 1, name: 'p', amount: '0.05', chain_id: 8453, resource_url: 'https://shop.example/a', ...more } }); return { r, sent: c.paywalls[n] }; };
    const eighteen = await make({ token_address: TOKEN18 });
    const wrong = await make({ token_address: TOKEN18, token_decimals: 6 });
    const silent = await make({ token_address: SILENT });
    await check('a token outside the registry is asked for its decimals, and a figure that disagrees is refused', () => {
      assert.equal(eighteen.sent?.amount, '50000000000000000', show(eighteen)); assert.equal(eighteen.sent.token_decimals, 18);
      assert.equal(wrong.sent, undefined, show(wrong)); assert.match(said(wrong.r), /has 18 decimals; refusing to scale the price/);
    });
    await check('one that does not answer needs token_decimals', () => { assert.equal(silent.sent, undefined, show(silent)); assert.match(said(silent.r), /could not be read from its contract.*Pass token_decimals.*Nothing was created/); });
    const control = [
      [{ token_address: SILENT, token_decimals: 24 }, '50000000000000000000000', 24], [{ token_address: TOKEN18, token_decimals: 18 }, '50000000000000000', 18], [{ token_address: TOKEN6 }, '50000', 6],
      [{ token_address: USDC }, '50000', 6], [{ token_address: WETH }, '50000000000000000', 18], [{ token_type: 'native' }, '50000000000000000', 18],
      [{ token_type: 'spl', chain_id: 900, token_address: MINT }, '50000', 6], [{ token_type: 'spl', chain_id: 900, token_address: SOL_PAYEE }, '50000', 6], [{ token_type: 'spl', chain_id: 900, token_address: SOL_PAYEE, token_decimals: 9 }, '50000000', 9],
    ];
    const made = [];
    for (const [args] of control) made.push(await make(args));
    await s.close();
    await check('control: every other paywall is created at the scale it had', () => control.forEach(([args, amount, decimals], i) => { assert.equal(made[i].sent?.amount, amount, show([args, made[i]])); assert.equal(made[i].sent.token_decimals, decimals); }));
  }
  await Promise.all(waits);
} catch (e) {
  failed++;
  console.log(`  FAIL  ${e.stack}`);
} finally {
  for (const c of children) c.kill();
  for (const s of [api, node, wall, other]) { s.close(); s.closeAllConnections?.(); }
  await sleep(200);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
console.log(`\naudit-11450-r2-pay: ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 3000).unref();
