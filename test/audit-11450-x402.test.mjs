/**
 * 1.14.50 regression tests for x402 payments.
 *
 * U. "upto" payments with AGENTWALLET_PERMIT2_AUTO_APPROVE=1: the payments
 *    that share a Permit2 allowance go one at a time, the allowance covers all
 *    that can still be settled and never more, and nothing is signed until the
 *    node shows it.
 * R. A live "upto" authorization is not sent again when the allowance no
 *    longer covers it, unless Permit2 has used its nonce.
 * L. A spend whose ledger line would be too long is refused by the quote and
 *    by the payment alike, before a human is asked.
 * D. discover_x402 shows no user name or password of a URL, and the decimals
 *    of a mint only on a Solana chain.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway one.
 *
 * Run: node test/audit-11450-x402.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keccak256, parseTransaction } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { discover, summarize } from '../build/discovery.js';
import { Ledger } from '../build/ledger.js';
import { lookupTrustedDecimals, parseDecimalPins } from '../build/x402-payment.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11450-x402-'));
const json = (t) => { try { return JSON.parse(t); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (cond, ms = 15000) => { const end = performance.now() + ms; while (!cond()) { if (performance.now() > end) throw new Error('the awaited state was not reached'); await sleep(10); } };
const show = (o) => JSON.stringify(o).slice(0, 900);
const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');

const KEY = '0x' + '42'.repeat(32);
const WALLET = '0x1111111111111111111111111111111111111111';
const PAYEE = '0x5555555555555555555555555555555555555555';
const FACILITATOR = '0x00000000000000000000000000000000000000fa';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const USDBC = '0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca';
const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

/* One chain per test. mine: 'ok' (after a delay), 'revert', or 'stuck' (no read of the allowance is answered after the approval). */
const chains = new Map();
const chain = (name, more = {}) => { const c = { name, allowance: {}, used: new Set(), approvals: [], txs: 0, signed: [], mine: {}, delay: 300, ...more }; chains.set(name, c); return c; };
/** Approvals are mined in the order they were sent. */
function approve(c, token, data) {
  const amount = BigInt('0x' + data.slice(74, 138));
  c.approvals.push({ token, spender: '0x' + data.slice(34, 74), amount });
  c.queue = (c.queue ?? Promise.resolve()).then(() => sleep(c.delay)).then(() => { if (!c.mine[token]) c.allowance[token] = amount; });
}
/** What an eth_call answers; undefined leaves it unanswered. */
function ethCall(c, to, data) {
  to = to.toLowerCase();
  if (data.startsWith('0x313ce567')) return word(6);
  if (data.startsWith('0xdd62ed3e')) return c.mine[to] === 'stuck' && c.approvals.some((a) => a.token === to) ? undefined : word(c.allowance[to] ?? 0n);
  if (data.startsWith('0x4fe02b44') && to === PERMIT2) {
    if (c.noNonces) return '0x';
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
    if (path === '/wallets/1/send') { approve(c, String(body.to).toLowerCase(), String(body.data)); return reply({ success: true, tx_hash: word(0xa000 + c.approvals.length), chain_id: 8453 }); }
    if (path === '/wallets/1/x402/permit2') { c.signed.push({ ...body, allowance: c.allowance[String(body.asset).toLowerCase()] ?? 0n, at: Date.now() }); return reply({ signature: '0x' + 'ab'.repeat(65) }); }
    if (path === '/wallets/1/x402/authorize') { c.signed.push(body); return reply({ signature: '0x' + 'ab'.repeat(65) }); }
    if (path === '/eth-call') { const result = ethCall(c, String(body.to), String(body.data)); return result === undefined ? undefined : reply({ result }); }
    if (path === '/eth-get-code') return reply({ code: '0x' });
    reply({ id: 1, address: WALLET });
  });
});

/* The node of local mode: /<chain>/ */
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => { raw += d; });
  req.on('end', () => {
    const c = chains.get(req.url.split('/')[1]);
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x2105');
        case 'eth_getTransactionCount': return ok('0x' + c.txs.toString(16));
        case 'eth_getCode': return ok(['0x420000000000000000000000000000000000000f', USDC].includes(String(m.params[0]).toLowerCase()) ? '0x6080' : '0x');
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

/* A paywall that delivers for any payment header: /<amount>/<token>/<anything>, or /exact/... */
const handed = [];
const wall = createServer({ maxHeaderSize: 256 * 1024 }, (req, res) => {
  req.resume();
  req.on('end', () => {
    const [, amount, token] = req.url.split('?')[0].split('/');
    const header = req.headers['x-payment'] || req.headers['payment-signature'];
    res.setHeader('content-type', 'application/json');
    if (header) { handed.push({ url: req.url, auth: json(Buffer.from(String(header), 'base64').toString('utf8'))?.payload?.permit2Authorization }); return res.end(JSON.stringify({ delivered: true })); }
    res.statusCode = 402;
    const accept = { network: 'base', asset: token === 'usdbc' ? USDBC : USDC, payTo: PAYEE, maxTimeoutSeconds: 300 };
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [amount === 'exact'
      ? { ...accept, scheme: 'exact', maxAmountRequired: '600000', extra: { name: 'USD Coin', version: '2' } }
      : { ...accept, scheme: 'upto', maxAmountRequired: amount, extra: { facilitatorAddress: FACILITATOR } }] }));
  });
});
for (const s of [api, node, wall]) await new Promise((r) => s.listen(0, '127.0.0.1', r));
const SHOP = `http://127.0.0.1:${wall.address().port}`;
const pay = (path, extra = {}) => ({ name: 'pay_x402', arguments: { url: SHOP + path, wallet_id: 1, ...extra } });
const quote = (path) => ({ name: 'quote_x402', arguments: { url: SHOP + path } });
const handedAt = (path) => handed.filter((h) => h.url === path);

let runs = 0;
const children = new Set();
/** One server on its own chain. `elicit` makes the client declare elicitation and answer with what it returns. */
async function open(c, { local = false, env = {}, policy = null, elicit = null } = {}) {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  const ledger = join(dir, `ledger-${++runs}.jsonl`);
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_LEDGER: ledger, AGENTWALLET_PERMIT2_AUTO_APPROVE: '1' }, local
    ? { AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `http://127.0.0.1:${node.address().port}/${c.name}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9' }
    : { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}/${c.name}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }, env);
  if (policy) { e.AGENTWALLET_POLICY = join(dir, `policy-${runs}.json`); writeFileSync(e.AGENTWALLET_POLICY, JSON.stringify({ version: 1, ...policy })); }
  const child = spawn(process.execPath, ['--import', PRELOAD, INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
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
      if (m?.method === 'elicitation/create') { asked++; write({ id: m.id, result: elicit() }); } else { pending.get(m?.id)?.(m); pending.delete(m?.id); }
    }
  });
  const exited = new Promise((r) => child.on('exit', () => { children.delete(child); for (const done of pending.values()) done({ error: { message: `the server stopped: ${stderr.slice(-400)}` } }); r(); }));
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); write({ id: n, method, params }); return Object.assign(p, { n }); };
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: elicit ? { elicitation: {} } : {}, clientInfo: { name: 't', version: '1' } });
  write({ method: 'notifications/initialized', params: {} });
  const call = (tool) => {
    const p = ask('tools/call', tool);
    const read = p.then((r) => { const t = String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)); return json(t) ?? { text: t }; });
    return Object.assign(read, { cancel: () => write({ method: 'notifications/cancelled', params: { requestId: p.n, reason: 'test' } }) });
  };
  return {
    call, asked: () => asked,
    lines: () => (existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json) : []).map((l) => (l.kind === 'spend' ? `spend ${l.amount}` : `${l.outcome} ${l.ref}`)),
    close: async () => { child.kill(); await exited; },
  };
}
const said = (r) => String(r?.error ?? r?.text ?? '');
const sum = (list) => list.reduce((a, b) => a + b, 0n);

/** Two payments at one moment, for two resources. */
async function together(c, mode) {
  const s = await open(c, { ...mode, env: { AGENTWALLET_MAX_TX_TOKEN: '2', ...mode.env } });
  const tag = `/usdc/${c.name}`;
  const [a, b] = await Promise.all([s.call(pay(`/900000${tag}`)), s.call(pay(`/500000${tag}`))]);
  await c.queue;
  const lines = s.lines();
  await s.close();
  const auths = [...handedAt(`/900000${tag}`), ...handedAt(`/500000${tag}`)].map((h) => BigInt(h.auth.permitted.amount));
  const where = mode.local ? 'local key' : 'hosted wallet';
  await check(`${where}: two payments at once are both handed over, and the allowance covers the sum of the two`, () => {
    assert.equal(a.payment_made, true, show(a)); assert.equal(b.payment_made, true, show(b));
    assert.equal(sum(auths), 1_400_000n);
    assert.ok(c.allowance[USDC] >= sum(auths), `allowance ${c.allowance[USDC]}`);
  });
  await check(`${where}: no approval is above what the payments need, each goes to Permit2, and each payment is one ledger line`, () => {
    for (const x of c.approvals) { assert.ok(x.amount <= 1_400_000n, String(x.amount)); assert.equal(x.spender, PERMIT2); }
    assert.equal(c.approvals.length, 2);
    assert.deepEqual(lines.filter((l) => l.startsWith('spend')).sort(), ['spend 0.5', 'spend 0.9']);
  });
  await check(`${where}: the result says what the second approval was for`, () => assert.deepEqual([a, b].map((r) => r.permit2_approval_amount).includes('1.4'), true, show([a.permit2_approval_amount, b.permit2_approval_amount])));
}

/** Approvals that never count: one that fails on chain, and a node that stops answering. Two tokens of one server, side by side. */
async function neverThere() {
  const c = chain('never', { mine: { [USDC]: 'revert', [USDBC]: 'stuck' }, allowance: { [USDC]: 100_000n } });
  const s = await open(c, { policy: { budget: { daily: '5' } } });
  const from = Date.now();
  const [reverted, stuck] = await Promise.all([s.call(pay('/600000/usdc/never')), s.call(pay('/600000/usdbc/never')), sleep(500).then(async () => { const p = s.call(pay('/300000/usdc/behind')); await sleep(1500); p.cancel(); })]);
  const took = Date.now() - from;
  const lines = s.lines();
  const signed = c.signed.length;
  c.mine = {};
  const next = await s.call(pay('/600000/usdc/never'));
  await s.close();
  await check('an approval that fails on chain: nothing is signed or handed over, and the answer says so', () => {
    assert.match(said(reverted), /a Permit2 approval of 0\.6 USDC was broadcast for this payment, and 34 s later the node reports an allowance of 0\.1, below the 0\.6 needed/, show(reverted));
    assert.match(said(reverted), /not signed and nothing was handed to the endpoint.*may still be mined, or it may have failed.*approve_permit2 with amount 0 first.*Then call pay_x402 again/, show(reverted));
    assert.match(said(reverted), /already broadcast \(tx 0x0+a00\d\): once it is mined.*ledger line stays counted/, show(reverted));
    assert.equal(signed, 0);
  });
  await check('a node that stops answering: the call ends, nothing is signed, and the answer does not claim a figure', () => {
    assert.match(said(stuck), /34 s later the allowance could not be read \([^)]+\)\. This payment was not signed/, show(stuck));
    assert.doesNotMatch(said(stuck), /amount 0 first/);
    assert.ok(took < 50_000, `${took} ms`);
  });
  await check('both stay counted, and a call cancelled while it waited its turn left nothing behind', () => {
    assert.deepEqual(lines.filter((l) => l.startsWith('spend')), ['spend 0.6', 'spend 0.6'], show(lines));
    assert.deepEqual(lines.filter((l) => l.startsWith('unknown')).sort(), ['unknown 1', 'unknown 2'], show(lines));
    assert.equal(handed.filter((h) => h.url.includes('/behind')).length, 0);
  });
  await check('control: the next call approves again and pays', () => assert.equal(next.payment_made, true, show(next)));
}

const wide = () => ({ usd: { daily: '100' }, unpriced: 'allow' });

try {
  console.log('\nU. "upto" payments that share one Permit2 allowance (about 40 s)\n');
  const slow = neverThere();
  await Promise.all([together(chain('hosted'), {}), together(chain('local'), { local: true })]);
  {
    const c = chain('late', { delay: 6500 });
    const s = await open(c);
    const first = await s.call(pay('/600000/usdc/late'));
    await check('an approval mined after 6 s is waited for, and the payment is signed once it shows', () => {
      assert.equal(first.payment_made, true, show(first));
      assert.equal(c.signed[0].allowance, 600_000n, 'signed before the allowance was there');
    });
    c.delay = 100;
    // The first authorization settles for 0.2 of its 0.6.
    c.used.add(c.signed[0].nonce); c.allowance[USDC] = 400_000n;
    const second = await s.call(pay('/600000/usdc/late2'));
    await check('a payment that has settled is no longer covered: the next approval is for the next payment alone', () => {
      assert.equal(second.payment_made, true, show(second));
      assert.equal(c.approvals.at(-1).amount, 600_000n);
    });
    c.allowance[USDC] = 5_000_000n;
    const third = await s.call(pay('/600000/usdc/late3'));
    await check('control: an allowance that covers all of them is used as it is', () => { assert.equal(third.payment_made, true, show(third)); assert.equal(c.approvals.length, 2); });
    // Cancelled while the approval is being mined.
    c.delay = 60_000; c.allowance[USDC] = 0n;
    const gone = s.call(pay('/300000/usdc/cancelled'));
    await until(() => c.approvals.length === 3);
    await sleep(300);
    gone.cancel();
    c.allowance[USDC] = 5_000_000n;
    const from = Date.now();
    const after = await s.call(pay('/300000/usdc/after'));
    await check('a call cancelled while its approval is mined signs nothing and stays counted, and the next one is not held up', () => {
      assert.equal(after.payment_made, true, show(after));
      assert.ok(Date.now() - from < 3000);
      assert.equal(handedAt('/300000/usdc/cancelled').length, 0);
      assert.equal(c.signed.length, 4);
      assert.ok(s.lines().includes('unknown 7'), show(s.lines()));
    });
    await s.close();
  }
  {
    const c = chain('cap');
    const s = await open(c, { local: true, env: { AGENTWALLET_MAX_TX_TOKEN: '1' } });
    const a = await s.call(pay('/600000/usdc/cap1'));
    const b = await s.call(pay('/600000/usdc/cap2'));
    c.used.add(handedAt('/600000/usdc/cap1')[0].auth.nonce); c.allowance[USDC] = 0n;
    const again = await s.call(pay('/600000/usdc/cap2'));
    await s.close();
    await check('AGENTWALLET_MAX_TX_TOKEN bounds the whole allowance: an approval above it is not broadcast, the payment is refused and released, and the answer says why', () => {
      assert.equal(a.payment_made, true, show(a));
      assert.match(said(b), /Blocked by local guard.*AGENTWALLET_MAX_TX_TOKEN/, show(b));
      assert.match(said(b), /The approval was for 1\.2 USDC, because this payment \(at most 0\.6\) shares one Permit2 allowance with earlier "upto" authorizations/, show(b));
      assert.ok(s.lines().includes('void 3'), show(s.lines()));
    });
    await check('control: once the first has settled, the same call pays', () => { assert.equal(again.payment_made, true, show(again)); assert.deepEqual(c.approvals.map((x) => x.amount), [600_000n, 600_000n]); });
  }
  {
    const c = chain('budget');
    const s = await open(c, { policy: { budget: { daily: '1' } } });
    const [a, b] = await Promise.all([s.call(pay('/600000/usdc/budget1')), s.call(pay('/600000/usdc/budget2'))]);
    await s.close();
    await check('control: a payment the budget has no room for broadcasts no approval', () => {
      const [yes, no] = a.payment_made ? [a, b] : [b, a];
      assert.equal(yes.payment_made, true, show(yes));
      assert.match(said(no), /budget of 1 would be exceeded/, show(no));
      assert.equal(c.approvals.length, 1);
    });
  }

  console.log('\nR. Sending a live "upto" authorization again\n');
  {
    const c = chain('again', { allowance: { [USDC]: 1_000_000n } });
    const s = await open(c, { env: { AGENTWALLET_PERMIT2_AUTO_APPROVE: '0' } });
    const path = '/600000/usdc/again';
    const first = await s.call(pay(path));
    const other = await s.call(pay('/600000/usdc/other'));
    await check('control: without automatic approval each payment is held to the allowance by itself, as before', () => { assert.equal(first.payment_made, true, show(first)); assert.equal(other.payment_made, true, show(other)); assert.equal(c.approvals.length, 0); });
    const same = await s.call(pay(path));
    await check('control: with the allowance there it is sent again', () => { assert.equal(same.authorization_reused, true, show(same)); assert.equal(handedAt(path).length, 2); });
    c.allowance[USDC] = 500_000n;
    const short = await s.call(pay(path));
    await check('with an allowance below it, it is not sent again, and the answer says what to approve', () => {
      assert.equal(handedAt(path).length, 2, show(short));
      assert.equal(short.payment_made, null);
      assert.match(said(short), /was not sent again: .* now allows Permit2 0\.5 USDC.*Nothing new was signed\. To go on, call approve_permit2 with amount 1\.2, /, show(short));
      assert.equal(short.permit2_approval_needed, true);
    });
    c.noNonces = true;
    const unread = await s.call(pay(path));
    c.noNonces = false;
    await check('control: when Permit2 does not say whether it has settled, it is sent again', () => assert.equal(unread.authorization_reused, true, show(unread)));
    c.used.add(c.signed[0].nonce);
    const settled = await s.call(pay(path));
    await check('control: one that has settled is sent again, whatever the allowance is now', () => assert.equal(settled.authorization_reused, true, show(settled)));
    c.used.clear();
    const approved = await s.call({ name: 'approve_permit2', arguments: { wallet_id: 1, token: USDC, chain_id: 8453, amount: '1.2' } });
    await c.queue;
    const back = await s.call(pay(path));
    await s.close();
    await check('control: after approve_permit2 the same authorization goes out', () => { assert.match(show(approved), /tx_hash/); assert.equal(back.authorization_reused, true, show(back)); assert.equal(c.signed.length, 2); });
  }
  await slow;

  console.log('\nL. The line of a spend in the ledger\n');
  {
    const c = chain('long');
    const humans = [];
    const s = await open(c, { policy: { budget: { daily: '100' }, approval: { above: '0.1' } }, elicit: () => { humans.push(1); return { action: 'accept', content: { approve: true, approved: true, confirm: true } }; } });
    const at = (n) => '/exact/usdc/?q='.padEnd(n - SHOP.length, 'x');
    const long = at(16_100);
    const q = await s.call(quote(long));
    const before = s.asked();
    const p = await s.call(pay(long));
    await check('a URL of 16,100 characters: the quote refuses it and says why', () => {
      assert.equal(q.would_pay, false, show(q).slice(0, 300));
      assert.match(q.refusals.join(' '), /one line of at most 16640 characters, and this one could take \d+ \(16100 of them for the URL it pays\), so it could not be recorded; refused\. Nothing was signed\. A shorter URL is needed\./);
    });
    await check('and the payment refuses it with the same words, before it asks a human', () => {
      assert.equal(p.policy_refusal, true, show(p).slice(0, 300));
      assert.match(said(p), /so it could not be recorded; refused/);
      assert.equal(s.asked() - before, 0, 'a human was asked');
      assert.equal(c.signed.length, 0);
      assert.deepEqual(s.lines(), []);
    });
    const fine = at(15_500);
    const q2 = await s.call(quote(fine));
    const p2 = await s.call(pay(fine));
    await s.close();
    await check('control: a URL of 15,500 characters is quoted, asked about, signed and recorded', () => {
      assert.equal(q2.would_pay, true, show(q2.refusals));
      assert.equal(p2.payment_made, true, show(p2).slice(0, 400));
      assert.equal(s.asked() - before, 1);
      assert.deepEqual(s.lines(), ['spend 0.6', 'paid 1']);
    });
  }
  {
    const input = (more) => ({ tool: 'pay_x402', mode: 'hosted', wallet: '1', chainId: 8453, asset: USDC, assetLabel: 'USDC', raw: '600000', decimals: 6, usd: '0.6', to: PAYEE, host: 'shop.example', resource: null, method: 'eip3009', ...more });
    const url = (n) => 'https://shop.example/'.padEnd(n, 'x');
    await check('at every length the early check and the reservation agree, whatever the tool, the wallet, the method and the nonce are', () => {
      let yes = 0, no = 0;
      for (let n = 15_600; n <= 16_400; n += 7) {
        const quoted = new Ledger(null).check(input({ tool: 'quote_x402', wallet: '?', method: 'permit2', resource: url(n) }), wide()).ok;
        quoted ? yes++ : no++;
        for (const more of [{ proof: { nonce: '9'.repeat(78) }, method: 'permit2', wallet: '9007199254740991' }, { proof: { nonce: '0x' + 'f'.repeat(64) } }, { method: 'spl', wallet: 'local', mode: 'hosted' }, { method: 'transfer' }]) {
          const L = new Ledger(null);
          if (quoted) assert.equal(L.reserve(input({ resource: url(n), ...more }), wide()), 1, `${n}`);
          else assert.throws(() => L.reserve(input({ resource: url(n), ...more }), wide()), /could not be recorded; refused/, `${n}`);
        }
      }
      assert.ok(yes > 10 && no > 10, `${yes} ${no}`);
    });
    await check('control: every spend whose line fitted in 16 KB is still recorded, and the outcome of the longest one fits behind it', () => {
      const line = (n) => { const L = new Ledger(null); L.reserve(input({ resource: url(n), proof: { nonce: '0x' + 'f'.repeat(64) } }), wide()); return JSON.stringify(L.entries[0]).length; };
      const n = 15_000 + 16 * 1024 - line(15_000);
      assert.equal(line(n), 16 * 1024);
      const f = join(dir, 'longest.jsonl');
      const L = new Ledger(f);
      const longest = (() => { for (let k = n + 400; ; k--) if (L.check(input({ resource: url(k) }), wide()).ok) return k; })();
      const ref = L.reserve(input({ resource: url(longest) }), wide());
      L.settle(ref, '"'.repeat(60), '"\\'.repeat(400));
      L.void(ref, '\\'.repeat(900));
      assert.equal(new Ledger(f).size(), 3);
      assert.equal(new Ledger(f).integrity, null);
    });
  }

  console.log('\nD. What discover_x402 shows\n');
  {
    const item = (resource, more = {}) => ({ resource, accepts: [{ scheme: 'exact', network: 'base', asset: USDC, amount: '10000' }], ...more });
    await check('a listing whose URL carries a user name or a password is left out, however it is spelled', async () => {
      for (const u of ['https://user:pass@shop.example/a', 'https://trusted.example@evil.example/a', 'https://trusted.example%2Fpay@evil.example/a', 'https:///trusted.example@evil.example/a', 'https://trusted.example @evil.example/a', 'HTTPS://:pass@shop.example/a', 'https://a@b@evil.example/']) assert.equal(summarize(item(u)), null, u);
      const r = await discover({ limit: 5, offset: 0, fetcher: async () => ({ items: [item('https://trusted.example@evil.example/a'), item('https://shop.example/b')], pagination: { total: 2 } }) });
      assert.deepEqual(r.items.map((i) => i.resource), ['https://shop.example/b']);
      assert.equal(r.scanned, 2);
    });
    await check('and a URL inside a text of a listing is shown without them', () => {
      const t = 'see https://user:secret@docs.example/x or https://trusted.example@evil.example/y';
      const s = summarize(item('https://shop.example/b', { description: t, serviceName: t, tags: ['https://u:p@t.example'], lastUpdated: 'https://u:p@t.example', accepts: [{ scheme: 'https://u:p@t', network: 'https://u:p@t.example', asset: 'https://u:p@t.example', amount: '1' }], extensions: { bazaar: { info: { input: { method: 'x://u:p@t' } } } } }));
      assert.doesNotMatch(JSON.stringify(s), /secret|trusted\.example|u:p/i, JSON.stringify(s));
      assert.match(s.description, /https:\/\/…@docs\.example\/x or https:\/\/…@evil\.example\/y/);
    });
    await check('control: an @ that is no user name stays, and so do a port, a path, a query and a template', () => {
      for (const u of ['https://shop.example/@user/post', 'https://shop.example/a?mail=a@b.example', 'https://shop.example:8443/{id}?q=1#x', 'https://{tenant}.shop.example/a']) assert.equal(summarize(item(u))?.resource, u);
      assert.equal(summarize(item('https://shop.example/', { description: 'write to help@shop.example, https://shop.example/@us' })).description, 'write to help@shop.example, https://shop.example/@us');
    });
    const price = (accept) => summarize({ resource: 'https://shop.example/', accepts: [{ scheme: 'exact', amount: '1000000000000000000', ...accept }] }).prices[0].amount;
    await check('a mint named on an EVM chain has no decimals there, so no amount is shown for it', () => {
      for (const network of ['base', 'eip155:1', 'ethereum', '137']) assert.equal(price({ network, asset: MINT }), null, network);
      for (const id of [1, 8453, 101]) assert.equal(lookupTrustedDecimals(id, MINT), null);
    });
    await check('nor does a pin for a mint count on an EVM chain', () => {
      const other = 'So11111111111111111111111111111111111111112';
      process.env.AGENTWALLET_TOKEN_DECIMALS = `${other}=9,8453:${PAYEE}=4`;
      try {
        assert.equal(parseDecimalPins(process.env.AGENTWALLET_TOKEN_DECIMALS).size, 2);
        assert.equal(lookupTrustedDecimals(8453, other), null);
        for (const id of [900, 901, 902]) assert.equal(lookupTrustedDecimals(id, other), 9);
        assert.equal(lookupTrustedDecimals(8453, PAYEE), 4);
      } finally { delete process.env.AGENTWALLET_TOKEN_DECIMALS; }
    });
    await check('a token named under extra.token, as pay_x402 reads it, is priced as that token and not as the coin', () => assert.equal(price({ network: 'base', extra: { token: USDC } }), '1000000000000'));
    await check('control: each asset is shown in its own decimals on its own chain', () => {
      assert.equal(price({ network: 'solana', asset: MINT }), '1000000000000');
      assert.equal(price({ network: 'base', asset: USDC }), '1000000000000');
      assert.equal(price({ network: 'base' }), '1');
      assert.equal(price({ network: 'solana' }), '1000000000');
      assert.equal(price({ network: 'solana', asset: USDC }), null);
      for (const id of [900, 901, 902]) assert.equal(lookupTrustedDecimals(id, MINT), 6);
    });
  }
} catch (e) {
  failed++;
  console.log(`  FAIL  ${e.stack}`);
} finally {
  for (const c of children) c.kill();
  for (const s of [api, node, wall]) { s.close(); s.closeAllConnections?.(); }
  await sleep(200);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
console.log(`\naudit-11450-x402: ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 3000).unref();
