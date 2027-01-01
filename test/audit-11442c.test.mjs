/**
 * 1.14.42 regression tests for x402 payments. Each section has controls that
 * held before.
 *
 * D. quote_x402 judges the EIP-712 domain of an "exact" offer as pay_x402 does.
 * C. An address in capitals is lowered wherever it is signed, and an address
 *    whose checksum is wrong is refused before anything is approved, reserved
 *    or signed.
 * L. One live authorization per resource, with fresh_authorization in play.
 * Q. The query of a resource is compared with its escapes normalised.
 * I. The payment-identifier id is the client's own.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11442c.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { encodeAbiParameters, getAddress, keccak256, verifyTypedData } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { authorizationResource } from '../build/x402-payment.js';
import { buildPaymentPayloadRaw, sanitizeRequired, typedDataFor, withPaymentIdentifier } from '../build/x402-eip3009.js';
import { facilitatorAddressOf, uptoTypedData } from '../build/x402-permit2.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => {
  try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); }
};

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11442c-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (cond, ms = 10000) => { const end = performance.now() + ms; while (!cond()) { if (performance.now() > end) throw new Error('the awaited state was not reached'); await sleep(10); } };
const show = (o) => JSON.stringify(o).slice(0, 600);

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const PAYER = privateKeyToAccount(KEY).address;
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const WALLET = '0x1111111111111111111111111111111111111111';
const NAMED = '0x6666666666666666666666666666666666666666'; // answers name() and version()
const SILENT = '0x7777777777777777777777777777777777777777'; // answers neither
const PLAIN = '0x5555555555555555555555555555555555555555';
const SELLER = getAddress('0xabcdef0123456789abcdef0123456789abcdef01');
const FACILITATOR = getAddress('0xfedcba9876543210fedcba9876543210fedcba98');
const caps = (a) => '0x' + a.slice(2).toUpperCase();
/** The same address with the case of its first letter flipped: still mixed case, no longer its checksum. */
const wrong = (a) => {
  const i = a.slice(2).search(/[a-fA-F]/) + 2;
  const out = a.slice(0, i) + (/[a-f]/.test(a[i]) ? a[i].toUpperCase() : a[i].toLowerCase()) + a.slice(i + 1);
  assert.ok(/[a-f]/.test(out.slice(2)) && /[A-F]/.test(out.slice(2)) && getAddress(out.toLowerCase()) !== out);
  return out;
};

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** One server; call() may be used side by side. */
const children = new Set();
async function open(env, preloads = [PRELOAD]) {
  const child = spawn(process.execPath, [...preloads.flatMap((p) => ['--import', p]), INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  children.add(child);
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = json(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (m && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  const exited = new Promise((r) => child.on('exit', () => {
    children.delete(child);
    for (const [n, done] of [...pending]) { pending.delete(n); done({ error: `the server exited; stderr: ${stderr.slice(-300)}` }); }
    r();
  }));
  const ask = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 30000).unref();
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
  });
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  return {
    call: async (c) => { const t = await ask('tools/call', c); return json(t) ?? { text: t }; }, // a thrown refusal comes back as text
    close: async () => { child.kill(); await exited; },
  };
}
/** Runs the calls one after another in one server. */
async function session(env, calls) {
  const s = await open(env);
  const out = [];
  for (const c of calls) out.push(await s.call(c));
  await s.close();
  return out;
}
const said = (o) => String(o?.error ?? o?.text ?? '') + ' ' + (o?.refusals ?? []).join(' ');

/* The hosted API. signers holds, per recipient, what the next signing requests get. */
const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const str = (s) => encodeAbiParameters([{ type: 'string' }], [s]);
const signed = [];
const signers = new Map(); // recipient -> [{ delay, status }]
const signedFor = (to) => signed.filter((x) => x.to.toLowerCase() === to.toLowerCase());
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', async () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (/^\/wallets\/1\/x402\/(authorize|permit2)$/.test(path)) {
      const plan = signers.get(String(body.to).toLowerCase())?.shift() ?? {};
      signed.push({ to: String(body.to), nonce: body.nonce, value: body.value ?? body.amount, name: body.name });
      if (plan.delay) await sleep(plan.delay);
      return plan.status ? reply({ error: 'declined by the signer' }, plan.status) : reply({ signature: '0x' + 'ab'.repeat(65) });
    }
    if (path === '/eth-call') {
      const to = String(body.to).toLowerCase();
      const data = String(body.data);
      if (data.startsWith('0x313ce567')) return reply({ result: word(6) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: word(1n << 200n) });
      if (to === NAMED && data.startsWith('0x06fdde03')) return reply({ result: str('Real Token') });
      if (to === NAMED && data.startsWith('0x54fd4d50')) return reply({ result: str('3') });
      return reply({ result: '0x' });
    }
    if (path === '/receipt-paywall') return reply({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', payTo: PLAIN, requiredDecimals: 6, extra: { name: 'USDC', version: '1', token: USDC } }] }, 402); // the API host's own paywall
    if (path === '/eth-get-code') return reply({ code: '0x' });
    if (path === '/wallets/1') return reply({ id: 1, address: WALLET });
    reply({});
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });

/* A node for local mode: /<tag>/. The Permit2 allowance is 0 until an approval is broadcast for the tag. */
const ORACLE = '0x420000000000000000000000000000000000000f';
const broadcast = [];
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const tag = req.url.split('/')[1];
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x2105');
        case 'eth_getTransactionCount': return ok('0x' + broadcast.filter((b) => b.tag === tag).length.toString(16));
        case 'eth_getCode': return ok([ORACLE, USDC.toLowerCase()].includes(String(m.params[0]).toLowerCase()) ? '0x6080' : '0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0xea60');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': broadcast.push({ tag, raw: m.params[0] }); return ok(keccak256(m.params[0]));
        case 'eth_call': return ok(String(m.params[0]?.data || '').startsWith('0x313ce567') ? word(6) : String(m.params[0]?.data || '').startsWith('0xdd62ed3e') && broadcast.some((b) => b.tag === tag) ? word(10000) : word(0));
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));

/* The paywall: offers[path] is one offer, or a function of the number of unpaid requests so far. */
const offers = {};
const seen = [];
const paywall = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    const path = req.url.split('?')[0];
    const header = req.headers['payment-signature'] ?? req.headers['x-payment'];
    const n = seen.filter((x) => x.path === path && !x.payment).length;
    seen.push({ path, url: req.url, payment: header ? json(Buffer.from(header, 'base64').toString('utf8')) : null });
    res.setHeader('content-type', 'application/json');
    if (header) return res.end(JSON.stringify({ delivered: true }));
    res.statusCode = 402;
    const o = typeof offers[path] === 'function' ? offers[path](n) : offers[path];
    if (o.v2) res.setHeader('PAYMENT-REQUIRED', Buffer.from(JSON.stringify({ x402Version: 2, resource: { url: 'http://127.0.0.1/' }, accepts: [o.v2], extensions: o.extensions })).toString('base64'));
    res.end(JSON.stringify(o.v2 ? {} : { x402Version: 1, error: 'payment required', accepts: [o] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const SHOP = `http://127.0.0.1:${paywall.address().port}`;
const exact = (more = {}) => ({ scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: PLAIN, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' }, ...more });
const upto = (facilitatorAddress, more = {}) => ({ scheme: 'upto', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: PLAIN, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2', facilitatorAddress }, ...more });
const pay = (path, extra = {}) => ({ name: 'pay_x402', arguments: { url: SHOP + path, wallet_id: 1, ...extra } });
const quote = (path) => ({ name: 'quote_x402', arguments: { url: SHOP + path } });
const paidAt = (path) => seen.filter((x) => x.path === path && x.payment);
const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);

console.log('\nD. The quote judges the EIP-712 domain of an exact offer\n');
{
  const rows = [
    // [path, what, offer, would be paid]
    ['/d/registry-name', 'a registry token declared under another name', exact({ extra: { name: 'USDC', version: '2' } }), false],
    ['/d/registry-version', 'a registry token declared under another version', exact({ extra: { name: 'USD Coin', version: '1' } }), false],
    ['/d/contract-name', 'a listed token whose contract reports another name', exact({ asset: NAMED, extra: { name: 'Some Token', version: '3' } }), false],
    ['/d/contract-version', 'a listed token whose contract reports another version', exact({ asset: NAMED, extra: { name: 'Real Token', version: '9' } }), false],
    ['/d/unknown', 'a listed token with no domain declared and none reported', exact({ asset: SILENT, extra: undefined }), false],
    ['/d/half', 'a listed token with only a name declared and nothing reported', exact({ asset: SILENT, extra: { name: 'Quiet Token' } }), false],
    ['/d/registry-same', 'a registry token under its own domain', exact(), true],
    ['/d/registry-undeclared', 'a registry token with no domain declared', exact({ extra: undefined }), true],
    ['/d/contract-same', 'a listed token under the domain its contract reports', exact({ asset: NAMED, extra: { name: 'Real Token', version: '3' } }), true],
    ['/d/contract-undeclared', 'a listed token with no domain declared, reported by its contract', exact({ asset: NAMED, extra: undefined }), true],
    ['/d/declared-only', 'a listed token with a declared domain and a contract that reports none', exact({ asset: SILENT, extra: { name: 'Quiet Token', version: '1' } }), true],
    ['/d/upto', 'an upto offer, whatever extra.name says', upto(FACILITATOR, { extra: { name: 'Another Name', version: '9', facilitatorAddress: FACILITATOR } }), true],
  ];
  const s = await open(hosted({ AGENTWALLET_AUTOPAY_ASSETS: `8453:${NAMED},8453:${SILENT}` }));
  for (const [path, what, offer, ok] of rows) {
    offers[path] = offer;
    const q = await s.call(quote(path));
    const mark = signed.length;
    const p = await s.call(pay(path));
    if (ok) {
      await check(`control: would_pay is true and the payment is signed: ${what}`, () => {
        assert.equal(q.would_pay, true, show(q));
        assert.equal(signed.length - mark, 1, show(p));
        assert.equal(p.payment_made, true, show(p));
      });
    } else {
      await check(`control: pay_x402 signs nothing: ${what}`, () => { assert.equal(signed.length - mark, 0); assert.match(said(p), /domain/i, show(p)); assert.equal(paidAt(path).length, 0); });
      await check(`would_pay is false and says why: ${what}`, () => { assert.equal(q.would_pay, false, show(q)); assert.match(said(q), /domain/i, show(q)); });
    }
  }
  const q = await s.call({ name: 'quote_x402', arguments: { url: `http://127.0.0.1:${api.address().port}/receipt-paywall` } });
  await check('control: a receipt paywall, paid by a transfer, is quoted whatever extra.name says', () => assert.equal(q.would_pay, true, show(q)));
  await s.close();
}

console.log('\nC. Capitals and checksums, with a local key\n');
{
  const rows = {
    'upto-caps': upto(caps(FACILITATOR)), 'upto-checksum': upto(FACILITATOR), 'upto-lower': upto(FACILITATOR.toLowerCase()), 'upto-payee': upto(FACILITATOR, { payTo: SELLER }),
    'upto-wrong': upto(wrong(FACILITATOR)), 'upto-payee-wrong': upto(FACILITATOR, { payTo: wrong(SELLER) }),
    'exact-payee-wrong': exact({ payTo: wrong(SELLER) }), 'exact-asset-wrong': exact({ asset: wrong(USDC) }),
    'exact-caps': exact({ payTo: caps(SELLER), asset: caps(USDC) }), 'exact-checksum': exact({ payTo: SELLER }), 'exact-lower': exact({ payTo: SELLER.toLowerCase() }),
  };
  const run = async (tag) => {
    offers[`/c/${tag}`] = rows[tag];
    const ledger = join(dir, `${tag}.jsonl`);
    const env = cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `http://127.0.0.1:${evm.address().port}/${tag}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', AGENTWALLET_PERMIT2_AUTO_APPROVE: '1', AGENTWALLET_LEDGER: ledger });
    const [q, p] = await session(env, [quote(`/c/${tag}`), pay(`/c/${tag}`)]);
    return [tag, { q, p, approvals: broadcast.filter((b) => b.tag === tag).length, lines: ledgerOf(ledger), paid: paidAt(`/c/${tag}`).map((x) => x.payment.payload) }];
  };
  const r = Object.fromEntries(await Promise.all(Object.keys(rows).map(run)));
  const signedUpto = async (x, wantTo = PLAIN) => {
    assert.equal(x.approvals, 1, show(x.p));
    assert.equal(x.p.payment_made, true, show(x.p));
    assert.equal(x.paid.length, 1);
    const a = x.paid[0].permit2Authorization;
    assert.equal(a.witness.facilitator.toLowerCase(), FACILITATOR.toLowerCase());
    assert.equal(a.witness.to.toLowerCase(), wantTo.toLowerCase());
    assert.equal(await verifyTypedData({ address: PAYER, ...uptoTypedData(8453, a), signature: x.paid[0].signature }), true);
  };
  await check('an upto payment whose facilitator is written in capitals is signed after its approval', () => signedUpto(r['upto-caps']));
  await check('a facilitator in capitals is lowered where it is signed for, and repeated to the endpoint as offered', () => {
    const [a] = sanitizeRequired({ x402Version: 1, accepts: [upto(caps(FACILITATOR), { payTo: caps(SELLER), asset: caps(USDC) })] }).accepts;
    assert.deepEqual([a.payTo, a.asset, a.extra.facilitatorAddress], [SELLER.toLowerCase(), USDC.toLowerCase(), caps(FACILITATOR)]);
    assert.equal(facilitatorAddressOf(a), FACILITATOR.toLowerCase());
  });
  await check('control: a facilitator and a payTo with their right checksum are signed for', async () => { await signedUpto(r['upto-checksum']); await signedUpto(r['upto-payee'], SELLER); });
  await check('control: a facilitator in lower case is signed for', () => signedUpto(r['upto-lower']));
  await check('control: the quote says would_pay for each spelling that is right', () => { for (const t of ['upto-caps', 'upto-checksum', 'upto-payee', 'upto-lower', 'exact-caps', 'exact-checksum', 'exact-lower']) assert.equal(r[t].q.would_pay, true, `${t} ${show(r[t].q)}`); });
  await check('control: an exact payment is signed with payTo in capitals, checksummed and in lower case', async () => {
    for (const t of ['exact-caps', 'exact-checksum', 'exact-lower']) {
      assert.equal(r[t].p.payment_made, true, `${t} ${show(r[t].p)}`);
      const { authorization, signature } = r[t].paid[0];
      assert.equal(await verifyTypedData({ address: PAYER, ...typedDataFor(8453, USDC, 'USD Coin', '2', { ...authorization, to: authorization.to.toLowerCase() }), signature }), true);
    }
  });
  for (const [tag, what] of [['upto-wrong', 'a facilitator with a wrong checksum'], ['upto-payee-wrong', 'an upto payTo with a wrong checksum'], ['exact-payee-wrong', 'an exact payTo with a wrong checksum'], ['exact-asset-wrong', 'an exact asset with a wrong checksum']]) {
    await check(`control: nothing is handed to the endpoint: ${what}`, () => { assert.equal(r[tag].paid.length, 0); assert.notEqual(r[tag].p.payment_made, true, show(r[tag].p)); });
    if (tag.startsWith('upto')) await check(`no approval is broadcast: ${what}`, () => assert.equal(r[tag].approvals, 0, show(r[tag].p)));
    await check(`it is refused before anything is reserved: ${what}`, () => { assert.equal(r[tag].lines.length, 0, show(r[tag].lines)); assert.match(said(r[tag].p), /checksum|address/i, show(r[tag].p)); });
    await check(`the quote says would_pay false: ${what}`, () => { assert.equal(r[tag].q.would_pay, false, show(r[tag].q)); assert.match(said(r[tag].q), /checksum|address/i, show(r[tag].q)); });
  }
}

console.log('\nL. One live authorization per resource\n');
{
  const TO = { race: '0x' + '21'.repeat(20), overlap: '0x' + '22'.repeat(20), window: '0x' + '23'.repeat(20) };
  const falling = (payTo) => (n) => exact({ payTo, maxAmountRequired: String(10000 - n) }); // another amount on every answer
  offers['/l/race'] = falling(TO.race);
  offers['/l/overlap'] = falling(TO.overlap);
  let seconds = 3600;
  offers['/l/window'] = () => exact({ payTo: TO.window, maxTimeoutSeconds: seconds });

  // The server's clock is read from a file, so a window can be let pass at once.
  const offset = join(dir, 'clock.txt');
  const advance = (s) => writeFileSync(offset, String(s * 1000));
  advance(0);
  const clock = join(dir, 'clock.mjs');
  writeFileSync(clock, `import { readFileSync } from 'node:fs';\nconst real = Date.now.bind(Date);\nlet last = 0;\nDate.now = () => { const n = Number(readFileSync(${JSON.stringify(offset)}, 'utf8')); if (n) last = n; return real() + last; };\n`);
  const s = await open(hosted(), [PRELOAD, pathToFileURL(clock).href]);

  signers.set(TO.race, [{ delay: 1200 }]);
  const slow = s.call(pay('/l/race', { fresh_authorization: true }));
  await until(() => signedFor(TO.race).length === 1);
  const beside = await s.call(pay('/l/race'));
  const first = await slow;
  await check('control: the fresh_authorization call signs and pays', () => assert.equal(first.payment_made, true, show(first)));
  await check('a call made while it is signing, asked for another amount, signs nothing beside it', () => {
    assert.equal(signedFor(TO.race).length, 1, show(signedFor(TO.race)));
    assert.equal(beside.payment_made, false, show(beside));
    assert.match(said(beside), /live authorization/i, show(beside));
    assert.equal(paidAt('/l/race').length, 1);
  });
  const again = await s.call(pay('/l/race', { fresh_authorization: true }));
  await check('control: fresh_authorization signs another one while one is live', () => {
    assert.equal(again.payment_made, true, show(again));
    assert.equal(again.authorization_reused, false);
    assert.equal(signedFor(TO.race).at(-1).nonce, paidAt('/l/race').at(-1).payment.payload.authorization.nonce);
  });

  signers.set(TO.overlap, [{ delay: 1500 }, { status: 400 }]);
  const normal = s.call(pay('/l/overlap'));
  await until(() => signedFor(TO.overlap).length === 1);
  const failing = await s.call(pay('/l/overlap', { fresh_authorization: true }));
  const third = await s.call(pay('/l/overlap'));
  const done = await normal;
  await check('control: a fresh_authorization call that fails beside a slower call does not open the gate the slower call holds', () => {
    assert.equal(done.payment_made, true, show(done));
    assert.match(said(failing), /declined by the signer/, show(failing));
    assert.equal(third.payment_made, false, show(third));
    assert.equal(signedFor(TO.overlap).length, 2, show(signedFor(TO.overlap)));
  });

  const nonce = () => paidAt('/l/window').at(-1)?.payment.payload.authorization.nonce;
  await s.call(pay('/l/window'));
  const long = nonce();
  const same = await s.call(pay('/l/window'));
  await check('control: an identical call re-sends the authorization it already has', () => { assert.equal(same.authorization_reused, true, show(same)); assert.equal(nonce(), long); assert.equal(signedFor(TO.window).length, 1); });
  seconds = 60;
  await s.call(pay('/l/window', { fresh_authorization: true }));
  const short = nonce();
  await check('control: fresh_authorization signs a new one for the same requirement', () => { assert.notEqual(short, long); assert.equal(signedFor(TO.window).length, 2); });
  const both = await s.call(pay('/l/window'));
  await check('control: with both live an identical call re-sends one of them', () => { assert.equal(both.authorization_reused, true, show(both)); assert.ok([long, short].includes(nonce())); assert.equal(signedFor(TO.window).length, 2); });
  advance(120);
  const later = await s.call(pay('/l/window'));
  await check('once the newer one has expired, the older one that is still live is re-sent and nothing is signed', () => {
    assert.equal(signedFor(TO.window).length, 2, show(signedFor(TO.window)));
    assert.equal(later.authorization_reused, true, show(later));
    assert.equal(nonce(), long);
  });
  advance(4000);
  const mark = signedFor(TO.window).length;
  const last = await s.call(pay('/l/window'));
  await check('control: once every one has expired, a call signs a new one', () => { assert.equal(signedFor(TO.window).length - mark, 1, show(last)); assert.equal(last.authorization_reused, false); });
  await s.close();
}

console.log('\nQ. The query of a resource\n');
{
  const R = (q) => authorizationResource('https://pay.example/item' + q);
  await check('an escaped letter, digit, "-", ".", "_" or "~" in a query is that character', () => {
    assert.equal(R('?id=%31'), R('?id=1'));
    assert.equal(R('?%69d=1'), R('?id=1'));
    assert.equal(R('?q=%41%7a%2D%2e%5f%7E'), R('?q=Az-._~'));
  });
  await check('the hex digits of any other escape in a query are compared in one case', () => { assert.equal(R('?u=a%2fb%c3%a9'), R('?u=a%2Fb%C3%A9')); });
  await check('control: queries that say different things stay different', () => {
    for (const [a, b] of [['?id=1', '?id=2'], ['?q=a+b', '?q=a%20b'], ['?q=a%26b=1', '?q=a&b=1'], ['?a=1&b=2', '?b=2&a=1'], ['?q=a%2Bb', '?q=a+b'], ['?q=a%3Db', '?q=a=b'], ['?q=%2531', '?q=1'], ['?q=%2531', '?q=%31'], ['?q=A', '?q=a'], ['?id=1', '']]) assert.notEqual(R(a), R(b), `${a} ${b}`);
    assert.ok(R('?q=a%26b').endsWith('%26b'));
    assert.ok(R('?q=100%zz').endsWith('?q=100%25zz')); // not an escape: a percent sign
    for (const [a, b] of [['?id=%2%35', '?id=%25'], ['?q=%2%30', '?q=%20'], ['?q=%2%36', '?q=%26']]) assert.notEqual(R(a), R(b), `${a} and ${b}`);
  });
  offers['/q/item'] = exact({ payTo: '0x' + '31'.repeat(20) });
  const out = await session(hosted(), [pay('/q/item?id=%31'), pay('/q/item?id=1'), pay('/q/item?id=2')]);
  await check('two spellings of one query hold one live authorization', () => {
    assert.equal(out[0].payment_made, true, show(out[0]));
    assert.equal(out[1].payment_made, true, show(out[1]));
    assert.equal(out[1].authorization_reused, true, show(out[1]));
  });
  await check('control: another query value is another purchase, and every request is sent as it was written', () => {
    assert.equal(out[2].payment_made, true, show(out[2]));
    assert.equal(out[2].authorization_reused, false);
    assert.deepEqual(seen.filter((x) => x.path === '/q/item').map((x) => x.url.split('?')[1]), ['id=%31', 'id=%31', 'id=1', 'id=1', 'id=2', 'id=2']);
  });
}

console.log('\nI. The payment identifier\n');
{
  const THEIRS = 'chosen_by_the_server_0001';
  const OURS = 'chosen_by_the_caller_0001';
  const SHAPE = /^[A-Za-z0-9_-]{16,128}$/;
  const ext = () => ({ 'payment-identifier': { info: { required: true, id: THEIRS }, schema: { type: 'object' } }, other: { info: { id: THEIRS } } });
  const idOf = (e) => e['payment-identifier'].info.id;
  await check('an id the server filled in is replaced by a generated one, another each time', () => {
    const a = idOf(withPaymentIdentifier(ext())), b = idOf(withPaymentIdentifier(ext()));
    for (const id of [a, b]) { assert.match(id, SHAPE); assert.notEqual(id, THEIRS); }
    assert.notEqual(a, b);
  });
  await check('an id the caller gives stands in place of the server\'s', () => assert.equal(idOf(withPaymentIdentifier(ext(), OURS)), OURS));
  await check('control: with no id from the server the caller\'s or a generated one is used, the rest is echoed and the input is left alone', () => {
    const bare = { 'payment-identifier': { info: { required: true } } };
    assert.equal(idOf(withPaymentIdentifier(bare, OURS)), OURS);
    assert.match(idOf(withPaymentIdentifier(bare)), SHAPE);
    assert.equal(bare['payment-identifier'].info.id, undefined);
    const given = ext();
    const out = buildPaymentPayloadRaw(2, { scheme: 'exact', network: 'eip155:8453', payTo: PLAIN }, {}, undefined, given).extensions;
    assert.deepEqual(given, ext());
    assert.deepEqual(out.other, given.other);
    assert.deepEqual(out['payment-identifier'].schema, given['payment-identifier'].schema);
    assert.equal(out['payment-identifier'].info.required, true);
    assert.equal(withPaymentIdentifier(undefined), null);
    assert.equal('payment-identifier' in withPaymentIdentifier({ other: {} }), false);
  });
  for (const p of ['/i/a', '/i/b']) offers[p] = { v2: { scheme: 'exact', network: 'eip155:8453', amount: '10000', asset: USDC, payTo: PLAIN, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }, extensions: ext() };
  const out = await session(hosted(), [pay('/i/a'), pay('/i/b'), pay('/i/a')]);
  const ids = ['/i/a', '/i/b'].map((p) => paidAt(p).map((x) => idOf(x.payment.extensions)));
  await check('two purchases carry two ids of the client\'s own', () => { assert.notEqual(ids[0][0], THEIRS); assert.notEqual(ids[1][0], THEIRS); assert.notEqual(ids[0][0], ids[1][0]); });
  await check('control: a payment that is re-sent keeps its id', () => { assert.equal(out[2].authorization_reused, true, show(out[2])); assert.equal(ids[0].length, 2); assert.equal(ids[0][0], ids[0][1]); });
}

for (const c of children) c.kill();
api.close(); paywall.close(); evm.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
