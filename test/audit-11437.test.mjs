/**
 * 1.14.37 regression tests. Each section has a control that held before
 * 1.14.37 and checks that 1.14.36 does not pass.
 *
 * G. Under a spend policy a manager grant (Morpho setAuthorization, Compound
 *    III allow, Balancer setRelayerApproval, and the signed forms of the
 *    first two) is refused whoever it names, on send, on sign, in a
 *    multicall and in the dry run. Taking a grant away still passes.
 * U. An approval covers the URL it was requested for as written: a path
 *    that holds an escaped line break has no approval, and an approval for
 *    another path does not cover it.
 * X. A tools/call the client cancels goes no further than its reads: no send
 *    reaches the hosted signer and no transaction reaches the node.
 * S. A hosted dry run makes its call from the wallet's address with the
 *    value, and its verdict is null when the host made another call.
 *
 * Every section drives build/index.js in child processes that carry none of
 * this process's AGENTWALLET_* variables. Every mock is on 127.0.0.1;
 * nothing is signed with a real key and nothing leaves the machine.
 *
 * Run: node test/audit-11437.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeAbiParameters, keccak256, parseTransaction } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const payment = await import('../build/x402-payment.js');
const { approvalRefusal } = payment;
const approvalUrlStorable = typeof payment.approvalUrlStorable === 'function' ? payment.approvalUrlStorable : () => { throw new Error('approvalUrlStorable is not exported by this build'); };
const dir = mkdtempSync(join(tmpdir(), 'agw-11437-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';   // Base USDC
const WETH = '0x4200000000000000000000000000000000000006';   // Base WETH
const MORPHO = '0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb'; // listed
const COMET = '0xb125E6687d4313864e53df431d5425969c15Eb2F';  // listed
const BVAULT = '0xBA12222222228d8Ba445958a75a0704d566BF2C8'; // listed
const TOKEN = '0x00000000000000000000000000000000000000f1';  // outside the registry; the mocks answer 6 decimals
const PAYEE = '0x3333333333333333333333333333333333333333';
const GRANTEE = '0x000000000000000000000000000000000000dEaD';
const SELLER = '0x5555555555555555555555555555555555555555';
const HOSTED_WALLET = '0x1111111111111111111111111111111111111111';

/** An environment for a child that carries none of this process's AGENTWALLET_* variables. */
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** One server process. `call` sends a request and resolves with its answer; `begin` sends one and hands back its id as well, so it can be cancelled. */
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
    begin: (tool, waitMs) => begin('tools/call', tool, waitMs),
    call: (tool) => begin('tools/call', tool).answer,
    cancel: (requestId) => write({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'the test cancelled it' } }),
    close: async () => { child.kill(); await exited; return stderr; },
  };
}
/** The calls one after another in one process. */
async function session(env, calls, opts) {
  const s = await open(env, opts);
  const out = [];
  for (const c of calls) out.push(await s.call(c));
  const stderr = await s.close();
  return { out, stderr };
}

/* The hosted API: records every request, and answers a send, a sign, an
   eth-call and an approval. `host` changes how it behaves for one section. */
const hex64 = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const host = { ethCallDelay: 0, echo: true, ethCallError: null };
const custodian = [];
const requests = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', async () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    requests.push({ method: req.method, path, body, at: Date.now() });
    const reply = (status, obj) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(obj)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      custodian.push({ op: m[1], body });
      return reply(200, { success: true, tx_hash: '0x' + custodian.length.toString(16).padStart(64, '0'), signed_tx: '0x02', chain_id: Number(body.chain_id) || 8453 });
    }
    if (req.method === 'POST' && path === '/eth-call') {
      if (host.ethCallDelay) await sleep(host.ethCallDelay);
      const applied = host.echo && typeof body.from === 'string';
      if (host.ethCallError) return reply(applied ? 422 : 502, { error: applied ? `Call from ${body.from.toLowerCase()} failed: ${host.ethCallError}` : host.ethCallError });
      const result = String(body.data || '').startsWith('0x313ce567') ? hex64(6) : '0x';
      return reply(200, { chain_id: body.chain_id, to: body.to, result, ...(applied ? { from: body.from.toLowerCase() } : {}), ...(host.echo && typeof body.value === 'string' ? { value: body.value } : {}) });
    }
    if (req.method === 'POST' && path === '/approvals') return reply(200, { success: true, id: 5, expires_at: '2030-01-01 00:00:00' });
    if (req.method === 'GET' && path === '/approvals/5') {
      return reply(200, { id: 5, status: 'approved', used: 0, wallet_id: 1, chain_id: 8453, asset: USDC.toLowerCase(), pay_to: SELLER.toLowerCase(), value: '5000000', scheme: 'exact', url: `${PAYWALL_ORIGIN}/pay` });
    }
    if (req.method === 'POST') return reply(200, { success: true, result: '0x', chain_id: 8453 });
    reply(200, { id: 1, address: HOSTED_WALLET });
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, policy) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, ...policy }));
  return { env: cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) }), ledger: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerLines = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).length : 0);
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const send = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', ...(data ? { data } : {}), ...extra } });
const sign = (to, data) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', data } });
const simulate = (to, data, value = '0') => ({ name: 'simulate_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value, ...(data ? { data } : {}) } });
const multicall = (...calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);
/** Runs the calls in one session and reports what the custodian was asked to do. */
async function run(env, calls, opts) {
  const before = custodian.length;
  const r = await session(env, calls, opts);
  return { out: r.out, made: custodian.slice(before), stderr: r.stderr };
}

/* G. manager grants */
console.log('\nG. Under a spend policy a manager grant is refused whoever it names\n');

const FAR = 9999999999n;
const grants = (who, on) => [
  ['Morpho setAuthorization', MORPHO, '0xeecea000' + addr(who) + word(on)],
  ['Compound III allow', COMET, '0x110496e5' + addr(who) + word(on)],
  ['Balancer setRelayerApproval', BVAULT, '0xfa6e671d' + addr(HOSTED_WALLET) + addr(who) + word(on)],
  ['Morpho setAuthorizationWithSig', MORPHO, '0x8069218f' + addr(HOSTED_WALLET) + addr(who) + word(on) + word(0) + word(FAR) + word(27) + word(1) + word(1)],
  ['Compound III allowBySig', COMET, '0xbb24d994' + addr(HOSTED_WALLET) + addr(who) + word(on) + word(0) + word(FAR) + word(27) + word(1) + word(1)],
];
{
  const LISTS = {
    budget: { daily: '10' },
    assets: { allow: [`8453:${USDC}`, `8453:${WETH}`, '8453:native'] },
    contracts: { allow: [`8453:${MORPHO}`, `8453:${COMET}`, `8453:${BVAULT}`] },
    unknown_calls: 'refuse',
  };
  const dump = (x, i) => JSON.stringify({ out: String(x.out[i]).slice(0, 400), made: x.made.length, stderr: x.stderr.slice(-200) });

  const open1 = policyEnv('g-nolist', LISTS);
  const on = grants(GRANTEE, 1);
  const a = await run(open1.env, on.map(([, to, data]) => send(to, data)));
  for (let i = 0; i < on.length; i++) {
    await check(`with no recipient list, ${on[i][0]} to another account is refused as a standing grant`, () => {
      assert.match(a.out[i], /standing grant/, dump(a, i));
      assert.match(a.out[i], /Nothing was signed/, dump(a, i));
      assert.doesNotMatch(a.out[i], /tx_hash/, dump(a, i));
    });
  }
  await check('none of the five reached the signer, and the ledger holds no line for them', () => {
    assert.equal(a.made.length, 0, JSON.stringify(a.made.map((s) => s.body?.data?.slice(0, 10))));
    assert.equal(ledgerLines(open1.ledger), 0);
  });

  const listed = policyEnv('g-listed', { ...LISTS, recipients: { allow: [PAYEE] } });
  const toListed = grants(PAYEE, 1);
  const b = await run(listed.env, toListed.map(([, to, data]) => send(to, data)));
  await check('a grant to an address on recipients.allow is refused as well: a payment counterparty is not a manager', () => {
    for (let i = 0; i < toListed.length; i++) assert.match(b.out[i], /standing grant/, `${toListed[i][0]}: ${dump(b, i)}`);
    assert.equal(b.made.length, 0);
  });

  const other = policyEnv('g-ways', LISTS);
  const c = await run(other.env, [
    sign(MORPHO, on[0][2]),
    send(MORPHO, multicall(on[0][2])),
    simulate(MORPHO, on[0][2]),
    send(COMET, '0x110496E5' + addr(GRANTEE).toUpperCase() + word(1)),
  ]);
  await check('sign_transaction refuses the same grant', () => {
    assert.match(c.out[0], /standing grant/, dump(c, 0));
  });
  await check('so does a grant wrapped in a multicall', () => {
    assert.match(c.out[1], /standing grant/, dump(c, 1));
  });
  await check('simulate_transaction reports the refusal, with ok false', () => {
    const s = json(c.out[2]);
    assert.ok(s, dump(c, 2));
    assert.equal(s.ok, false, dump(c, 2));
    assert.match(String(s.policy), /standing grant/, dump(c, 2));
    assert.match(JSON.stringify(s.moves?.credits), /refused under a policy/, dump(c, 2));
  });
  await check('an upper-case selector and account word are read the same way', () => {
    assert.match(c.out[3], /standing grant/, dump(c, 3));
  });
  await check('nothing in that session reached the signer', () => {
    assert.equal(c.made.length, 0, JSON.stringify(c.made.map((s) => s.op)));
  });

  const off = grants(GRANTEE, 0);
  const d = await run(policyEnv('g-revoke', LISTS).env, [...off.map(([, to, data]) => send(to, data)), send(COMET, '0x4232cd63' + addr(PAYEE) + addr(USDC) + word(1000))]);
  await check('control: taking each grant away still goes out', () => {
    for (let i = 0; i < off.length; i++) assert.match(d.out[i], /tx_hash/, `${off[i][0]}: ${dump(d, i)}`);
  });
  await check('control: a call that credits an account without granting anything (Compound supplyTo) still goes out', () => {
    assert.match(d.out[off.length], /tx_hash/, dump(d, off.length));
    assert.equal(d.made.length, off.length + 1);
  });
  const e = await run(cleanEnv(HOSTED), [send(MORPHO, on[0][2])]);
  await check('control: with no policy set the call is passed to the signer as before', () => {
    assert.match(e.out[0], /tx_hash/, dump(e, 0));
  });
}

/* U. an approval and the URL as written */
console.log('\nU. An approval covers the URL it was requested for as written\n');

const row = (url) => ({ status: 'approved', used: 0, wallet_id: 1, chain_id: 8453, asset: USDC, pay_to: SELLER, value: '5000000', scheme: 'exact', url });
const want = (url) => ({ walletId: 1, chainId: 8453, asset: USDC, payTo: SELLER, rawAmount: '5000000', scheme: 'exact', url });
await check('an approval for /pay does not cover a path with an escaped line break inserted', () => {
  for (const u of ['https://merchant.example/pa%0Ay', 'https://merchant.example/pa%0Dy', 'https://merchant.example/pa%0D%0Ay', 'https://merchant.example/pa%0ay', 'https://merchant.example/pay%0A', 'https://merchant.example/%0d%0Apay']) {
    const r = approvalRefusal('7', row('https://merchant.example/pay'), want(u), false);
    assert.ok(r, `covered: ${u}`);
    assert.match(r.error, /does not keep/, u);
  }
});
await check('the refusal names the approval and quotes neither URL', () => {
  const r = approvalRefusal('7', row('https://merchant.example/pay'), want('https://merchant.example/secret%0Apath'), false);
  assert.match(r.error, /Approval 7 /);
  assert.ok(!/merchant\.example|secret|path%/.test(r.error), r.error);
});
await check('a path the record cannot keep is said to be so, and one it can is not', () => {
  for (const u of ['https://merchant.example/pa%0Ay', 'https://merchant.example/a%0d%0ab', 'not a url']) assert.equal(approvalUrlStorable(u), false, u);
  for (const u of ['https://merchant.example/pay', 'https://merchant.example/a%5Eb', 'https://merchant.example/a{b}', 'https://merchant.example/user%40x/pay', 'https://merchant.example/caf%C3%A9']) assert.equal(approvalUrlStorable(u), true, u);
});
await check('control: the approval still covers the URL it was requested for, and still refuses another path or host', () => {
  assert.equal(approvalRefusal('7', row('https://merchant.example/pay'), want('https://merchant.example/pay'), false), null);
  assert.equal(approvalRefusal('7', row('https://merchant.example/pay'), want('https://merchant.example/pay?x=1'), false), null);
  assert.equal(approvalRefusal('7', row('https://merchant.example/a%5Eb'), want('https://merchant.example/a%5Eb'), false), null);
  assert.equal(approvalRefusal('7', row('https://merchant.example/a%7Bb%7D'), want('https://merchant.example/a{b}'), false), null);
  assert.match(approvalRefusal('7', row('https://merchant.example/pay'), want('https://merchant.example/other'), false).error, /requested for another URL/);
  assert.match(approvalRefusal('7', row('https://merchant.example/pay'), want('https://other.example/pay'), false).error, /requested for another URL/);
});

const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '5000000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const PAYWALL_ORIGIN = `http://127.0.0.1:${paywall.address().port}`;
{
  const pay = (p, extra = {}) => ({ name: 'pay_x402', arguments: { url: PAYWALL_ORIGIN + p, wallet_id: 1, ...extra } });
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_MAX_AUTOPAY: '1' });
  const before = requests.length;
  const r = await run(env, [pay('/pa%0Ay'), pay('/pa%0Ay', { approval_id: '5' }), pay('/pay')], { preload: true });
  const rows = r.out.map(json);
  const since = requests.slice(before);
  const dump = (i) => String(r.out[i]).slice(0, 600) + r.stderr.slice(-200);
  await check('pay_x402 above the cap asks for no approval when the path holds an escaped line break', () => {
    assert.equal(rows[0]?.payment_made, false, dump(0));
    assert.match(String(rows[0]?.error), /No approval was requested/, dump(0));
    assert.equal('approval_pending' in (rows[0] || {}), false, dump(0));
  });
  await check('an approval given for /pay is refused at that path, and nothing is signed', () => {
    assert.equal(rows[1]?.payment_made, false, dump(1));
    assert.match(String(rows[1]?.error), /does not keep/, dump(1));
    assert.equal(since.filter((q) => /x402\/(authorize|permit2)/.test(q.path)).length, 0, JSON.stringify(since.map((q) => q.path)));
  });
  await check('control: the same payment at /pay asks the owner, once, for that URL', () => {
    assert.equal(rows[2]?.approval_pending, true, dump(2));
    const asked = since.filter((q) => q.method === 'POST' && q.path === '/approvals');
    assert.equal(asked.length, 1, JSON.stringify(since.map((q) => `${q.method} ${q.path}`)));
    assert.equal(asked[0].body.url, `${PAYWALL_ORIGIN}/pay`);
  });
  await check('the custodian was never asked to send or sign', () => {
    assert.equal(r.made.length, 0);
  });
}
paywall.close();

/* X. a cancelled call */
console.log('\nX. A tools/call the client cancelled goes no further than its reads\n');

{
  // Hosted: the decimals lookup takes 1.5 s; the client cancels 300 ms in.
  const transferToken = { name: 'transfer_token', arguments: { wallet_id: 1, token: TOKEN, to: PAYEE, amount: '1', chain_id: 8453 } };
  const s = await open(cleanEnv(HOSTED));
  host.ethCallDelay = 1500;
  const beforeSends = custodian.length;
  const beforeRequests = requests.length;
  const started = s.begin(transferToken, 4000);
  await sleep(300);
  s.cancel(started.id);
  const answered = await started.answer;
  await check('hosted: the cancelled transfer_token had begun its reads', () => {
    assert.ok(requests.slice(beforeRequests).some((q) => q.path === '/eth-call'), JSON.stringify(requests.slice(beforeRequests).map((q) => q.path)));
  });
  await check('hosted: no send reaches the signer after the cancellation', () => {
    assert.equal(custodian.length - beforeSends, 0, JSON.stringify(custodian.slice(beforeSends).map((c) => c.body?.data?.slice(0, 10))));
    assert.equal(answered, null, 'the SDK answers a cancelled request with nothing');
  });
  host.ethCallDelay = 0;
  const after = await s.call(transferToken);
  await check('control: the same call, not cancelled, goes out from the same process', () => {
    assert.match(String(after), /tx_hash/, String(after).slice(0, 300));
    assert.equal(custodian.length - beforeSends, 1);
  });
  await s.close();
}
{
  // Hosted, under a policy: the reservation is written after the reads, so a
  // cancelled call must leave no line counted.
  const p = policyEnv('x-policy', { budget: { daily: '10' }, unpriced_spends: 'allow' });
  const s = await open(p.env);
  host.ethCallDelay = 1500;
  const beforeSends = custodian.length;
  const started = s.begin({ name: 'transfer_token', arguments: { wallet_id: 1, token: TOKEN, to: PAYEE, amount: '1', chain_id: 8453 } }, 4000);
  await sleep(300);
  s.cancel(started.id);
  await started.answer;
  host.ethCallDelay = 0;
  const report = json(await s.call({ name: 'spend_policy', arguments: {} }));
  await s.close();
  await check('hosted, under a policy: nothing was sent and nothing stays counted against the budget', () => {
    assert.equal(custodian.length - beforeSends, 0);
    const text = existsSync(p.ledger) ? readFileSync(p.ledger, 'utf8') : '';
    assert.ok(!/"state":"(reserved|broadcast|signed|unknown)"/.test(text.split('\n').filter(Boolean).slice(-1)[0] || ''), text.slice(-400));
    assert.ok(report, 'spend_policy answered');
  });
}
{
  // Local: the node takes 1.5 s over the gas estimate; the client cancels 300 ms in.
  const KEY = '0x' + '1'.repeat(64); // throwaway
  const CHAIN = 1;
  const chain = { nonce: 3, estimateDelay: 1500, methods: [], broadcasts: [] };
  const node = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      const rpc = JSON.parse(body);
      chain.methods.push(rpc.method);
      const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
      if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
      if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x' + chain.nonce.toString(16) });
      if (rpc.method === 'eth_estimateGas') { if (chain.estimateDelay) await sleep(chain.estimateDelay); return reply({ result: '0x5208' }); }
      if (rpc.method === 'eth_getBalance') return reply({ result: '0x' + (10n ** 19n).toString(16) });
      if (rpc.method === 'eth_maxPriorityFeePerGas') return reply({ result: '0x3b9aca00' });
      if (rpc.method === 'eth_gasPrice') return reply({ result: '0x3b9aca00' });
      if (rpc.method === 'eth_getBlockByNumber') return reply({ result: { number: '0x1', baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] } });
      if (rpc.method === 'eth_sendRawTransaction') { chain.broadcasts.push(rpc.params[0]); chain.nonce++; return reply({ result: keccak256(rpc.params[0]) }); }
      if (rpc.method === 'eth_call') return reply({ result: '0x' });
      reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
    });
  });
  await new Promise((r) => node.listen(0, '127.0.0.1', r));
  const env = cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/` });
  const transfer = { name: 'transfer', arguments: { wallet_id: 0, to: PAYEE, amount: '0.001', chain_id: CHAIN } };
  const s = await open(env);
  const started = s.begin(transfer, 4000);
  await sleep(300);
  s.cancel(started.id);
  await started.answer;
  await check('local: the cancelled transfer had reached the node for its gas estimate', () => {
    assert.ok(chain.methods.includes('eth_estimateGas'), chain.methods.join(','));
  });
  await check('local: nothing is signed or handed to the node after the cancellation', () => {
    assert.equal(chain.broadcasts.length, 0, chain.methods.join(','));
  });
  chain.estimateDelay = 0;
  const after = await s.call(transfer);
  await s.close();
  await check('control: the same transfer, not cancelled, is broadcast, on the nonce the cancelled call never took', () => {
    assert.match(String(after), /tx_hash/, String(after).slice(0, 300));
    assert.equal(chain.broadcasts.length, 1);
    assert.equal(parseTransaction(chain.broadcasts[0]).nonce, 3, 'the cancelled call left the nonce where it was');
    assert.ok(privateKeyToAccount(KEY).address);
  });
  node.close();
}

/* S. the hosted dry run */
console.log('\nS. A hosted dry run makes the call the wallet would send\n');

{
  const DEPOSIT = '0xd0e30db0'; // WETH deposit(): payable
  const lastCall = (since) => requests.slice(since).filter((q) => q.path === '/eth-call').slice(-1)[0];
  const env = cleanEnv(HOSTED);

  host.echo = true; host.ethCallError = null;
  let mark = requests.length;
  const a = await session(env, [simulate(WETH, DEPOSIT, '1.5'), simulate(WETH, DEPOSIT, '0')]);
  const sentWithValue = requests.slice(mark).filter((q) => q.path === '/eth-call')[0];
  const sentNoValue = lastCall(mark);
  await check('the call carries the wallet\'s address as sender and the value in wei', () => {
    assert.equal(String(sentWithValue?.body?.from).toLowerCase(), HOSTED_WALLET.toLowerCase(), JSON.stringify(sentWithValue?.body));
    assert.equal(BigInt(sentWithValue?.body?.value ?? '0x0'), 15n * 10n ** 17n, JSON.stringify(sentWithValue?.body));
  });
  await check('the answer says what was simulated, and ok is true', () => {
    const s = json(a.out[0]);
    assert.equal(s?.ok, true, a.out[0].slice(0, 400));
    assert.equal(String(s?.simulated_as?.from).toLowerCase(), HOSTED_WALLET.toLowerCase(), a.out[0].slice(0, 400));
    assert.equal(s?.simulated_as?.value, '1.5', a.out[0].slice(0, 400));
    assert.equal(s?.mode, 'hosted');
  });
  await check('a call with no value names the sender and sends no value field', () => {
    assert.equal(String(sentNoValue?.body?.from).toLowerCase(), HOSTED_WALLET.toLowerCase(), JSON.stringify(sentNoValue?.body));
    assert.equal('value' in (sentNoValue?.body || {}), false, JSON.stringify(sentNoValue?.body));
    assert.equal(json(a.out[1])?.ok, true, a.out[1].slice(0, 400));
  });

  host.echo = false;
  const b = await session(env, [simulate(WETH, DEPOSIT, '1.5')]);
  await check('a host that does not say it applied them leaves the verdict null, and the note says why', () => {
    const s = json(b.out[0]);
    assert.equal(s?.ok, null, b.out[0].slice(0, 400));
    assert.equal(s?.simulated_as, null, b.out[0].slice(0, 400));
    assert.match(String(s?.note), /no value and from no sender/, b.out[0].slice(0, 400));
    assert.equal(s?.policy, 'ok');
  });

  host.echo = true; host.ethCallError = 'execution reverted';
  const c = await session(env, [simulate(WETH, DEPOSIT, '1.5')]);
  host.echo = false;
  const d = await session(env, [simulate(WETH, DEPOSIT, '1.5')]);
  host.echo = true; host.ethCallError = null;
  await check('a failure of the call made as the wallet is ok false', () => {
    const s = json(c.out[0]);
    assert.equal(s?.ok, false, c.out[0].slice(0, 400));
    assert.match(String(s?.call_error), /execution reverted/, c.out[0].slice(0, 400));
  });
  await check('a failure of a call made from nobody is not a verdict on the send: ok is null', () => {
    const s = json(d.out[0]);
    assert.equal(s?.ok, null, d.out[0].slice(0, 400));
    assert.match(String(s?.call_error), /execution reverted/, d.out[0].slice(0, 400));
  });

  const refused = policyEnv('s-deny', { contracts: { deny: [`8453:${WETH}`] } });
  const e = await session(refused.env, [simulate(WETH, DEPOSIT, '1.5')]);
  await check('control: a policy refusal is ok false whatever the call answered', () => {
    const s = json(e.out[0]);
    assert.equal(s?.ok, false, e.out[0].slice(0, 400));
    assert.match(String(s?.policy), /contracts\.deny/, e.out[0].slice(0, 400));
  });
  await check('none of the dry runs asked the custodian to send or sign', () => {
    assert.equal(requests.slice(mark).filter((q) => /\/(send|sign)$/.test(q.path)).length, 0);
  });
}

api.closeAllConnections?.();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
