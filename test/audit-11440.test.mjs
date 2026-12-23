/**
 * 1.14.40 regression tests. Each section has controls that held before.
 *
 * S. A hosted wallet whose address the API host answers without is not
 *    assumed to be some other account, on a send, a sign and a dry run.
 * H. A 2xx with nothing usable in it is not a send or a signature, whatever
 *    JSON type it is, and an identical pay_x402 call pays nothing more.
 * C. A call cancelled during the last reads before the signer stops there.
 * P. An unlimited Permit2 permit is refused by default at any contract that
 *    can forward it, alone and inside a multicall.
 * L. The L1 data fee counts on a chain the operator added.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11440.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbi } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11440-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const FORWARDER = '0x7777777777777777777777777777777777777777';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const WALLET = '0x1111111111111111111111111111111111111111';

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
      const m = json(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (m && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((r) => child.on('exit', r));
  const text = (r) => String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r));
  const begin = (method, params, waitMs = 45000) => {
    const n = ++id;
    const answer = new Promise((resolve) => {
      pending.set(n, (m) => resolve(text(m)));
      setTimeout(() => { if (pending.has(n)) { pending.delete(n); resolve('no answer'); } }, waitMs).unref();
    });
    write({ jsonrpc: '2.0', id: n, method, params });
    return { id: n, answer };
  };
  await begin('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }).answer;
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  return {
    begin: (tool, waitMs) => begin('tools/call', tool, waitMs),
    call: (tool, waitMs) => begin('tools/call', tool, waitMs).answer,
    cancel: (requestId) => write({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'the test cancelled it' } }),
    close: async () => { child.kill(); await exited; return stderr; },
  };
}
async function session(env, calls, opts) {
  const s = await open(env, opts);
  const out = [];
  for (const c of calls) out.push(await s.call(c));
  await s.close();
  return out;
}

/* The hosted API. `host` changes how it answers for one check. */
const fresh = () => ({ wallet: JSON.stringify({ id: 1, address: WALLET }), walletDelay: 0, sendBody: null });
const host = fresh();
const signer = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (text, ms = 0) => setTimeout(() => { res.setHeader('content-type', 'application/json'); res.end(text); }, ms);
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      signer.push({ op: m[1], body });
      if (host.sendBody !== null) return reply(host.sendBody);
      return reply(JSON.stringify(m[1] === 'sign' ? { raw_tx: '0x02ab' } : { tx_hash: '0x' + (0xa000 + signer.length).toString(16).padStart(64, '0'), chain_id: body.chain_id }));
    }
    if (path === '/eth-call') return reply(JSON.stringify({ result: '0x' + (6n).toString(16).padStart(64, '0'), ...(body.from ? { from: body.from } : {}) }));
    if (path === '/wallets/1') return reply(host.wallet, host.walletDelay);
    reply('{}');
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, pol, extra = {}) => {
  const file = join(dir, `${name}.json`);
  const ledger = join(dir, `${name}-ledger.jsonl`);
  writeFileSync(file, JSON.stringify({ version: 1, ...pol }));
  return { env: cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: ledger, ...extra }), ledger };
};
const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);

/* A paywall that asks for the chain's coin, and is paid by a broadcast transfer. */
const paywall = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.headers['x-payment'] || req.headers['payment-signature']) return res.end('{"ok":true}');
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', payTo: PAYEE, maxTimeoutSeconds: 300 }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));

/* A node for local mode: /<chain>/<mode>/. */
const ORACLE = '0x420000000000000000000000000000000000000f';
const rawSent = [];
const node = { nonceDelay: 0, nonceAsked: 0, oracle: [] };
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', async () => {
    const [, chain, mode] = req.url.split('/');
    const msg = JSON.parse(raw);
    const one = async (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const err = (message) => ({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message } });
      const num = (v) => ok('0x' + BigInt(v).toString(16).padStart(64, '0'));
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + Number(chain).toString(16));
        case 'eth_getTransactionCount': node.nonceAsked++; if (node.nonceDelay) await sleep(node.nonceDelay); return ok('0x0');
        case 'eth_getCode': return ok(String(m.params[0]).toLowerCase() === ORACLE && mode !== 'none' && mode !== 'errnone' ? '0x6080' : '0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x5208');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': rawSent.push({ chain, mode, raw: m.params[0] }); return ok(keccak256(m.params[0]));
        case 'eth_call': {
          const to = String(m.params[0]?.to || '').toLowerCase();
          const data = String(m.params[0]?.data || '');
          if (to === ORACLE) {
            node.oracle.push({ chain, mode });
            if (mode === 'none') return ok('0x');
            if (mode === 'errnone' || mode === 'err') return err('execution reverted');
            if (data.startsWith('0x06f837d3')) return mode === 'ratio' ? num(7000) : err('execution reverted');
            return num(mode === 'big' ? 2n * 10n ** 16n : 3n * 10n ** 12n);
          }
          if (data.startsWith('0x313ce567')) return err('execution reverted'); // no decimals(): not a token
          return ok('0x');
        }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    const out = Array.isArray(msg) ? await Promise.all(msg.map(one)) : await one(msg);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(out));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));
const NODE = `http://127.0.0.1:${evm.address().port}`;
const local = (chain, mode, extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `${NODE}/${chain}/${mode}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });

const send = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', ...(data ? { data } : {}), ...extra } });
const CALL = '0xe9ae5c53' + '00'.repeat(96);

console.log('\nS. A hosted wallet the host names no address for\n');
{
  const shapes = ['{}', 'null', '{"address":null}', '{"address":""}', '{"address":"0x123"}', '{"wallet":{"address":"' + WALLET + '"}}', '[]', '"' + WALLET + '"'];
  for (const env of [cleanEnv(HOSTED), policyEnv('s', { budget: { daily: '1' }, unknown_calls: 'allow' }).env]) {
    const s = await open(env);
    const mark = signer.length;
    const outs = [];
    for (const shape of shapes) { host.wallet = shape; outs.push(await s.call(send(WALLET, CALL))); }
    outs.push(await s.call({ name: 'sign_transaction', arguments: { wallet_id: 1, to: WALLET, chain_id: 8453, value: '0', data: CALL } }));
    const dry = json(await s.call({ name: 'simulate_transaction', arguments: { wallet_id: 1, to: WALLET, chain_id: 8453, data: CALL } }));
    Object.assign(host, fresh());
    const known = json(await s.call({ name: 'simulate_transaction', arguments: { wallet_id: 1, to: WALLET, chain_id: 8453, data: CALL } }));
    const other = await s.call(send(FORWARDER, CALL));
    const sent = signer.length - mark;
    await s.close();
    const label = env.AGENTWALLET_POLICY ? 'under a policy' : 'with no policy';
    await check(`${label}: each unusable answer refuses the send and the sign`, () => {
      for (const o of outs) assert.match(o, /without a usable EVM address/, o.slice(0, 300));
      assert.equal(sent, 1);
    });
    await check(`${label}: the dry run refuses what the send refuses`, () => {
      assert.equal(dry?.ok, false, JSON.stringify(dry)); assert.match(dry.policy, /without a usable EVM address/);
      assert.equal(known?.ok, false, JSON.stringify(known)); assert.match(known.policy, /wallet's own address/);
    });
    await check(`${label}: control: once the address is read, a call to another contract goes out`, () => assert.match(other, /tx_hash/, other.slice(0, 300)));
  }
}

console.log('\nH. A 2xx with nothing usable in it is not a success\n');
{
  const bodies = ['null', '"Transfer complete. 5 ETH sent."', '200', 'true', '[]', '{}'];
  for (const body of bodies) {
    const p = policyEnv('h' + bodies.indexOf(body), { native_budget: { 8453: { daily: '1' } } });
    host.sendBody = body;
    const mark = signer.length;
    const [sent, signed] = await session(p.env, [send(PAYEE, '', { value: '1000' }), { name: 'sign_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: '1000' } }]);
    host.sendBody = null;
    await check(`${body}: the send and the sign are errors, and both stay counted as unknown`, () => {
      assert.match(sent, /without a transaction hash or signature/, sent.slice(0, 300));
      assert.match(signed, /without a signed transaction/, signed.slice(0, 300));
      assert.equal(signer.length - mark, 2);
      assert.equal(ledgerOf(p.ledger).filter((l) => JSON.stringify(l).includes('"unknown"')).length, 2, JSON.stringify(ledgerOf(p.ledger)).slice(0, 600));
    });
  }
  const s = await open(cleanEnv({ ...HOSTED, AGENTWALLET_AUTOPAY_ASSETS: 'native' }), { preload: true });
  const pay = { name: 'pay_x402', arguments: { url: `http://127.0.0.1:${paywall.address().port}/a`, wallet_id: 1 } };
  host.sendBody = 'null';
  const mark = signer.length;
  const first = await s.call(pay);
  host.sendBody = null;
  const second = json(await s.call(pay));
  const third = json(await s.call({ ...pay, arguments: { ...pay.arguments, fresh_authorization: true } }));
  const [signed] = await session(cleanEnv(HOSTED), [{ name: 'sign_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: '1' } }]);
  await s.close();
  await check('a pay_x402 transfer answered null is remembered: the identical call sends no second transfer', () => {
    assert.match(first, /without a transaction hash/, first.slice(0, 300));
    assert.equal(second?.payment_made, false, JSON.stringify(second).slice(0, 400));
    assert.equal(second?.earlier_payment_outcome, 'unknown');
  });
  await check('control: fresh_authorization pays once more, and an ordinary sign returns its transaction', () => {
    assert.equal(third?.payment_made, true, JSON.stringify(third).slice(0, 400));
    assert.match(signed, /0x02ab/, signed.slice(0, 300));
    assert.equal(signer.length - mark, 3);
  });
}

console.log('\nC. A cancellation during the last reads stops the call\n');
{
  const p = policyEnv('c', { native_budget: { 8453: { daily: '1' } }, unknown_calls: 'allow' });
  const s = await open(p.env);
  host.walletDelay = 900;
  let mark = signer.length;
  const started = s.begin(send(FORWARDER, CALL, { value: '1000' }), 2500);
  await sleep(300);
  s.cancel(started.id);
  await started.answer;
  await check('hosted: cancelled while the wallet address is read, it does not reach the signer and frees the budget', () => {
    assert.equal(signer.length, mark);
    assert.match(JSON.stringify(ledgerOf(p.ledger)), /void/, JSON.stringify(ledgerOf(p.ledger)).slice(0, 500));
  });
  host.walletDelay = 0;
  const again = await s.call(send(FORWARDER, CALL, { value: '1000' }));
  await s.close();
  await check('control: the same send, not cancelled, goes out', () => { assert.match(again, /tx_hash/, again.slice(0, 300)); assert.equal(signer.length, mark + 1); });

  const l = await open(local(8453, 'small'));
  const transfer = { name: 'send_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id: 8453, value: '1' } };
  // An uncancelled send first, to learn how many nonce reads one makes: the last is the one the signature waits on.
  let asked = node.nonceAsked;
  await l.call(transfer);
  const reads = node.nonceAsked - asked;
  node.nonceDelay = 800;
  asked = node.nonceAsked;
  mark = rawSent.length;
  const begun = l.begin(transfer, 800 * reads + 2500);
  for (let i = 0; i < 200 && node.nonceAsked < asked + reads; i++) await sleep(20);
  l.cancel(begun.id);
  await begun.answer;
  node.nonceDelay = 0;
  await check('local: cancelled while the nonce is read, nothing is broadcast', () => { assert.ok(reads >= 1); assert.equal(node.nonceAsked, asked + reads); assert.equal(rawSent.length, mark); });
  const sent = json(await l.call(transfer));
  await l.close();
  await check('control: the next send goes out', () => { assert.match(String(sent?.tx_hash), /^0x[0-9a-f]{64}$/); assert.equal(rawSent.length, mark + 1); });
}

console.log('\nP. An unlimited Permit2 permit at a contract that forwards it\n');
{
  const abi = parseAbi([
    'struct D { address token; uint160 amount; uint48 expiration; uint48 nonce; }',
    'struct S { D details; address spender; uint256 sigDeadline; }',
    'struct B { D[] details; address spender; uint256 sigDeadline; }',
    'function permit(address owner, S permitSingle, bytes signature)',
    'function permitBatch(address owner, B permitBatch, bytes signature)',
    'function multicall(bytes[] data)',
  ]);
  const MAX160 = (1n << 160n) - 1n;
  const d = (amount) => ({ token: USDC, amount, expiration: 2000000000, nonce: 0 });
  const single = (amount) => encodeFunctionData({ abi, functionName: 'permit', args: [WALLET, { details: d(amount), spender: SPENDER, sigDeadline: 1n }, '0x12'] });
  const batch = (...amounts) => encodeFunctionData({ abi, functionName: 'permitBatch', args: [WALLET, { details: amounts.map(d), spender: SPENDER, sigDeadline: 1n }, '0x12'] });
  const multi = (...calls) => encodeFunctionData({ abi, functionName: 'multicall', args: [calls] });
  const bad = [single(MAX160), batch(1n, MAX160), multi(CALL, single(MAX160)), multi(batch(MAX160)), multi(multi(batch(MAX160)))];
  const good = [single(5n), batch(5n, 6n), multi(single(5n), batch(5n))];

  let mark = signer.length;
  let out = await session(cleanEnv(HOSTED), [...bad.map((x) => send(FORWARDER, x)), { name: 'simulate_transaction', arguments: { wallet_id: 1, to: FORWARDER, chain_id: 8453, data: bad[1] } }]);
  await check('hosted, no policy: single, batch, and both inside a multicall are refused', () => {
    for (const o of out) assert.match(o, /unlimited approval of .* is refused by default/, o.slice(0, 300));
    assert.equal(signer.length, mark);
  });
  out = await session(cleanEnv(HOSTED), [send(FORWARDER, batch(MAX160).slice(0, 300))]);
  await check('a batch that cannot be decoded is refused', () => assert.match(out[0], /could not be decoded/, out[0].slice(0, 300)));
  out = await session(cleanEnv(HOSTED), good.map((x) => send(FORWARDER, x)));
  await check('control: bounded permits pass as before', () => { for (const o of out) assert.match(o, /tx_hash/, o.slice(0, 300)); });
  out = await session(cleanEnv({ ...HOSTED, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), bad.map((x) => send(FORWARDER, x)));
  await check('control: the operator can still open unlimited approvals', () => { for (const o of out) assert.match(o, /tx_hash/, o.slice(0, 300)); });

  mark = signer.length;
  out = await session(policyEnv('p', { budget: { daily: '1' }, contracts: { allow: [FORWARDER] } }).env, [send(FORWARDER, bad[1]), send(FORWARDER, bad[3]), send(FORWARDER, bad[0])]);
  await check('under a policy that lists the contract, the unlimited permits are refused', () => { for (const o of out) assert.match(o, /policy: an unlimited approval/, o.slice(0, 300)); assert.equal(signer.length, mark); });
  out = await session(policyEnv('p2', { budget: { daily: '1' }, contracts: { allow: [FORWARDER] } }).env, [send(FORWARDER, good[1])]);
  await check('a bounded batch at a listed contract is refused under a policy (since 1.14.41)', () => assert.match(out[0], /Permit2 batch permit/, out[0].slice(0, 300)));

  const L = (data) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to: FORWARDER, chain_id: 8453, value: '0', data } });
  mark = rawSent.length;
  out = await session(local(8453, 'small', { AGENTWALLET_MAX_TX_TOKEN: '1' }), [L(batch(5n)), L(multi(batch(5n)))]);
  await check('local, with a token cap: a batch permit the cap cannot price is refused, alone and wrapped', () => { for (const o of out) assert.match(o, /is a Permit2 function aimed at/, o.slice(0, 300)); assert.equal(rawSent.length, mark); });
  out = await session(cleanEnv(HOSTED), [send(PERMIT2, single(5n))]);
  await check('control: a bounded single permit at Permit2 itself passes', () => assert.match(out[0], /tx_hash/, out[0].slice(0, 300)));
}

console.log('\nL. The L1 data fee on a chain the operator added\n');
{
  const tx = (chain_id, name = 'send_transaction') => ({ name, arguments: { wallet_id: 0, to: PAYEE, chain_id, value: name === 'send_transaction' ? '1' : '0' } });
  const run = (chain, mode, extra) => session(local(chain, mode, extra), [tx(chain), tx(chain, 'simulate_transaction')]);
  const count = (chain, mode) => rawSent.filter((x) => x.chain === String(chain) && x.mode === mode).length;

  let out = await run(34443, 'big');
  await check('a fee above the cap refuses the send, and the dry run says so', () => {
    assert.match(out[0], /L1 data fee of 0\.02/, out[0].slice(0, 300));
    assert.match(String(json(out[1])?.guards?.fee_cap), /would refuse/, out[1].slice(0, 400));
    assert.equal(count(34443, 'big'), 0);
  });
  out = await run(34443, 'small');
  await check('control: a small fee passes and is reported', () => assert.equal(json(out[0])?.l1_data_fee, '0.000003', out[0].slice(0, 300)));
  out = await run(5000, 'ratio');
  await check('on Mantle the fee is taken at the oracle\'s rate for the chain\'s coin', () => assert.match(out[0], /L1 data fee of 0\.021/, out[0].slice(0, 300)));
  out = await run(5000, 'small');
  await check('and a rate that cannot be read refuses', () => assert.match(out[0], /fee oracle could not be read/, out[0].slice(0, 300)));
  out = await run(34443, 'err');
  await check('an oracle that is there and cannot be read refuses', () => { assert.match(out[0], /fee oracle could not be read/, out[0].slice(0, 300)); assert.equal(count(34443, 'err'), 0); });
  for (const mode of ['none', 'errnone']) {
    out = await run(59144, mode);
    await check(`control: a chain with no oracle sends and reports no L1 fee (${mode})`, () => { const row = json(out[0]); assert.match(String(row?.tx_hash), /^0x/, out[0].slice(0, 300)); assert.equal('l1_data_fee' in row, false); });
  }
  const asked = node.oracle.length;
  out = await run(137, 'big');
  await check('control: a built-in chain with no such fee is not asked', () => { assert.match(String(json(out[0])?.tx_hash), /^0x/, out[0].slice(0, 300)); assert.equal(node.oracle.length, asked); });
}

api.close(); paywall.close(); evm.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
