/**
 * 1.14.41 regression tests. Each section has controls that held before.
 *
 * F. The operator fee of an OP Stack chain counts toward the fee cap.
 * P. Under a policy a bounded Permit2 permit is counted at a contract that
 *    forwards it, and a batch permit is refused there.
 * A. AGENTWALLET_APPROVALS=0 holds whatever the agent passes.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11441.test.mjs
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

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11441-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const OTHER = '0x9999999999999999999999999999999999999999';
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const FORWARDER = '0x7777777777777777777777777777777777777777';
const UNLISTED = '0x8888888888888888888888888888888888888888';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const WALLET = '0x1111111111111111111111111111111111111111';

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** Runs the calls one after another in one server and returns their texts. */
async function session(env, calls, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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
  const exited = new Promise((r) => child.on('exit', r));
  const ask = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 45000).unref();
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
  });
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  const out = [];
  for (const c of calls) out.push(await ask('tools/call', c));
  child.kill();
  await exited;
  return out;
}

/* The hosted API: signs, and keeps approvals. */
const signer = [];
const approvals = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      signer.push({ op: m[1], body });
      return reply(m[1] === 'sign' ? { raw_tx: '0x02ab' } : { tx_hash: '0x' + (0xb000 + signer.length).toString(16).padStart(64, '0'), chain_id: body.chain_id });
    }
    if (path.startsWith('/approvals')) { approvals.push({ method: req.method, path }); return reply({ success: true, id: 7, expires_at: '2030-01-01 00:00:00' }); }
    if (path === '/eth-call') return reply({ result: '0x' + (6n).toString(16).padStart(64, '0'), ...(body.from ? { from: body.from } : {}) });
    if (path === '/wallets/1') return reply({ id: 1, address: WALLET });
    reply({});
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

/* A node for local mode: /<chain>/<mode>/. */
const ORACLE = '0x420000000000000000000000000000000000000f';
const L1 = 10n ** 12n;
const RATIO = 7960n;
const GAS = 173000n;
const PER_GAS = 10n ** 10n; // the block's base fee; the client quotes a little above it
const rawSent = [];
const operatorGas = [];
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const [, chain, mode] = req.url.split('/');
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const err = (message, code = -32000) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
      const num = (v) => ok('0x' + BigInt(v).toString(16).padStart(64, '0'));
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + Number(chain).toString(16));
        case 'eth_getTransactionCount': return ok('0x0');
        case 'eth_getCode': return ok(String(m.params[0]).toLowerCase() === ORACLE ? '0x6080' : '0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x' + GAS.toString(16));
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0x' + PER_GAS.toString(16));
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0x' + PER_GAS.toString(16), timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': rawSent.push({ chain, mode }); return ok(keccak256(m.params[0]));
        case 'eth_call': {
          const to = String(m.params[0]?.to || '').toLowerCase();
          const data = String(m.params[0]?.data || '');
          if (to !== ORACLE) return data.startsWith('0x313ce567') ? err('execution reverted') : ok('0x');
          if (data.startsWith('0x06f837d3')) return num(RATIO);
          if (data.startsWith('0x275aedd2')) {
            const gas = BigInt('0x' + data.slice(10));
            operatorGas.push(gas);
            if (mode === 'fee') return num(gas * 10n ** 10n); // Mantle's setting: 0.01 for a million gas
            if (mode === 'zero') return num(0);
            if (mode === 'old') return err('execution reverted', 3);
            if (mode === 'old32') return err('execution reverted');
            if (mode === 'empty') return ok('0x');
            if (mode === 'short') return ok('0x01');
            return err('upstream unavailable', -32001);
          }
          return num(L1);
        }
        default: return err(`mock: ${m.method} not served`, -32601);
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));
const NODE = `http://127.0.0.1:${evm.address().port}`;
const local = (chain, mode, extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `${NODE}/${chain}/${mode}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });

/* A paywall above the default cap of 1. */
const paywall = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '5000000', asset: USDC, payTo: PAYEE, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));

console.log('\nF. The operator fee counts toward the fee cap\n');
{
  const send = (chain_id) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id, value: '1', gas_limit: String(GAS), max_fee: String(PER_GAS), priority_fee: '1' } });
  const dry = (chain_id) => ({ name: 'simulate_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id, value: '0' } });
  const count = (chain, mode) => rawSent.filter((x) => x.chain === String(chain) && x.mode === mode).length;
  const gasFee = GAS * PER_GAS; // 0.00173
  const l1 = L1 * RATIO; // 0.00796
  const opFee = GAS * 10n ** 10n; // 0.00173
  assert.ok(gasFee + l1 < 10n ** 16n && gasFee + l1 + opFee > 10n ** 16n); // under the default cap without it, above with it

  let out = await session(local(5000, 'fee'), [send(5000), dry(5000)]);
  await check('Mantle: a send whose operator fee takes it over the cap is refused, and the dry run says so', () => {
    assert.match(out[0], /plus an operator fee of 0\.00173\b/, out[0].slice(0, 400));
    assert.equal(count(5000, 'fee'), 0);
    assert.match(String(json(out[1])?.guards?.fee_cap), /would refuse/, out[1].slice(0, 400));
    assert.equal(json(out[1])?.operator_fee, '0.00173');
  });
  out = await session(local(5000, 'fee', { AGENTWALLET_MAX_FEE_NATIVE: '0.02' }), [send(5000)]);
  await check('it is asked for the gas limit, taken as it is, and added once', () => {
    const row = json(out[0]);
    assert.match(String(row?.tx_hash), /^0x/, out[0].slice(0, 400));
    assert.equal(row.l1_data_fee, '0.00796');
    assert.equal(row.operator_fee, '0.00173');
    assert.equal(row.worst_case_fee, '0.01142');
    assert.ok(operatorGas.length >= 3 && operatorGas.every((g) => g === GAS), String(operatorGas));
  });
  out = await session(local(8453, 'fee', { AGENTWALLET_MAX_FEE_NATIVE: '0.003' }), [send(8453)]);
  await check('a built-in OP Stack chain is asked as well', () => { assert.match(out[0], /plus an operator fee of 0\.00173\b/, out[0].slice(0, 400)); assert.equal(count(8453, 'fee'), 0); });
  for (const mode of ['zero', 'old', 'old32', 'empty']) {
    out = await session(local(34443, mode), [send(34443)]);
    await check(`control: a chain that charges none sends and reports none (${mode})`, () => {
      const row = json(out[0]);
      assert.match(String(row?.tx_hash), /^0x/, out[0].slice(0, 400));
      assert.equal('operator_fee' in row, false);
      assert.equal(row.l1_data_fee, '0.000001');
    });
  }
  for (const mode of ['short', 'down']) {
    out = await session(local(34443, mode), [send(34443), dry(34443)]);
    await check(`an operator fee that cannot be read refuses the send and the dry run (${mode})`, () => {
      assert.match(out[0], /fee oracle could not be read/, out[0].slice(0, 400));
      assert.equal(count(34443, mode), 0);
      assert.equal(json(out[1])?.ok, false, out[1].slice(0, 400));
    });
  }
}

console.log('\nP. A bounded Permit2 permit at a contract that forwards it, under a policy\n');
{
  const abi = parseAbi([
    'struct D { address token; uint160 amount; uint48 expiration; uint48 nonce; }',
    'struct S { D details; address spender; uint256 sigDeadline; }',
    'struct B { D[] details; address spender; uint256 sigDeadline; }',
    'function permit(address owner, S permitSingle, bytes signature)',
    'function permit(address owner, B permitBatch, bytes signature)',
    'function permitBatch(address owner, B permitBatch, bytes signature)',
    'function multicall(bytes[] data)',
  ]);
  const d = (amount, token = USDC) => ({ token, amount, expiration: 2000000000, nonce: 0 });
  const single = (amount, token = USDC, spender = SPENDER) => encodeFunctionData({ abi, functionName: 'permit', args: [WALLET, { details: d(amount, token), spender, sigDeadline: 1n }, '0x12'] });
  const batch = (...amounts) => encodeFunctionData({ abi, functionName: 'permitBatch', args: [WALLET, { details: amounts.map((a) => d(a)), spender: SPENDER, sigDeadline: 1n }, '0x12'] });
  const batch2 = '0x2a2d80d1' + batch(5n).slice(10);
  const multi = (...calls) => encodeFunctionData({ abi, functionName: 'multicall', args: [calls] });
  const call = (data, to = FORWARDER, name = 'send_transaction') => ({ name, arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', data } });
  const listed = { contracts: { allow: [FORWARDER] } };
  const run = async (name, pol, calls) => {
    const p = policyEnv(name, pol);
    const mark = signer.length;
    const out = await session(p.env, calls);
    return { out, sent: signer.length - mark, ledger: ledgerOf(p.ledger) };
  };

  let r = await run('budget', { budget: { daily: '1' }, ...listed }, [
    call(single((1n << 128n) - 1n)), call(single(2_000_000n)), call(single(2_000_000n), FORWARDER, 'sign_transaction'), call(single(2_000_000n), FORWARDER, 'simulate_transaction'),
  ]);
  await check('a permit above the budget is refused on send and sign, and the dry run names the approval', () => {
    for (const o of r.out.slice(0, 3)) assert.match(o, /budget/, o.slice(0, 300));
    assert.equal(r.sent, 0);
    const dry = json(r.out[3]);
    assert.equal(dry?.ok, false, r.out[3].slice(0, 400));
    assert.equal(dry.moves.kind, 'approval');
    assert.equal(dry.moves.to.toLowerCase(), SPENDER);
    assert.equal(Number(dry.moves.amount), 2);
  });
  r = await run('sum', { budget: { daily: '1' }, ...listed }, [call(single(600_000n)), call(single(600_000n)), call(single(300_000n))]);
  await check('permits inside the budget go out and are added up on the ledger', () => {
    assert.match(r.out[0], /tx_hash/, r.out[0].slice(0, 300));
    assert.match(r.out[1], /budget/, r.out[1].slice(0, 300));
    assert.match(r.out[2], /tx_hash/, r.out[2].slice(0, 300));
    assert.equal(r.sent, 2);
    assert.ok(r.ledger.some((l) => JSON.stringify(l).includes('approval')), JSON.stringify(r.ledger).slice(0, 400));
  });
  r = await run('lists', { recipients: { allow: [WALLET] }, ...listed }, [call(single(5n)), call(single(5n, USDC, WALLET))]);
  await check('the spender is held to recipients.allow', () => { assert.match(r.out[0], /recipients\.allow/, r.out[0].slice(0, 300)); assert.match(r.out[1], /tx_hash/, r.out[1].slice(0, 300)); assert.equal(r.sent, 1); });
  r = await run('assets', { assets: { allow: ['8453:' + USDC] }, ...listed }, [call(single(5n, OTHER)), call(single(5n))]);
  await check('the token is held to assets.allow', () => { assert.match(r.out[0], /assets\.allow/, r.out[0].slice(0, 300)); assert.match(r.out[1], /tx_hash/, r.out[1].slice(0, 300)); assert.equal(r.sent, 1); });
  r = await run('unpriced', { budget: { daily: '1' }, unpriced_spends: 'refuse', ...listed }, [call(single(5n, OTHER))]);
  await check('a token with no price is an unpriced spend', () => { assert.match(r.out[0], /unpriced|price/, r.out[0].slice(0, 300)); assert.equal(r.sent, 0); });
  r = await run('unlisted', { budget: { daily: '1' }, ...listed }, [call(single(5n), UNLISTED)]);
  await check('control: at a contract that is not listed it is still refused', () => { assert.match(r.out[0], /contracts\.allow/, r.out[0].slice(0, 300)); assert.equal(r.sent, 0); });
  for (const [name, pol] of [['batch', { budget: { daily: '1' }, ...listed }], ['batchopen', { budget: { daily: '1' }, unknown_calls: 'allow' }]]) {
    r = await run(name, pol, [call(batch(5n)), call(batch2), call(multi(batch(5n))), call(batch(5n), FORWARDER, 'sign_transaction')]);
    await check(`a bounded batch permit is refused under both names and inside a multicall (${name})`, () => { for (const o of r.out) assert.match(o, /Permit2 batch permit/, o.slice(0, 300)); assert.equal(r.sent, 0); });
  }
  r = await run('controls', { budget: { daily: '1' }, ...listed }, [call(single(5n), PERMIT2), call(multi('0xe9ae5c53' + '00'.repeat(32))), call(multi(single(5n)))]);
  await check('control: Permit2 itself and an ordinary multicall pass, a wrapped single permit is refused as before', () => {
    assert.match(r.out[0], /tx_hash/, r.out[0].slice(0, 300));
    assert.match(r.out[1], /tx_hash/, r.out[1].slice(0, 300));
    assert.match(r.out[2], /only when it is sent on its own/, r.out[2].slice(0, 300));
  });
  const out = await session(cleanEnv(HOSTED), [call(single(5n)), call(batch(5n)), call(multi(batch(5n)))]);
  await check('control: with no policy bounded permits pass as before', () => { for (const o of out) assert.match(o, /tx_hash/, o.slice(0, 300)); });
}

console.log('\nA. AGENTWALLET_APPROVALS=0 holds\n');
{
  const url = `http://127.0.0.1:${paywall.address().port}/pay`;
  const pay = (extra = {}) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1, ...extra } });
  const quote = { name: 'quote_x402', arguments: { url } };
  const run = async (extra, calls) => { const mark = approvals.length; const mine = signer.length; const out = (await session(cleanEnv({ ...HOSTED, ...extra }), calls, { preload: true })).map((t) => json(t) ?? t); return { out, asked: approvals.length - mark, signed: signer.length - mine }; };

  let r = await run({ AGENTWALLET_APPROVALS: '0' }, [pay(), pay({ request_approval: true }), pay({ approval_id: '7' }), quote]);
  await check('off: no approval is requested or looked up, whatever the call passes', () => {
    assert.equal(r.asked, 0);
    assert.equal(r.signed, 0);
    for (const o of r.out.slice(0, 3)) {
      assert.equal(o?.payment_made, false, JSON.stringify(o).slice(0, 400));
      assert.equal(o?.approval_pending, undefined);
      assert.match(String(o?.error), /turned emailed approvals off/);
      assert.doesNotMatch(String(o?.error), /Pass request_approval=true/);
    }
  });
  await check('off: the quote does not name the approval as a way through', () => {
    assert.equal(r.out[3]?.would_pay, false, JSON.stringify(r.out[3]).slice(0, 500));
    assert.match(JSON.stringify(r.out[3]), /turned emailed approvals off/);
  });
  for (const [label, extra] of [['unset', {}], ['1', { AGENTWALLET_APPROVALS: '1' }]]) {
    r = await run(extra, [pay(), pay({ request_approval: false })]);
    await check(`control: on (${label}), an approval is requested by default and not when the call declines it`, () => {
      assert.equal(r.out[0]?.approval_pending, true, JSON.stringify(r.out[0]).slice(0, 400));
      assert.equal(r.out[1]?.approval_pending, undefined);
      assert.match(String(r.out[1]?.error), /Pass request_approval=true/);
      assert.equal(r.asked, 1);
    });
  }
}

api.close(); paywall.close(); evm.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
