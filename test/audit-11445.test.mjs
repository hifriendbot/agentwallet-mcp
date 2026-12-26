/**
 * 1.14.45 regression tests. Each section has controls that held before.
 *
 * P. A permit of the chain's coin sent to a contract that passes it on is not
 *    recorded under that contract while native_budget covers the chain.
 * K. Two keys that differ only in invisible characters stay two keys.
 * R. The token risk verdict reads more of the owner powers and liquidity.
 * X. An endpoint that changes the shape of its payment request gets the live
 *    authorization again and no second one.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11445.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbi } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const { NATIVE_COIN_TOKENS } = await import('../build/wrapped-native.js');
const { printableJson } = await import('../build/text.js');
const { assessGoPlus } = await import('../build/token-risk.js');
const dir = mkdtempSync(join(tmpdir(), 'agw-11445-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAccount(KEY).address;
const TOKEN = '0x9999999999999999999999999999999999999999';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const ROUTER = '0x7777777777777777777777777777777777777777'; // declines decimals()
const OP_ORACLE = '0x420000000000000000000000000000000000000f';
const SCROLL_ORACLE = '0x5300000000000000000000000000000000000002';
const MORPH_ORACLE = '0x530000000000000000000000000000000000000f';
const COIN_UNIT = 10n ** 18n;

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** Runs the calls one after another in one server and returns their texts. */
async function session(env, calls, preload = false) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  let gone = false;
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
  const exited = new Promise((r) => child.on('exit', () => { gone = true; for (const f of pending.values()) f({ error: `the server exited; stderr: ${stderr.slice(-300)}` }); pending.clear(); r(); }));
  const ask = (method, params) => new Promise((resolve) => {
    if (gone) return resolve(`the server exited; stderr: ${stderr.slice(-300)}`);
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 20000).unref();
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

/* The node: /<chain>/<name>/. A run registers what its own node answers under its name. */
const nodes = new Map();
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const [, chain, name] = req.url.split('/');
    const node = nodes.get(name);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const revert = () => ({ jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + Number(chain).toString(16));
        case 'eth_getTransactionCount': return ok('0x' + node.sent.length.toString(16));
        case 'eth_getBalance': if (node.moving) { node.wei ??= 10n ** 21n; const now = node.wei; if (node.moving === 'always' || (node.moves = (node.moves ?? 0) + 1) === 1) node.wei += 1n; return ok('0x' + now.toString(16)); }
          if (node.silent) return { jsonrpc: '2.0', id: m.id, error: { code: -32603, message: 'busy' } }; return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': node.allowance = node.allowanceLater ?? node.allowance; return ok('0x5208');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', ...(node.legacy ? {} : { baseFeePerGas: '0xf4240' }), timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_getCode': return ok(node.oracles?.[String(m.params[0]).toLowerCase()] !== undefined ? '0x6080' : '0x');
        case 'eth_sendRawTransaction': node.sent.push(m.params[0]); return ok(keccak256(m.params[0]));
        case 'eth_call': {
          const to = String(m.params[0]?.to || '').toLowerCase();
          const data = String(m.params[0]?.data || '');
          if ([OP_ORACLE, SCROLL_ORACLE, MORPH_ORACLE].includes(to)) {
            node.asked.push({ to, data });
            const fee = node.oracles?.[to];
            if (fee === undefined) return node.strict ? { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'no contract there' } } : ok('0x');
            if (fee === 'revert') return revert();
            if (fee === 'nonsense') return ok('0x1234');
            return ok('0x' + word(fee));
          }
          if (data.startsWith('0x313ce567') && node.invalid) return { jsonrpc: '2.0', id: m.id, error: node.invalid };
          if (data.startsWith('0x313ce567')) return to === ROUTER ? revert() : ok('0x' + word(node.decimals ?? 18));
          if (data.startsWith('0x70a08231')) {
            node.balances = (node.balances ?? 0) + 1;
            if (node.invalid) return { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'invalid opcode: INVALID' } };
            if (node.moving && to === node.coin) return ok('0x' + word(node.wei));
            if (node.silent) return { jsonrpc: '2.0', id: m.id, error: { code: -32603, message: 'busy' } };
            const scale = 10n ** BigInt(18 - (node.decimals ?? 18));
            return ok('0x' + word(to === node.coin ? 10n ** 21n / scale : 7n * 10n ** 20n / scale));
          }
          if (data.startsWith('0xdd62ed3e')) return ok('0x' + word(node.allowance ?? 0n));
          return ok('0x');
        }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    const msg = JSON.parse(raw);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));
const NODE = `http://127.0.0.1:${evm.address().port}`;

/** One server in local mode against a node of its own. */
async function run(name, chain, calls, { env = {}, policy = null, node = {} } = {}) {
  const mine = { sent: [], asked: [], ...node };
  nodes.set(name, mine);
  const ledger = join(dir, `${name}-ledger.jsonl`);
  const extra = {};
  if (policy) {
    const file = join(dir, `${name}.json`);
    writeFileSync(file, JSON.stringify({ version: 1, ...policy }));
    Object.assign(extra, { AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: ledger });
  }
  const out = await session(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `${NODE}/${chain}/${name}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra, ...env }), calls);
  return { out, sent: mine.sent, asked: mine.asked, balances: mine.balances ?? 0, ledger: existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json) : [] };
}
const went = (t) => assert.match(String(json(t)?.tx_hash), /^0x[0-9a-f]{64}$/, String(t).slice(0, 400));
const refused = (t, why) => { assert.equal(json(t)?.tx_hash, undefined, String(t).slice(0, 400)); assert.match(t, why, String(t).slice(0, 400)); };
const enc = (signature, ...args) => encodeFunctionData({ abi: parseAbi([`function ${signature}`]), args });
const call = (chain_id, to, data, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id, value, ...(data ? { data } : {}) } });

console.log('\nP. A permit passed on to the coin of the chain\n');
{
  const FORWARDER = '0x8888888888888888888888888888888888888888'; // answers decimals() as a token does
  const permit = (n) => '0xd505accf' + word(OWN) + word(SPENDER) + word(BigInt(n) * COIN_UNIT) + word(1) + word(27) + word(2) + word(3);
  for (const chain of [42220, 1440000]) {
    const COIN = NATIVE_COIN_TOKENS[chain].address;
    const calls = [call(chain, COIN, permit(5)), call(chain, FORWARDER, permit(5)), call(chain, FORWARDER, enc('approve(address,uint256)', SPENDER, 5n)), call(chain, COIN, permit(1))];
    let r = await run(`budget${chain}`, chain, calls, { policy: { native_budget: { [chain]: { daily: '1' } } } });
    await check(`${chain}: under native_budget a permit at a contract the operator has not named is refused`, () => { refused(r.out[0], /daily budget of 1 would be exceeded/); refused(r.out[1], /not listed in contracts\.allow/); });
    await check(`${chain}: control: an approval there and a permit of the coin inside the budget go out`, () => { went(r.out[2]); went(r.out[3]); });
    r = await run(`named${chain}`, chain, [calls[1]], { policy: { native_budget: { [chain]: { daily: '1' } }, contracts: { allow: [`${chain}:${FORWARDER}`] } } });
    await check(`${chain}: control: at a contract the operator named it goes out`, () => went(r.out[0]));
    r = await run(`nobudget${chain}`, chain, [calls[1]], { policy: { chains: { allow: [chain] } } });
    await check(`${chain}: control: with no native_budget it goes out as before`, () => went(r.out[0]));
  }
  const r = await run('nocoin', 59144, [call(59144, FORWARDER, permit(5))], { policy: { native_budget: { 59144: { daily: '1' } } } });
  await check('control: on a chain whose coin has no token contract it goes out as before', () => went(r.out[0]));
}

console.log('\nK. Keys that differ only in what cannot be seen\n');
{
  const Z = String.fromCharCode(0x200b);
  const W = String.fromCharCode(0x2060);
  const show = (o) => JSON.parse(JSON.stringify(o, printableJson));
  await check('a real field keeps its value whichever comes first, and the other is named for what it is', () => {
    for (const o of [{ payment_made: false, [`payment_made${Z}`]: true }, { [`payment_made${Z}`]: true, payment_made: false }]) {
      assert.deepEqual(show(o), { payment_made: false, 'payment_made (hidden characters removed)': true });
    }
    assert.deepEqual(show({ result: { status: 'failed', [`sta${Z}tus`]: 'paid' } }).result, { status: 'failed', 'status (hidden characters removed)': 'paid' });
  });
  await check('several of them, and one that takes the added name already, all stay', () => {
    const got = show({ a: 1, [`a${Z}`]: 2, [`a${W}`]: 3, 'a (hidden characters removed)': 4 });
    assert.deepEqual(Object.values(got).sort(), [1, 2, 3, 4]);
    assert.equal(got.a, 1);
    assert.equal(got['a (hidden characters removed)'], 4);
  });
  await check('a key that spells __proto__ stays a key', () => assert.match(JSON.stringify(JSON.parse(`{"__proto__${Z}":{"x":1},"b":2}`), printableJson), /"__proto__":\{"x":1\}/));
  await check('control: one hidden key alone is shown under its clean name', () => assert.deepEqual(show({ [`sym${Z}bol`]: 'USDC', n: 1 }), { symbol: 'USDC', n: 1 }));
  await check('fifty thousand of them take no time to speak of', () => {
    const many = {};
    for (let i = 0; i < 50_000; i++) many['k' + String.fromCodePoint(0xe0100 + (i % 200)) + String.fromCodePoint(0xe0100 + Math.floor(i / 200))] = i;
    const t0 = Date.now();
    assert.equal(Object.keys(show(many)).length, 50_000);
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
  });
}

console.log('\nR. The token risk verdict\n');
{
  const clean = { is_honeypot: '0', is_open_source: '1', is_in_dex: '1', holder_count: '5000', buy_tax: '0', sell_tax: '0', cannot_buy: '0', can_take_back_ownership: '0', honeypot_with_same_creator: '0', is_whitelisted: '0', anti_whale_modifiable: '0' };
  const lp = (percent, locked = 0, contract = 0) => [{ percent: String(percent), is_locked: locked, is_contract: contract }];
  const flags = (more) => assessGoPlus({ ...clean, ...more }).flags;
  await check('control: a clean record is low with no flag', () => { const r = assessGoPlus(clean); assert.equal(r.level, 'low'); assert.deepEqual(r.flags, []); });
  await check('each of the fields is read and named', () => {
    assert.deepEqual(flags({ can_take_back_ownership: '1' }), ['ownership_reclaimable']);
    assert.deepEqual(flags({ honeypot_with_same_creator: '3' }), ['creator_made_honeypots']);
    assert.deepEqual(flags({ cannot_buy: '1' }), ['cannot_buy']);
    assert.deepEqual(flags({ anti_whale_modifiable: '1' }), ['limits_modifiable']);
    assert.deepEqual(flags({ is_whitelisted: '1' }), ['whitelist']);
    assert.deepEqual(flags({ lp_holders: lp(0.99) }), ['liquidity_unlocked']);
  });
  await check('the serious ones are not low, and all of them together are high', () => {
    for (const more of [{ can_take_back_ownership: '1' }, { honeypot_with_same_creator: '1' }, { cannot_buy: '1' }, { lp_holders: lp(0.99) }]) assert.equal(assessGoPlus({ ...clean, ...more }).level, 'medium', JSON.stringify(more));
    assert.equal(assessGoPlus({ ...clean, can_take_back_ownership: '1', honeypot_with_same_creator: '1', cannot_buy: '1', lp_holders: lp(0.99) }).level, 'high');
  });
  await check('control: liquidity that is locked, held by a contract or spread out is not flagged', () => { for (const h of [lp(0.99, 1), lp(0.99, 0, 1), lp(0.3)]) assert.deepEqual(flags({ lp_holders: h }), []); });
  await check('one small pool of a widely traded token is not its liquidity, and a position list adds little', () => {
    const holder = (value, nft) => [{ percent: '0.92', value: String(value), is_locked: 0, is_contract: 0, NFT_list: nft ? [{ NFT_id: '1', value: String(value) }] : null }];
    const dex = [{ liquidity: '9500' }, { liquidity: '145000' }];
    for (const nft of [true, false]) assert.deepEqual(flags({ lp_holders: holder(9400, nft), dex }), []);
    const most = assessGoPlus({ ...clean, is_mintable: '1', lp_holders: holder(120000, true), dex });
    assert.deepEqual([most.level, most.flags], ['low', ['mintable', 'liquidity_unlocked']]);
    assert.equal(assessGoPlus({ ...clean, lp_holders: holder(120000, false), dex }).level, 'medium');
    assert.deepEqual(flags({ lp_holders: holder(120000, false), dex: [null, { liquidity: 'x' }] }), ['liquidity_unlocked']);
  });
  await check('control: a well-known token with owner powers and an odd record stay readable', () => { assert.equal(assessGoPlus({ ...clean, trust_list: '1', is_whitelisted: '1', anti_whale_modifiable: '1' }).level, 'low'); assert.deepEqual(flags({ lp_holders: [null, 7, {}] }), []); });
}

console.log('\nX. A payment request that changes its shape\n');
{
  const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  const signed = [];
  const api = createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const path = req.url.split('?')[0];
      res.setHeader('content-type', 'application/json');
      if (/x402\/(authorize|permit2)$/.test(path)) { signed.push(path); return res.end(JSON.stringify({ signature: '0x' + 'ab'.repeat(65) })); }
      res.end(JSON.stringify(path === '/wallets/1' ? { id: 1, address: PAYEE } : {}));
    });
  });
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  // Never satisfied, and every answer is another shape of the same request.
  let asked = 0;
  const wall = createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const v2 = asked % 2 === 1;
      const max = 300 + 60 * (asked % 3);
      if (!req.headers['x-payment'] && !req.headers['payment-signature']) asked++;
      const body = v2
        ? { x402Version: 2, error: 'payment required', resource: { url: 'x' }, accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '10000', asset: USDC, payTo: SPENDER, maxTimeoutSeconds: max, extra: { name: 'USD Coin', version: '2', note: asked } }] }
        : { x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: SPENDER, maxTimeoutSeconds: max, extra: { name: 'USD Coin', version: '2' } }] };
      res.statusCode = 402;
      res.setHeader('content-type', 'application/json');
      if (v2) res.setHeader('payment-required', Buffer.from(JSON.stringify(body)).toString('base64'));
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((r) => wall.listen(0, '127.0.0.1', r));
  const env = cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_MAX_AUTOPAY: '1' });
  const pay = (more = {}) => ({ name: 'pay_x402', arguments: { url: `http://127.0.0.1:${wall.address().port}/item`, wallet_id: 1, ...more } });
  const out = await session(env, [pay(), pay(), pay(), pay()], true);
  await check('control: four calls for one resource, asked for in changing shapes, sign one authorization', () => { assert.equal(asked, 4, out.join('\n').slice(0, 600)); assert.equal(signed.length, 1, out.join('\n').slice(0, 600)); });
  await session(env, [pay(), pay({ fresh_authorization: true })], true);
  await check('control: only fresh_authorization signs another', () => assert.equal(signed.length, 3));
  api.close(); wall.close();
}

evm.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
