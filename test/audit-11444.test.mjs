/**
 * 1.14.44 regression tests. Each section has controls that held before.
 *
 * A. The increases of one batch are judged as their sum when an allowance
 *    increase is asked again with its nonce in hand.
 * C. The coin of more chains is known by its token contract, in the native
 *    cap and in native_budget.
 * L. The L1 data fee of Scroll, of Morph and of a chain built on either
 *    counts toward the fee cap.
 * U. On any other chain the operator added, the contract the coin moves
 *    through is found by its balance of the wallet.
 * B. The Batch precompile of other chains, which acts as the wallet, is
 *    refused while a cap is set.
 * W. A short token word is refused.
 * P. A protocol call that carries a permit, wrapped in an aggregator call.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11444.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeFunctionData, encodeFunctionData, getAddress, keccak256, parseAbi, parseTransaction } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const { NATIVE_COIN_TOKENS } = await import('../build/wrapped-native.js');
const dir = mkdtempSync(join(tmpdir(), 'agw-11444-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAccount(KEY).address;
const TOKEN = '0x9999999999999999999999999999999999999999';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const ROUTER = '0x7777777777777777777777777777777777777777'; // declines decimals()
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const OP_ORACLE = '0x420000000000000000000000000000000000000f';
const SCROLL_ORACLE = '0x5300000000000000000000000000000000000002';
const MORPH_ORACLE = '0x530000000000000000000000000000000000000f';
const MAX = (1n << 256n) - 1n;
const COIN_UNIT = 10n ** 18n;

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** Runs the calls one after another in one server and returns their texts. */
async function session(env, calls) {
  const child = spawn(process.execPath, [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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

console.log('\nA. The increases of one batch, asked again with the nonce in hand\n');
{
  const inc = (n, spender = SPENDER) => enc('increaseAllowance(address,uint256)', spender, BigInt(n));
  const legacy = (n) => enc('increaseApproval(address,uint256)', SPENDER, BigInt(n));
  const batch = (...calls) => call(1, TOKEN, enc('multicall(bytes[])', calls));
  const env = { AGENTWALLET_MAX_TX_TOKEN: '10', AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' };
  const go = (name, later, ...calls) => run(name, 1, [batch(...calls)], { env, node: { decimals: 0, allowance: 0n, allowanceLater: later } });

  let r = await go('grown', 1n, inc(5), inc(5));
  await check('two increases that fit together are refused once the allowance has grown under them', () => {
    refused(r.out[0], /standing allowance of 11 base units/);
    assert.match(r.out[0], /increases of this transaction together/);
    assert.equal(r.sent.length, 0);
  });
  r = await go('grownmixed', 1n, inc(5), legacy(5));
  await check('the same for the two shapes of an increase', () => { refused(r.out[0], /standing allowance of 11 base units/); assert.equal(r.sent.length, 0); });
  r = await go('still', undefined, inc(5), inc(5));
  await check('control: with the allowance unchanged the batch goes out', () => went(r.out[0]));
  r = await go('fits', 1n, inc(4), inc(5));
  await check('control: a batch that still reaches the cap exactly goes out', () => went(r.out[0]));
  r = await go('apart', 5n, inc(5), inc(5, PAYEE));
  await check('control: increases for two spenders are not added to each other', () => went(r.out[0]));
  const dry = (...calls) => ({ name: 'simulate_transaction', arguments: { ...batch(...calls).arguments } });
  r = await run('dry', 1, [dry(inc(10), inc(10)), dry(inc(5), inc(5)), batch(inc(5), inc(5))], { env, node: { decimals: 0, allowance: 0n } });
  await check('the dry run adds up the increases of one batch as the send does, and leaves nothing behind for the send', () => { assert.equal(json(r.out[0])?.ok, false, r.out[0].slice(0, 300)); assert.match(r.out[0], /to 20 base units, above AGENTWALLET_MAX_TX_TOKEN/); assert.equal(json(r.out[1])?.guards?.token_cap, 'ok', r.out[1].slice(0, 300)); went(r.out[2]); });
  r = await run('next', 1, [call(1, TOKEN, inc(5)), call(1, TOKEN, inc(5))], { env, node: { decimals: 0, allowance: 0n, allowanceLater: 1n } });
  await check('an increase starts from what the one before it will leave once the allowance has grown', () => { went(r.out[0]); refused(r.out[1], /standing allowance of 11 base units/); });
  r = await run('alone', 1, [call(1, TOKEN, inc(10))], { env, node: { decimals: 0, allowance: 0n, allowanceLater: 1n } });
  await check('control: a single increase is refused as before, with its own amount', () => { refused(r.out[0], /increase of 10 base units would leave a standing allowance of 11/); });
}

console.log('\nC. The coin of a chain moved through its token contract\n');
{
  const added = { 1440000: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', 1449000: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', 3338: '0x0000000000000000000000000000000000000809', 9990: '0x0000000000000000000000000000000000000809' };
  await check('every entry of the table is a well-formed address with 1 to 18 decimals', () => {
    for (const [id, c] of Object.entries(NATIVE_COIN_TOKENS)) {
      assert.equal(getAddress(c.address), c.address, `${id} ${c.address}`);
      assert.ok(Number.isInteger(c.decimals) && c.decimals >= 1 && c.decimals <= 18, id);
    }
    for (const [id, address] of Object.entries(added)) assert.deepEqual(NATIVE_COIN_TOKENS[id], { address, decimals: 18 }, id);
  });
  for (const [id, coin] of Object.entries(added)) {
    const chain = Number(id);
    const transfer = (token, n) => ({ name: 'transfer_token', arguments: { wallet_id: 0, token, to: PAYEE, amount: String(n), chain_id: chain } });
    const raw = (token, n) => call(chain, token, enc('transfer(address,uint256)', PAYEE, BigInt(n) * COIN_UNIT));
    const approve = (token, n) => call(chain, token, enc('approve(address,uint256)', SPENDER, BigInt(n) * COIN_UNIT));
    let r = await run(`budget${id}`, chain, [raw(coin, 5), transfer(coin, 5), approve(coin, 5), raw(TOKEN, 5), raw(coin, 1), call(chain, PAYEE, null, '1')], { policy: { native_budget: { [id]: { daily: '1' } } } });
    await check(`${id}: native_budget counts a transfer and an approval made through the coin's contract`, () => {
      refused(r.out[0], /daily budget of 1 would be exceeded/);
      assert.equal(json(r.out[1])?.tx_hash, undefined, r.out[1].slice(0, 300));
      refused(r.out[2], /daily budget of 1 would be exceeded/);
    });
    await check(`${id}: control: another token passes, a transfer inside the budget goes out and uses it up for a plain send`, () => { went(r.out[3]); went(r.out[4]); refused(r.out[5], /daily budget of 1 would be exceeded/); assert.equal(r.sent.length, 2); });
    r = await run(`cap${id}`, chain, [raw(coin, 5), approve(coin, 5), raw(TOKEN, 5), raw(coin, 1)], { env: { AGENTWALLET_MAX_TX_NATIVE: '1' } });
    await check(`${id}: AGENTWALLET_MAX_TX_NATIVE holds the same calls, and lets another token and an amount at the cap through`, () => { refused(r.out[0], /AGENTWALLET_MAX_TX_NATIVE/); refused(r.out[1], /AGENTWALLET_MAX_TX_NATIVE/); went(r.out[2]); went(r.out[3]); });
  }
}

console.log('\nU. A chain the operator added whose coin contract is in no table\n');
{
  const chain = 777123;
  const COIN = '0x0000000000000000000000000000000000000abc';
  const xfer = (n) => enc('transfer(address,uint256)', PAYEE, n);
  const appr = (n) => enc('approve(address,uint256)', SPENDER, n);
  const multi = (...calls) => enc('multicall(bytes[])', calls);
  const p2 = (token, n) => enc('approve(address,address,uint160,uint48)', token, SPENDER, n, 1);
  const cap = { AGENTWALLET_MAX_TX_NATIVE: '1' };
  const over = (t) => refused(t, /AGENTWALLET_MAX_TX_NATIVE \(1\)/);
  const one = COIN_UNIT;
  let r = await run('found', chain, [
    call(chain, COIN, xfer(5n * one)), call(chain, COIN, appr(5n * one)), call(chain, COIN, multi(xfer(one), xfer(one))), call(chain, PERMIT2, p2(COIN, 5n * one)), call(chain, COIN, multi(multi(xfer(one)))),
    call(chain, COIN, xfer(one)), call(chain, TOKEN, xfer(5n * one)), call(chain, PERMIT2, p2(TOKEN, 5n * one)), call(chain, TOKEN, multi(multi(xfer(5n * one)))),
  ], { env: cap, node: { coin: COIN } });
  await check('the native cap finds the contract by its balance and holds a transfer, an approval, a batch and a Permit2 approve there', () => { for (const i of [0, 1, 2, 3]) over(r.out[i]); refused(r.out[4], /wraps another multicall/); });
  await check('control: an amount at the cap goes out, and so do the same calls at another token', () => { for (const i of [5, 6, 7, 8]) went(r.out[i]); });
  r = await run('found6', chain, [call(chain, COIN, xfer(5_000_000n)), call(chain, COIN, xfer(1_000_000n))], { env: cap, node: { coin: COIN, decimals: 6 } });
  await check('a contract that shows the coin with 6 decimals is read at 6', () => { over(r.out[0]); went(r.out[1]); });
  r = await run('budgetunlisted', chain, [call(chain, COIN, xfer(1n)), call(chain, TOKEN, xfer(1n)), call(chain, PAYEE, null, String(COIN_UNIT)), call(chain, PAYEE, null, '1')], { policy: { native_budget: { [chain]: { daily: '1' } } }, node: { coin: COIN } });
  await check('a native_budget that does not count the contract refuses a transfer there, and the refused one is not left counted', () => { refused(r.out[0], /native_budget\.777123 does not count that contract/); assert.equal(r.sent.length, 2); assert.equal(r.ledger.filter((l) => l.kind === 'void').length, 1, JSON.stringify(r.ledger).slice(0, 600)); });
  await check('control: another token and the budget itself work as before', () => { went(r.out[1]); went(r.out[2]); refused(r.out[3], /daily budget of 1 would be exceeded/); });
  r = await run('silent', chain, [call(chain, COIN, xfer(1n))], { env: cap, node: { coin: COIN, silent: true } });
  await check('a node that does not answer refuses', () => { refused(r.out[0], /could not be reached to tell whether/); assert.equal(r.sent.length, 0); });
  for (const moving of ['once', 'always']) {
    r = await run(`moving${moving}`, chain, [call(chain, COIN, xfer(5n * one)), call(chain, COIN, appr(5n * one))], { env: cap, node: { coin: COIN, moving } });
    await check(`a balance that changes between the readings does not hide the contract (${moving})`, () => { over(r.out[0]); over(r.out[1]); });
  }
  const self = (token) => enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', token, 5n * one, 1n, 27, '0x' + '00'.repeat(32), '0x' + '00'.repeat(32));
  r = await run('nested', chain, [call(chain, ROUTER, multi(self(COIN))), call(chain, ROUTER, multi(multi(self(COIN)))), call(chain, ROUTER, multi(multi(multi(self(COIN))))), call(chain, ROUTER, multi(multi(self(TOKEN))))], { env: { ...cap, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }, node: { coin: COIN } });
  await check('a permit of the coin is found in a batch inside a batch at a router, and one level more is refused', () => { over(r.out[0]); over(r.out[1]); refused(r.out[2], /wraps one more/); });
  await check('control: one of another token goes out there', () => went(r.out[3]));
  const lots = (n, inner) => multi(...Array.from({ length: n }, () => inner));
  const bad = multi(self(COIN)).slice(0, -128);
  r = await run('bounded', chain, [call(chain, ROUTER, lots(200, '0x12345678')), call(chain, ROUTER, lots(60, lots(60, '0x12345678'))), call(chain, ROUTER, multi(bad))], { env: { ...cap, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }, node: { coin: COIN } });
  await check('control: a long batch at a router goes out; too many calls in all, and one that cannot be decoded, are refused', () => { went(r.out[0]); refused(r.out[1], /2048 in one transaction/); refused(r.out[2], /could not be decoded/); });
  const from = (a, b) => enc('transferFrom(address,address,uint256)', a, b, 5n * one);
  r = await run('collect', chain, [call(chain, COIN, from(PAYEE, OWN)), call(chain, COIN, from(OWN, PAYEE))], { env: cap, node: { coin: COIN } });
  await check('control: collecting the coin another account approved is not a spend, and a transferFrom out of the wallet is', () => { went(r.out[0]); over(r.out[1]); });
  for (const invalid of [{ code: -32000, message: 'invalid opcode: INVALID' }, { code: -32003, message: 'EVM error: InvalidFEOpcode' }, { code: -32603, message: 'evm error: InvalidCode(Opcode(254))' }]) {
    r = await run(`invalid${invalid.code}`, chain, [call(chain, TOKEN, enc('approve(address,uint256)', SPENDER, 42n)), call(chain, TOKEN, enc('transferFrom(address,address,uint256)', OWN, PAYEE, 42n))], { env: cap, node: { coin: COIN, invalid } });
    await check(`control: an old collection that ends an unknown call with INVALID is not refused (${invalid.message})`, () => { went(r.out[0]); went(r.out[1]); });
  }
  r = await run('nocap', chain, [call(chain, COIN, xfer(5n * one))], { node: { coin: COIN } });
  await check('control: with no cap and no budget nothing is asked', () => { went(r.out[0]); assert.equal(r.balances, 0); });
  r = await run('builtin2', 137, [call(137, TOKEN, xfer(5n * one))], { env: cap, node: { coin: TOKEN.toLowerCase() } });
  await check('control: a built-in chain is not asked', () => { went(r.out[0]); assert.equal(r.balances, 0); });
}

console.log('\nL. The L1 data fee of a rollup that is not an OP Stack one\n');
{
  const BIG = 2n * 10n ** 16n;
  const SMALL = 3n * 10n ** 12n;
  const DATA = '0x12345678' + 'ab'.repeat(3000);
  const both = (chain) => [call(chain, ROUTER, DATA, '1'), { name: 'simulate_transaction', arguments: { wallet_id: 0, to: ROUTER, chain_id: chain, value: '1', data: DATA } }];
  const go = (name, chain, node) => run(name, chain, both(chain), { node });
  const feeRefused = (r) => { refused(r.out[0], /L1 data fee of 0\.02/); assert.match(String(json(r.out[1])?.guards?.fee_cap), /would refuse/, r.out[1].slice(0, 400)); assert.equal(r.sent.length, 0); };
  const odd = await go('oddfork', 777003, { oracles: { [MORPH_ORACLE]: SMALL, [SCROLL_ORACLE]: 'revert' } });
  await check('a chain built on Morph, where another contract sits at the address Scroll uses, is read at the right one', () => { went(odd.out[0]); assert.equal(json(odd.out[0]).l1_data_fee, '0.000003'); });
  const cases = [['Scroll', 534352, SCROLL_ORACLE], ['Scroll Sepolia', 534351, SCROLL_ORACLE], ['Morph', 2818, MORPH_ORACLE], ['Morph Hoodi', 2910, MORPH_ORACLE], ['a chain built on Scroll', 777001, SCROLL_ORACLE], ['a chain built on Morph', 777002, MORPH_ORACLE]];
  for (const [label, chain, oracle] of cases) {
    let r = await go(`big${chain}`, chain, { oracles: { [oracle]: BIG } });
    await check(`${label}: a data fee above the cap refuses the send, and the dry run says so`, () => feeRefused(r));
    r = await go(`small${chain}`, chain, { oracles: { [oracle]: SMALL } });
    await check(`${label}: control: a small fee passes and is reported`, () => { went(r.out[0]); assert.equal(json(r.out[0]).l1_data_fee, '0.000003'); assert.equal(json(r.out[1]).l1_data_fee, '0.000003', r.out[1].slice(0, 400)); });
    for (const how of ['revert', 'nonsense']) {
      r = await go(`${how}${chain}`, chain, { oracles: { [oracle]: how } });
      await check(`${label}: an oracle that cannot be read refuses (${how})`, () => { refused(r.out[0], /fee oracle could not be read/); assert.equal(json(r.out[1])?.ok, false, r.out[1].slice(0, 300)); assert.equal(r.sent.length, 0); });
    }
  }
  for (const legacy of [false, true]) {
    const r = await go(`bytes${legacy}`, 534352, { oracles: { [SCROLL_ORACLE]: SMALL }, legacy });
    await check(`the bytes measured are the whole signed transaction, never fewer than what is sent (${legacy ? 'legacy' : 'EIP-1559'})`, () => {
      went(r.out[0]);
      const [measured] = decodeFunctionData({ abi: parseAbi(['function getL1Fee(bytes)']), data: r.asked[0].data }).args;
      assert.ok(measured.length >= r.sent[0].length, `${measured.length} < ${r.sent[0].length}`);
      assert.ok(measured.length <= r.sent[0].length + 24, `${measured.length} against ${r.sent[0].length}`);
      assert.equal(parseTransaction(measured).data, DATA);
      assert.equal(parseTransaction(r.sent[0]).type, legacy ? 'legacy' : 'eip1559');
    });
  }
  for (const strict of [false, true]) {
    const r = await go(`none${strict}`, 59144, { strict });
    await check(`control: a chain with none of the oracles sends and reports no L1 fee (${strict ? 'the node answers with an error' : 'the node answers with nothing'})`, () => { went(r.out[0]); assert.equal('l1_data_fee' in json(r.out[0]), false); });
  }
  let r = await go('devnet', 534352, {});
  await check('control: a development chain under the id of Scroll, with no oracle, sends', () => went(r.out[0]));
  r = await go('op', 34443, { oracles: { [OP_ORACLE]: SMALL, [SCROLL_ORACLE]: BIG } });
  await check('control: an OP Stack chain is asked at its own oracle alone', () => { went(r.out[0]); assert.ok(r.asked.every((a) => a.to === OP_ORACLE)); });
  r = await go('builtin', 137, { oracles: { [SCROLL_ORACLE]: BIG } });
  await check('control: a built-in chain with no such fee is not asked', () => { went(r.out[0]); assert.equal(r.asked.length, 0); });
}

console.log('\nB. A Batch precompile on other chains\n');
{
  const list = (name, data) => enc(`${name}(address[],uint256[],bytes[],uint64[])`, [PAYEE], [5n * COIN_UNIT], [data], []);
  const PEAQ = '0x0000000000000000000000000000000000000805';
  const VFLOW = '0x0000000000000000000000000000000000000808';
  for (const [chain, at] of [[3338, PEAQ], [9990, PEAQ], [1408, VFLOW], [777124, VFLOW]]) {
    const calls = ['batchAll', 'batchSome', 'batchSomeUntilFailure'].map((n) => call(chain, at, list(n, '0x')));
    for (const cap of ['AGENTWALLET_MAX_TX_NATIVE', 'AGENTWALLET_MAX_TX_TOKEN']) {
      const r = await run(`batch${chain}${cap}`, chain, [...calls, { name: 'simulate_transaction', arguments: { ...calls[0].arguments } }], { env: { [cap]: '1' } });
      await check(`${chain}: refused with ${cap}, and the dry run agrees`, () => { for (const t of r.out.slice(0, 3)) refused(t, /Batch precompile/); assert.equal(json(r.out[3])?.ok, false, r.out[3].slice(0, 300)); assert.equal(r.sent.length, 0); });
    }
  }
  let r = await run('batchopen', 3338, [call(3338, PEAQ, list('batchAll', '0x'))]);
  await check('control: with no cap set it goes out', () => went(r.out[0]));
  r = await run('batchother', 3338, [call(3338, ROUTER, list('batchAll', '0x'))], { env: { AGENTWALLET_MAX_TX_NATIVE: '1' } });
  await check('control: the same function at an ordinary contract goes out', () => went(r.out[0]));
}

console.log('\nW. A short token word\n');
{
  const env = { AGENTWALLET_MAX_TX_NATIVE: '1' };
  const approve = enc('approve(address,address,uint160,uint48)', TOKEN, SPENDER, 5n * COIN_UNIT, 1);
  const pull = enc('multicall(bytes[])', [enc('withdraw(address,uint256,address)', NATIVE_COIN_TOKENS[42220].address, 5n * COIN_UNIT, PAYEE).slice(0, 10 + 40)]);
  const r = await run('short', 42220, [call(42220, PERMIT2, approve.slice(0, 10 + 40)), call(42220, PERMIT2, approve), call(42220, ROUTER, pull)], { env });
  await check('a withdraw inside a multicall whose token word is cut short is refused', () => refused(r.out[2], /token word has 20 bytes/));
  await check('control: a Permit2 approve whose token word is cut short is refused, as before', () => refused(r.out[0], /truncated/));
  await check('control: the whole call, naming another token, goes out', () => went(r.out[1]));
}

console.log('\nP. A protocol call that carries a permit, inside an aggregator call\n');
{
  // The router permits for whoever calls it. Through Multicall3 that is Multicall3, so the wallet grants nothing.
  const B32 = '0x' + '00'.repeat(32);
  const self = enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', TOKEN, MAX, 1n, 27, B32, B32);
  const permit = enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', OWN, SPENDER, MAX, 1n, 27, B32, B32);
  const batch = (to, target, data) => call(1, to, enc('aggregate3((address,bool,bytes)[])', [[target, false, data]]));
  const r = await run('wrapped', 1, [call(1, ROUTER, self), batch(ROUTER, ROUTER, self), batch(MULTICALL3, TOKEN, permit), batch(MULTICALL3, ROUTER, self)]);
  await check('sent alone, or through an aggregator that may act for its caller, an unlimited one is refused', () => { refused(r.out[0], /unlimited approval/); refused(r.out[1], /unlimited approval/); });
  await check('a permit that names the wallet is refused inside Multicall3 as well', () => refused(r.out[2], /unlimited approval/));
  await check('control: one that names its caller is Multicall3\'s own there, and passes', () => went(r.out[3]));
}

evm.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
