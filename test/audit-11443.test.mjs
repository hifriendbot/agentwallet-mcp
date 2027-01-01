/**
 * 1.14.43 regression tests. Each section has controls that held before.
 *
 * N. The native cap adds up what one transaction takes of a chain's coin
 *    through its token contract, in a multicall and in an aggregator call,
 *    and reads the Permit2 calls that name the coin.
 * F. A call that carries a signature and names no token is held to the token
 *    it is sent to; at a contract that could pass it on it is refused.
 * E. An error answer that carries what the host signed keeps the spend
 *    counted.
 * U. A "%" that starts no escape is one character in the path of a URL too.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11443.test.mjs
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
const dir = mkdtempSync(join(tmpdir(), 'agw-11443-'));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAccount(KEY).address;
const COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438'; // the coin of Celo, as an ERC-20 contract
const TOKEN = '0x9999999999999999999999999999999999999999';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const WALLET = '0x1111111111111111111111111111111111111111';
const CELO = 42220;
const BASE = 8453;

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
  let gone = false;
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

const FORWARDER = '0x7777777777777777777777777777777777777777'; // declines decimals(), as a contract that only passes calls on does
const BUSY = '0x8888888888888888888888888888888888888888'; // the node fails on this one
const FINE = '0x2424242424242424242424242424242424242424'; // a token of 24 decimals
const OTHER = '0x6666666666666666666666666666666666666666'; // another account
const MOONBEAM = 1284;
const GLMR = '0x0000000000000000000000000000000000000802';
const BATCH = '0x0000000000000000000000000000000000000808';
let probes = 0;
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

/* The hosted API. `host` changes how it answers for one check. */
const signer = [];
const host = { status: 200, body: null };
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o, status = 200) => { if (o === null) { res.writeHead(status, { 'content-type': 'application/json', 'content-length': '500' }); res.write('{"error":'); return setTimeout(() => res.destroy(), 50); } res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(typeof o === 'string' ? o : JSON.stringify(o)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      signer.push({ op: m[1], body });
      if (host.status !== 200) return reply(host.body, host.status);
      return reply(m[1] === 'sign' ? { raw_tx: '0x02ab' } : { tx_hash: '0x' + (0xb000 + signer.length).toString(16).padStart(64, '0'), chain_id: body.chain_id });
    }
    if (req.method === 'POST' && /^\/wallets\/1\/x402\/(authorize|permit2)$/.test(path)) {
      if (host.status !== 200) return reply(host.body, host.status);
      return reply({ signature: '0x' + 'ab'.repeat(65) });
    }
    if (path === '/eth-call') {
      if (String(body.to).toLowerCase() === FORWARDER) return reply({ error: 'execution reverted' }, 400);
      return reply({ result: '0x' + (18n).toString(16).padStart(64, '0') });
    }
    if (path === '/wallets/1') return reply({ id: 1, address: WALLET });
    reply({});
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };

/* A node for local mode: /<chain>/<what decimals() of the coin's contract answers>/<label>/. */
const rawSent = [];
const PER_GAS = 10n ** 9n;
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const [, chain, decimals, label] = req.url.split('/');
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const err = (message, code = -32000) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + Number(chain).toString(16));
        case 'eth_getTransactionCount': return ok('0x0');
        case 'eth_getCode': return ok('0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x186a0');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0x' + PER_GAS.toString(16));
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0x' + PER_GAS.toString(16), timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': rawSent.push(label); return ok(keccak256(m.params[0]));
        case 'eth_call': {
          if (!String(m.params[0]?.data || '').startsWith('0x313ce567')) return ok('0x');
          const at = String(m.params[0]?.to || '').toLowerCase();
          const n = at === COIN.toLowerCase() ? decimals : at === FORWARDER ? 'none' : at === BUSY ? 'busy' : at === FINE ? '24' : '18';
          if (n === 'busy') { probes++; return err('Internal error', -32603); }
          if (at === FORWARDER) probes++;
          return n === 'none' ? err('execution reverted') : ok('0x' + BigInt(n).toString(16).padStart(64, '0'));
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

const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);
/** One server under a policy (none when null): texts, how many calls reached the signer or the node, ledger lines. */
async function run(label, pol, calls, { mode = 'local', chain = CELO, decimals = '18', env = {} } = {}) {
  const ledger = join(dir, `${label}-ledger.jsonl`);
  const file = join(dir, `${label}.json`);
  if (pol) writeFileSync(file, JSON.stringify({ version: 1, ...pol }));
  const mark = signer.length;
  const out = await session(cleanEnv({
    ...(mode === 'hosted' ? HOSTED : { AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `${NODE}/${chain}/${decimals}/${label}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9' }),
    ...(pol ? { AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: ledger } : {}), ...env,
  }), calls, mode === 'hosted');
  return { out, sent: mode === 'hosted' ? signer.length - mark : rawSent.filter((l) => l === label).length, ledger: ledgerOf(ledger) };
}

const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const MILLI = 10n ** 15n; // a thousandth of a coin at 18 decimals
const enc = (sig, ...args) => encodeFunctionData({ abi: parseAbi(['function ' + sig]), args });
const call = (to, data, chain_id = CELO, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id, value, data } });
const went = (text) => assert.match(text, /"tx_hash": ?"0x/, text.slice(0, 400));
const refused = (text, why) => { assert.doesNotMatch(text, /"tx_hash"/, text.slice(0, 400)); assert.match(text, why, text.slice(0, 500)); };
const overCap = (text) => refused(text, /AGENTWALLET_MAX_TX_NATIVE/);
const spends = (ledger) => ledger.filter((l) => l.kind === 'spend');

const transfer = (raw) => '0xa9059cbb' + word(PAYEE) + word(raw);
const approve = (raw, who = SPENDER) => '0x095ea7b3' + word(who) + word(raw);
const permit = (raw, who = SPENDER) => '0xd505accf' + word(OWN) + word(who) + word(raw) + word(1) + word(27) + word(2) + word(3);
const authorization = (raw, selector = '0xe3ee160e') => selector + word(OWN) + word(PAYEE) + word(raw) + word(0) + word(1) + word(2) + word(27) + word(3) + word(4);
const multicall = (...list) => enc('multicall(bytes[])', list);
const aggregate3 = (...list) => call(MULTICALL3, enc('aggregate3((address,bool,bytes)[])', list.map(([to, data]) => [to, false, data])));

console.log('\nN. The native cap and the coin of a chain moved through its token contract\n');
{
  const env = { AGENTWALLET_MAX_TX_NATIVE: '0.01' };
  let r = await run('batch', null, [
    call(COIN, multicall(transfer(6n * MILLI), transfer(6n * MILLI))),
    call(COIN, multicall(transfer(4n * MILLI), approve(4n * MILLI), transfer(4n * MILLI))),
    call(COIN, multicall(transfer(5n * MILLI), transfer(5n * MILLI))),
    aggregate3([COIN, permit(6n * MILLI)], [COIN, permit(6n * MILLI, PAYEE)]),
    aggregate3([COIN, authorization(6n * MILLI)], [COIN, permit(6n * MILLI)]),
    aggregate3([COIN, multicall(permit(6n * MILLI), permit(6n * MILLI, PAYEE))]),
    aggregate3([COIN, permit(5n * MILLI)], [COIN, permit(5n * MILLI, PAYEE)]),
    aggregate3([TOKEN, permit(60n * MILLI)], [TOKEN, permit(60n * MILLI, PAYEE)]),
    call(COIN, multicall(transfer(6n * MILLI)), CELO, String(6n * MILLI)),
    call(COIN, multicall(transfer(4n * MILLI)), CELO, String(6n * MILLI)),
    call(COIN, transfer(10n * MILLI)),
    call(COIN, transfer(11n * MILLI)),
  ], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CELO}:${TOKEN}=18` } }); // the other token is one the operator pinned (1.14.50)
  await check('a multicall whose transfers are each inside the cap and together above it is refused', () => { overCap(r.out[0]); overCap(r.out[1]); });
  await check('control: a multicall that reaches the cap exactly goes out', () => went(r.out[2]));
  await check('signed calls inside an aggregator call are added up the same way', () => { overCap(r.out[3]); overCap(r.out[4]); overCap(r.out[5]); });
  await check('control: signed calls that reach the cap exactly go out, and another token is not counted', () => { went(r.out[6]); went(r.out[7]); });
  await check('the value of the transaction counts with what its calls take', () => { overCap(r.out[8]); went(r.out[9]); });
  await check('control: one transfer at the cap goes out and one above it does not', () => { went(r.out[10]); overCap(r.out[11]); });

  const Z = '0x' + '00'.repeat(65);
  const B = '0x' + '00'.repeat(32);
  const one = (raw, token = COIN) => enc('permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)', OWN, [[token, raw, 1, 0], SPENDER, 1n], Z);
  const many = (name, ...raws) => enc(`${name}(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)`, OWN, [raws.map((x) => [COIN, x, 1, 0]), SPENDER, 1n], Z);
  const from = (raw, token = COIN) => enc('transferFrom(address,address,uint160,address)', OWN, PAYEE, raw, token);
  const fromMany = (...raws) => enc('transferFrom((address,address,uint160,address)[])', raws.map((x) => [OWN, PAYEE, x, COIN]));
  const signedOne = (raw, token = COIN) => enc('permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)', [[token, raw], 1n, 1n], [PAYEE, raw], OWN, Z);
  const signedMany = (...raws) => enc('permitTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes)', [raws.map((x) => [COIN, x]), 1n, 1n], raws.map((x) => [PAYEE, x]), OWN, Z);
  const witnessOne = (raw) => enc('permitWitnessTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes32,string,bytes)', [[COIN, raw], 1n, 1n], [PAYEE, raw], OWN, B, 'x', Z);
  const witnessMany = (...raws) => enc('permitWitnessTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes32,string,bytes)', [raws.map((x) => [COIN, x]), 1n, 1n], raws.map((x) => [PAYEE, x]), OWN, B, 'x', Z);
  const six = 6n * MILLI;
  const five = 5n * MILLI;
  const shapes = {
    'permit of one token': [one(20n * MILLI), one(10n * MILLI)],
    'permit of a batch': [many('permit', six, six), many('permit', five, five)],
    permitBatch: [many('permitBatch', six, six), many('permitBatch', five, five)],
    transferFrom: [from(20n * MILLI), from(10n * MILLI)],
    'transferFrom of a batch': [fromMany(six, six), fromMany(five, five)],
    permitTransferFrom: [signedOne(20n * MILLI), signedOne(10n * MILLI)],
    'permitTransferFrom of a batch': [signedMany(six, six), signedMany(five, five)],
    permitWitnessTransferFrom: [witnessOne(20n * MILLI), witnessOne(10n * MILLI)],
    'permitWitnessTransferFrom of a batch': [witnessMany(six, six), witnessMany(five, five)],
  };
  const list = Object.entries(shapes);
  r = await run('permit2', null, [
    ...list.flatMap(([, [above, at]]) => [call(PERMIT2, above), call(PERMIT2, at)]),
    call(PERMIT2, one(20n * MILLI, TOKEN)), call(PERMIT2, from(20n * MILLI, TOKEN)), call(PERMIT2, signedOne(20n * MILLI, TOKEN)),
    call(FORWARDER, one(20n * MILLI)), aggregate3([PERMIT2, one(six)], [PERMIT2, one(six)]), call(PERMIT2, fromMany(MILLI).slice(0, 200)),
  ], { env });
  for (const [i, [name]] of list.entries()) {
    await check(`Permit2 ${name} naming the coin is held to the cap`, () => { overCap(r.out[2 * i]); went(r.out[2 * i + 1]); });
  }
  const rest = r.out.slice(2 * list.length);
  await check('control: the same calls naming another token are not', () => { went(rest[0]); went(rest[1]); went(rest[2]); });
  await check('a permit sent to a forwarding contract, or twice in an aggregator call, is held to it as well', () => { overCap(rest[3]); overCap(rest[4]); });
  await check('a Permit2 call that cannot be read is refused', () => overCap(rest[5]));

  r = await run('coinforward', null, [
    call(FORWARDER, authorization(20n * MILLI)), call(FORWARDER, permit(20n * MILLI)), call(FORWARDER, authorization(20n * MILLI, '0xef55bec6')),
    call(FORWARDER, authorization(10n * MILLI)), call(TOKEN, authorization(20n * MILLI)), call(COIN, authorization(20n * MILLI, '0xef55bec6')),
  ], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CELO}:${TOKEN}=18` } });
  await check('a signed transfer or permit sent to a contract that is not a token is read as the coin', () => { overCap(r.out[0]); overCap(r.out[1]); overCap(r.out[2]); went(r.out[3]); });
  await check('control: at another token it is not, and a payment the wallet collects at the coin passes', () => { went(r.out[4]); went(r.out[5]); });

  r = await run('nocoin', null, [call(FORWARDER, authorization(20n * MILLI), BASE), call(PERMIT2, one(20n * MILLI), BASE)], { chain: BASE, env });
  await check('control: on a chain whose coin has no token contract the cap reads none of this', () => { went(r.out[0]); went(r.out[1]); });
}

{
  const env = { AGENTWALLET_MAX_TX_NATIVE: '0.01' };
  const big = 20n * MILLI;
  const Z = '0x' + '00'.repeat(65);
  const comment = '0xe1d6aceb' + word(PAYEE) + word(big) + word(96) + word(0);
  let r = await run('more', null, [
    call(COIN, comment), call(COIN, multicall(comment)), call(COIN, '0x42966c68' + word(big)), call(COIN, comment.replace(word(big), word(10n * MILLI))),
    call(PERMIT2, enc('transferFrom(address,address,uint160,address)', OTHER, OWN, big, COIN)),
    call(PERMIT2, enc('permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)', [[COIN, big], 1n, 1n], [OWN, big], OTHER, Z)),
    call(PERMIT2, enc('permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)', OTHER, [[COIN, big, 1, 0], SPENDER, 1n], Z)),
    aggregate3([COIN, authorization(big).replace(word(OWN), word(OTHER))]),
    call(FINE, permit(big)), call(BUSY, permit(big)), call(COIN, transfer(big)),
  ], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CELO}:${FINE}=24` } });
  await check('transferWithComment and burn of the coin are held to the cap, alone and in a multicall', () => { overCap(r.out[0]); overCap(r.out[1]); overCap(r.out[2]); went(r.out[3]); });
  await check('control: what another account signed or allowed is not counted', () => { for (const i of [4, 5, 6, 7]) went(r.out[i]); });
  await check('control: a permit of a pinned token with more than 18 decimals is left alone', () => went(r.out[8]));
  await check('a permit at a contract the operator has not pinned is counted, whatever the node says of it (1.14.50)', () => refused(r.out[9], /is counted as one of the coin/));
  await check('the refusal says what the transaction takes through the token contract', () => refused(r.out[10], /through the coin's token contract/));

  probes = 0;
  r = await run('many', null, [aggregate3(...Array.from({ length: 300 }, () => [FORWARDER, authorization(1n)]))], { env });
  await check('a contract is asked at most once for its decimals, however often a batch names it', () => { went(r.out[0]); assert.ok(probes <= 1, `${probes} questions`); });

  const batch = (name, to, value, data) => enc(`${name}(address[],uint256[],bytes[],uint64[])`, [to], value ? [value] : [], data ? [data] : [], []);
  const calls = [call(BATCH, batch('batchAll', GLMR, 0n, transfer(big)), MOONBEAM), call(BATCH, batch('batchSome', PAYEE, big, null), MOONBEAM), call(BATCH, batch('batchSomeUntilFailure', PAYEE, big, null), MOONBEAM)];
  for (const cap of ['AGENTWALLET_MAX_TX_NATIVE', 'AGENTWALLET_MAX_TX_TOKEN']) {
    r = await run(`moon-${cap}`, null, calls, { chain: MOONBEAM, env: { [cap]: '0.01' } });
    await check(`${cap}: a batch run by the Batch precompile of Moonbeam is refused`, () => { for (const t of r.out) refused(t, /Batch precompile/); });
  }
  r = await run('moonopen', null, calls, { chain: MOONBEAM });
  await check('control: with no cap set it goes out', () => { for (const t of r.out) went(t); });
}

console.log('\nF. A signature sent to a contract that is not its token\n');
{
  const bytesShapes = ['transferWithAuthorization', 'receiveWithAuthorization'].map((f) => enc(`${f}(address,address,uint256,uint256,uint256,bytes32,bytes)`, OWN, PAYEE, 5n, 0n, 1n, '0x' + '00'.repeat(32), '0x' + '00'.repeat(65)));
  const all = [authorization(5n), authorization(5n, '0xef55bec6'), ...bytesShapes];
  let r = await run('tokencap', null, [...all.map((d) => call(FORWARDER, d, BASE)), call(FORWARDER, '0x12345678' + word(1), BASE)], { chain: BASE, env: { AGENTWALLET_MAX_TX_TOKEN: '100' } });
  await check('AGENTWALLET_MAX_TX_TOKEN: a signed transfer aimed at a contract that is no token is refused', () => { for (const t of r.out.slice(0, all.length)) refused(t, /ERC-3009 signed transfer/); });
  await check('control: any other call to that contract passes', () => went(r.out[all.length]));
  r = await run('tokencapopen', null, [call(FORWARDER, all[0], BASE)], { chain: BASE, env: { AGENTWALLET_MAX_TX_TOKEN: '100', AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
  await check('control: the operator can allow it', () => went(r.out[0]));

  for (const mode of ['local', 'hosted']) {
    const who = mode === 'local' ? OWN : WALLET;
    const mine = (data) => data.replace(word(OWN), word(who));
    r = await run(`forward-${mode}`, { unpriced_spends: 'allow', contracts: { allow: [`${BASE}:${FORWARDER}`, `${BASE}:${USDC}`], deny: [`${BASE}:${USDC}`] } }, [
      call(FORWARDER, mine(all[0]), BASE), call(FORWARDER, mine(all[2]), BASE), call(FORWARDER, mine(permit(5n)), BASE),
      call(USDC, mine(all[0]), BASE), call(FORWARDER, multicall(mine(all[1])), BASE), call(FORWARDER, '0x12345678' + word(1), BASE),
    ], { mode, chain: BASE });
    await check(`${mode}: a policy refuses a signed transfer or permit at a contract that is no token, listed or not`, () => { for (const i of [0, 1, 2]) refused(r.out[i], /does not answer as a token contract/); });
    await check(`${mode}: control: the denied token itself is refused by contracts.deny`, () => refused(r.out[3], /contracts\.deny|denies contract/));
    await check(`${mode}: a signed collection wrapped in a multicall of a contract that is no known token is refused`, () => refused(r.out[4], /receiveWithAuthorization/));
    await check(`${mode}: any other call to the listed contract goes out, and no token spend is on the ledger`, () => { went(r.out[5]); assert.equal(r.sent, 1); assert.equal(spends(r.ledger).filter((l) => l.method === 'transfer' || l.method === 'approval').length, 0); });

    r = await run(`tokens-${mode}`, { unpriced_spends: 'allow' }, [call(USDC, mine(all[0]), BASE), call(TOKEN, mine(all[0]), BASE), call(TOKEN, mine(permit(5n)), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: a signed transfer at a token of the registry goes out and is counted under it`, () => { went(r.out[0]); assert.ok(spends(r.ledger).some((l) => String(l.asset).toLowerCase() === USDC.toLowerCase() && l.raw === '5')); });
    await check(`${mode}: at a contract that answers decimals() and is not known, a signed transfer needs contracts.allow`, () => refused(r.out[1], /has not listed in contracts\.allow/));
    await check(`${mode}: control: a permit there is judged as before`, () => went(r.out[2]));
    const nft = () => '0x7ac2ff7b' + word(SPENDER) + word(7n) + word(1n) + word(27) + word(2) + word(3);
    const deny = [`${BASE}:${USDC}`];
    r = await run(`denies-${mode}`, { unpriced_spends: 'allow', contracts: { deny } }, [call(TOKEN, mine(permit(5n)), BASE), call(FORWARDER, nft(), BASE)], { mode, chain: BASE });
    await check(`${mode}: while the policy denies a contract on the chain, a signed permit needs its contract named too`, () => { refused(r.out[0], /has not listed in contracts\.allow/); refused(r.out[1], /has not listed in contracts\.allow/); });
    r = await run(`denieslisted-${mode}`, { unpriced_spends: 'allow', contracts: { deny, allow: [`${BASE}:${TOKEN}`] } }, [call(TOKEN, mine(permit(5n)), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: named in contracts.allow, it goes out`, () => went(r.out[0]));
    r = await run(`deniesasset-${mode}`, { unpriced_spends: 'allow', contracts: { deny }, assets: { allow: [`${BASE}:${TOKEN}`, `${BASE}:${FORWARDER}`] } }, [call(TOKEN, mine(permit(5n)), BASE), call(FORWARDER, nft(), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: named in assets.allow, both go out`, () => { went(r.out[0]); went(r.out[1]); });
    r = await run(`denieszero-${mode}`, { unpriced_spends: 'allow', contracts: { deny: [`0${BASE}:${USDC}`] } }, [call(TOKEN, mine(permit(5n)), BASE)], { mode, chain: BASE });
    await check(`${mode}: the chain of an entry is read as a number`, () => refused(r.out[0], /has not listed in contracts\.allow/));
    r = await run(`deniesmint-${mode}`, { unpriced_spends: 'allow', contracts: { deny: ['EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'] } }, [call(TOKEN, mine(permit(5n)), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: a denied Solana mint asks for nothing on an EVM chain`, () => went(r.out[0]));
    r = await run(`deniesother-${mode}`, { unpriced_spends: 'allow', contracts: { deny: [`1:${USDC}`] } }, [call(TOKEN, mine(permit(5n)), BASE), call(FORWARDER, nft(), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: an entry for another chain asks for nothing`, () => { went(r.out[0]); went(r.out[1]); });
    r = await run(`listed-${mode}`, { unpriced_spends: 'allow', contracts: { allow: [`${BASE}:${TOKEN}`] } }, [call(TOKEN, mine(all[0]), BASE)], { mode, chain: BASE });
    await check(`${mode}: control: listed, it goes out`, () => went(r.out[0]));
  }
}

console.log('\nE. An error answer that carries what the host signed\n');
{
  const shop = createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      if (req.headers['x-payment'] || req.headers['payment-signature']) return res.end(JSON.stringify({ ok: true }));
      res.statusCode = 402;
      res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: PAYEE, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }] }));
    });
  });
  await new Promise((r) => shop.listen(0, '127.0.0.1', r));
  const pay = { name: 'pay_x402', arguments: { url: `http://127.0.0.1:${shop.address().port}/cheap`, wallet_id: 1 } };
  const SIG = '0x' + 'ab'.repeat(65);
  let n = 0;
  const outcome = async (status, body, what = pay, env = {}) => {
    Object.assign(host, { status, body });
    const r = await run(`answer-${++n}`, { budget: { daily: '10' }, unpriced_spends: 'allow' }, [what], { mode: 'hosted', chain: BASE, env: { AGENTWALLET_MAX_AUTOPAY: '1', ...env } });
    Object.assign(host, { status: 200, body: null });
    return { text: r.out[0], last: r.ledger.at(-1) };
  };
  const counted = (o) => { assert.equal(o.last?.kind, 'settle', o.text.slice(0, 400)); assert.equal(o.last?.outcome, 'unknown'); assert.match(o.text, /stays counted/); };
  const voided = (o) => assert.equal(o.last?.kind, 'void', JSON.stringify(o.last) + o.text.slice(0, 300));
  for (const [status, body, name] of [
    [400, { error: 'late check', signature: SIG }, 'HTTP 400 with the signature'],
    [402, { error: 'pay first', signature: SIG }, 'HTTP 402 with the signature'],
    [422, { error: 'late check', authorization: { signature: '0x' + 'ab'.repeat(64) } }, 'HTTP 422 with a compact signature one level down'],
    [400, { error: 'late check', r: '0x' + 'cd'.repeat(32), s: '0x' + 'ef'.repeat(32), v: 27 }, 'HTTP 400 with the signature in its parts'],
    [400, { error: 'late check', signature: 'ab'.repeat(65) }, 'HTTP 400 with the signature written without 0x'],
    [400, { error: `late check of ${SIG}` }, 'HTTP 400 whose error text holds the signature'],
    [409, `refused ${SIG}`, 'HTTP 409 that is not JSON and holds the signature'],
  ]) {
    const o = await outcome(status, body);
    await check(`x402: ${name} keeps the payment counted, and the error does not repeat it`, () => { counted(o); assert.ok(!o.text.includes('ab'.repeat(64)), o.text.slice(0, 500)); });
  }
  const none = await outcome(403, { error: 'above the cap', signature: null, nonce: '0x' + 'cd'.repeat(32) });
  await check('control: x402: HTTP 403 with no signature is a refusal and gives the budget back', () => voided(none));

  const sign = { name: 'sign_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: BASE, value: '5' } };
  const send = { name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, chain_id: BASE, amount: '0.001' } };
  const signedTx = await outcome(400, { error: 'late check', raw_tx: '0x02' + 'ab'.repeat(110) }, sign);
  await check('sign: HTTP 400 that carries the signed transaction keeps the spend counted', () => counted(signedTx));
  const hash = '0x' + 'cd'.repeat(32);
  const both = await outcome(400, { error: 'late check', tx_hash: hash, raw_tx: '0x02' + 'ab'.repeat(110) }, send);
  await check('send: HTTP 400 that names the transaction still reports its hash', () => { counted(both); assert.match(both.text, new RegExp(hash)); });
  const long = await outcome(500, { error: 'x', signature: 'A'.repeat(7_000_000) }, send);
  await check('control: send: HTTP 500 with a very long field stays counted', () => counted(long));
  const nested = await outcome(400, { code: 'late', data: { status: 400, tx_hash: hash } }, send);
  await check('send: a hash one level down is found and named', () => { counted(nested); assert.match(nested.text, new RegExp(hash)); });
  const other = await outcome(409, { error: 'another transaction is pending', data: { status: 409, pending: { tx_hash: hash } } }, send);
  await check('control: send: a refusal that names another transaction deeper down is a refusal', () => { voided(other); assert.ok(!/stays counted/.test(other.text), other.text.slice(0, 300)); });
  const sol = '5'.repeat(88);
  const solNested = await outcome(400, { code: 'late', data: { status: 400, tx_hash: sol } }, send);
  await check('send: a Solana signature under data is found the same way', () => { counted(solNested); assert.match(solNested.text, new RegExp(sol)); });
  const solText = await outcome(400, `<b>Warning</b>{"error":"late","tx_hash":"${hash}"}`, send);
  await check('send: a hash in an answer that is not JSON is found', () => { counted(solText); assert.match(solText.text, new RegExp(hash)); });
  const quoted = await outcome(500, { error: `store failed ${SIG}` });
  await check('x402: HTTP 500 whose error text holds the signature does not repeat it', () => { counted(quoted); assert.ok(!quoted.text.includes('ab'.repeat(20)), quoted.text.slice(0, 400)); });
  const inText = await outcome(400, { error: 'upstream', detail: JSON.stringify({ raw_tx: '0x02' + 'ab'.repeat(110) }) }, sign);
  await check('sign: a signed transaction handed on inside a string is found', () => counted(inText));
  const mark = signer.length;
  const billed = await outcome(402, { error: 'pay first', tx_hash: hash, accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '1', asset: USDC, payTo: PAYEE, maxTimeoutSeconds: 300 }] }, send, { AGENTWALLET_WALLET_ID: '1' });
  await check('send: HTTP 402 that names a transaction is not paid and not sent again', () => { counted(billed); assert.equal(signer.length - mark, 1); });
  const cut = await outcome(400, null, sign);
  await check('sign: an HTTP 400 that breaks off keeps the spend counted', () => counted(cut));
  const echoed = await outcome(400, { error: 'refused', data: '0x' + 'ab'.repeat(200), previous_tx_hash: hash }, sign);
  await check('control: sign: a refusal that repeats the calldata is a refusal', () => voided(echoed));
  const plain = await outcome(400, { error: 'above the cap', raw_tx: '' }, sign);
  await check('control: sign: HTTP 400 with nothing signed is a refusal', () => voided(plain));
  shop.close();
}

console.log('\nU. One resource, one spelling\n');
{
  const { authorizationResource, approvalResourceUrl } = await import('../build/x402-payment.js');
  const same = (a, b) => { assert.equal(authorizationResource(a), authorizationResource(b)); assert.equal(approvalResourceUrl(a), approvalResourceUrl(b)); };
  const H = 'https://shop.example';
  await check('a "%" that starts no escape and the same character escaped are one path', () => { same(`${H}/pay%zz`, `${H}/pay%25zz`); same(`${H}/pay%`, `${H}/pay%25`); same(`${H}/a%2/b`, `${H}/a%252/b`); });
  await check('it does not become an escape when the character after it is decoded', () => same(`${H}/pay%%36%31`, `${H}/pay%2561`));
  await check('control: other paths stay apart', () => {
    for (const [a, b] of [['/pay%zz', '/payzz'], ['/a%2Fb', '/a/b'], ['/pay%2561', '/pay%61'], ['/pay', '/Pay']]) assert.notEqual(authorizationResource(H + a), authorizationResource(H + b), a);
    same(`${H}/it%65m`, `${H}/item`);
  });
  await check('a character a URL may only hold escaped is one with its escape', () => { for (const [a, b] of [['/a|b', '/a%7Cb'], ['/a[1]', '/a%5B1%5D'], ['/p?q={x}', '/p?q=%7Bx%7D'], ['/p?q=^', '/p?q=%5E'], ['/p?q=`', '/p?q=%60']]) assert.equal(authorizationResource(H + a), authorizationResource(H + b), a); });
  await check('control: the query reads as it did', () => { assert.equal(authorizationResource(`${H}/p?a=%zz&b=%31`), `${H}/p?a=%25zz&b=1`); assert.equal(authorizationResource(`${H}/p?a=%2561`), `${H}/p?a=%2561`); });
}

api.close(); evm.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
