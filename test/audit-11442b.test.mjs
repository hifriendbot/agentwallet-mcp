/**
 * 1.14.42 regression tests. Each section has controls that held before.
 *
 * C. A chain whose own coin is also an ERC-20 contract has one native budget
 *    for both ways of moving it.
 * S. In local mode a transaction handed to sign_transaction is refused with
 *    nothing written to the ledger.
 * M. The marker on what the API host answers is this server's own.
 * W. A new paywall price is scaled with the decimals the paywall holds.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11442b.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbi, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11442b-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAccount(KEY).address;
const COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438'; // the coin of Celo, as an ERC-20 contract
const TOKEN = '0x9999999999999999999999999999999999999999';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const DENIED = '0x6666666666666666666666666666666666666666';
const WALLET = '0x1111111111111111111111111111111111111111';
const CELO = 42220;
const CELO_SEPOLIA = 11142220;
const BASE = 8453;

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

/* The hosted API: signs, answers approvals, and keeps paywalls. */
const signer = [];
const paywallCalls = [];
const MARKS = { 1: false, 2: 0, 3: null, 4: 'no', 5: '' }; // what the host writes under the marker's key
const STORED = { 20: 6, 21: '6', 23: null, 24: 18, 25: '', 26: true, 27: 18, 28: 6, 29: '' }; // token_decimals on the record; 22 has none
const hostRow = (id) => ({ ...(id === 11 ? { 0: 'first' } : {}), id, name: 'shop', note: 'host words', ...(id in MARKS ? { server_text_is_untrusted: MARKS[id] } : {}), ...(id in STORED ? { token_decimals: STORED[id] } : {}), ...(id === 27 || id === 29 ? { chain_id: 8453, token_type: 'erc20', token_address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' } : id === 28 ? { chain_id: 8453, token_type: 'native', token_address: '' } : {}) });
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
    const row = /^\/(x402\/paywalls|approvals)\/(\d+)$/.exec(path);
    if (row) {
      if (row[1] !== 'approvals') paywallCalls.push({ method: req.method, id: Number(row[2]), body });
      return reply(hostRow(Number(row[2])));
    }
    if (path === '/eth-call') return reply({ result: '0x' + (6n).toString(16).padStart(64, '0'), ...(body.from ? { from: body.from } : {}) });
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
          const n = String(m.params[0]?.to || '').toLowerCase() === COIN.toLowerCase() ? decimals : '18';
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
  }), calls);
  return { out, sent: mode === 'hosted' ? signer.length - mark : rawSent.filter((l) => l === label).length, ledger: ledgerOf(ledger) };
}

const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const MILLI = 10n ** 15n; // a thousandth of a coin at 18 decimals
const call = (chain_id, to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id, value: '0', data } });
const transfer = (raw, token = COIN, chain = CELO) => call(chain, token, '0xa9059cbb' + word(PAYEE) + word(raw));
const transferFrom = (raw, token = COIN, chain = CELO) => call(chain, token, '0x23b872dd' + word(OWN) + word(PAYEE) + word(raw));
const approve = (raw, token = COIN, chain = CELO) => call(chain, token, '0x095ea7b3' + word(SPENDER) + word(raw));
const increase = (raw, token = COIN, chain = CELO) => call(chain, token, '0x39509351' + word(SPENDER) + word(raw));
const native = (amount, chain_id = CELO) => ({ name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, amount, chain_id } });
const dry = (c) => ({ name: 'simulate_transaction', arguments: { wallet_id: 1, to: c.arguments.to, chain_id: c.arguments.chain_id, value: '0', data: c.arguments.data } });
const POLICY = { name: 'spend_policy', arguments: {} };
const spentOf = (text, chain) => json(text)?.budgets?.native?.[String(chain)];
const went = (text) => assert.match(text, /"tx_hash": ?"0x/, text.slice(0, 400));
const overBudget = (text) => { assert.doesNotMatch(text, /"tx_hash"/, text.slice(0, 400)); assert.match(text, /native_budget/, text.slice(0, 400)); };
const overCap = (text) => { assert.doesNotMatch(text, /"tx_hash"/, text.slice(0, 400)); assert.match(text, /AGENTWALLET_MAX_TX_NATIVE/, text.slice(0, 400)); };
const spends = (ledger) => ledger.filter((l) => l.kind === 'spend');
const budget = (chain = CELO) => ({ native_budget: { [chain]: { daily: '0.01' } } });

console.log('\nC. The coin of a chain and its ERC-20 contract share one native budget\n');
for (const mode of ['local', 'hosted']) {
  let r = await run(`mixed-${mode}`, budget(), [
    native('0.004'), transfer(4n * MILLI), // 0.008 of 0.01
    dry(transfer(4n * MILLI)), transfer(4n * MILLI), approve(4n * MILLI), native('0.004'),
    approve(1n * MILLI), POLICY, transfer(5000n * MILLI, TOKEN), POLICY,
  ], { mode });
  await check(`${mode}: control: a native send and a transfer of the contract inside the budget go out`, () => { went(r.out[0]); went(r.out[1]); });
  await check(`${mode}: a transfer of the contract above what is left is refused, and the dry run says so`, () => {
    assert.equal(json(r.out[2])?.ok, false, r.out[2].slice(0, 400));
    assert.match(String(json(r.out[2])?.policy), /native_budget/);
    overBudget(r.out[3]);
  });
  await check(`${mode}: an approval of the contract above what is left is refused`, () => overBudget(r.out[4]));
  await check(`${mode}: a native send is held to what the contract's transfers left`, () => overBudget(r.out[5]));
  await check(`${mode}: control: an approval inside the budget goes out`, () => went(r.out[6]));
  await check(`${mode}: spend_policy reports native sends, transfers and approvals as one sum`, () => assert.match(JSON.stringify(spentOf(r.out[7], CELO)), /"0\.009"/));
  await check(`${mode}: control: another token on the chain is not counted`, () => { went(r.out[8]); assert.ok(spentOf(r.out[9], CELO)); assert.deepEqual(spentOf(r.out[9], CELO), spentOf(r.out[7], CELO)); });
  await check(`${mode}: control: ledger lines keep the address of the contract`, () => {
    const mine = spends(r.ledger).filter((l) => String(l.asset).toLowerCase() === COIN.toLowerCase());
    assert.ok(mine.some((l) => l.method === 'transfer' && l.raw === String(4n * MILLI)), JSON.stringify(mine).slice(0, 400));
    assert.ok(mine.some((l) => l.method === 'approval' && l.raw === String(MILLI)), JSON.stringify(mine).slice(0, 400));
    assert.ok(spends(r.ledger).some((l) => l.asset === '' && l.method === 'native'));
  });
  await check(`${mode}: only the calls inside the budget are sent`, () => assert.equal(r.sent, 4));

  r = await run(`from-${mode}`, budget(), [transferFrom(20n * MILLI), increase(20n * MILLI), transferFrom(6n * MILLI), increase(6n * MILLI)], { mode });
  await check(`${mode}: transferFrom and increaseAllowance of the contract are counted as well`, () => {
    for (const i of [0, 1, 3]) overBudget(r.out[i]);
    assert.equal(r.sent, 1);
  });
  await check(`${mode}: control: a transferFrom inside the budget goes out`, () => went(r.out[2]));

  r = await run(`listed-${mode}`, { ...budget(), assets: { allow: [`${CELO}:${COIN}`] } }, [transfer(6n * MILLI), transfer(5n * MILLI, TOKEN), native('0.001'), transfer(6n * MILLI)], { mode });
  await check(`${mode}: control: assets.allow naming the contract lets it through and nothing else`, () => {
    went(r.out[0]);
    assert.match(r.out[1], /assets\.allow/, r.out[1].slice(0, 300));
    assert.match(r.out[2], /assets\.allow/, r.out[2].slice(0, 300));
  });
  await check(`${mode}: a listed contract is still held to the native budget`, () => { overBudget(r.out[3]); assert.equal(r.sent, 1); });

  r = await run(`sepolia-${mode}`, budget(CELO_SEPOLIA), [native('0.004', CELO_SEPOLIA), transfer(4n * MILLI, COIN, CELO_SEPOLIA), transfer(4n * MILLI, COIN, CELO_SEPOLIA), approve(4n * MILLI, COIN, CELO_SEPOLIA)], { mode, chain: CELO_SEPOLIA });
  await check(`${mode}: control: on chain ${CELO_SEPOLIA} small moves go out`, () => { went(r.out[0]); went(r.out[1]); });
  await check(`${mode}: on chain ${CELO_SEPOLIA} the contract is counted the same way`, () => { overBudget(r.out[2]); overBudget(r.out[3]); assert.equal(r.sent, 2); });

  r = await run(`base-${mode}`, budget(BASE), [transfer(20n * MILLI, COIN, BASE), approve(20n * MILLI, COIN, BASE), POLICY, native('0.02', BASE)], { mode, chain: BASE });
  await check(`${mode}: control: the same address on chain ${BASE} is an ordinary token, and the coin there is counted`, () => {
    went(r.out[0]); went(r.out[1]);
    assert.ok(spentOf(r.out[2], BASE));
    assert.doesNotMatch(JSON.stringify(spentOf(r.out[2], BASE)), /0\.02|0\.04/);
    overBudget(r.out[3]);
    assert.equal(r.sent, 2);
  });

  r = await run(`dollars-${mode}`, { budget: { daily: '1' } }, [transfer(1n * MILLI)], { mode });
  await check(`${mode}: control: with a dollar budget and no native budget the contract stays an unpriced spend`, () => { assert.doesNotMatch(r.out[0], /"tx_hash"/, r.out[0].slice(0, 300)); assert.equal(r.sent, 0); });
}
for (const decimals of ['6', 'none']) {
  const r = await run(`decimals-${decimals}`, budget(), [transfer(6n * MILLI), transfer(6n * MILLI), POLICY], { decimals });
  await check(`the contract is counted at 18 decimals when the node answers ${decimals}`, () => {
    went(r.out[0]);
    overBudget(r.out[1]);
    assert.match(JSON.stringify(spentOf(r.out[2], CELO)), /"0\.006"/);
    assert.equal(spends(r.ledger)[0]?.amount, '0.006');
    assert.equal(r.sent, 1);
  });
}
{
  const env = { AGENTWALLET_MAX_TX_NATIVE: '0.01' };
  let r = await run('cap', null, [transfer(20n * MILLI), transferFrom(20n * MILLI), approve(20n * MILLI), dry(transfer(20n * MILLI)), transfer(10n * MILLI), approve(10n * MILLI), transfer(5000n * MILLI, TOKEN), native('0.02')], { env });
  await check('AGENTWALLET_MAX_TX_NATIVE bounds a transfer of the contract', () => { overCap(r.out[0]); overCap(r.out[1]); });
  await check('AGENTWALLET_MAX_TX_NATIVE bounds an approval of the contract', () => overCap(r.out[2]));
  await check('the dry run reports the same refusal', () => { assert.equal(json(r.out[3])?.ok, false, r.out[3].slice(0, 400)); assert.match(r.out[3], /AGENTWALLET_MAX_TX_NATIVE/); });
  await check('control: at the cap it goes out, another token is not bounded by it, and a native send is', () => { went(r.out[4]); went(r.out[5]); went(r.out[6]); overCap(r.out[7]); });
  const aggregate3 = (to, data) => call(CELO, '0xcA11bde05977b3631167028862bE2a173976CA11', encodeFunctionData({ abi: parseAbi(['function aggregate3((address,bool,bytes)[])']), args: [[[to, false, data]]] }));
  const multicall = (data) => call(CELO, COIN, encodeFunctionData({ abi: parseAbi(['function multicall(bytes[])']), args: [[data]] }));
  const permit = (raw) => '0xd505accf' + word(OWN) + word(SPENDER) + word(raw) + word(1) + word(27) + word(2) + word(3);
  const authorization = (raw) => '0xe3ee160e' + word(OWN) + word(PAYEE) + word(raw) + word(0) + word(1) + word(2) + word(27) + word(3) + word(4);
  const w = await run('capwrapped', null, [aggregate3(COIN, permit(20n * MILLI)), aggregate3(COIN, authorization(20n * MILLI)), call(CELO, COIN, authorization(20n * MILLI)), aggregate3(COIN, permit(10n * MILLI)), multicall(permit(20n * MILLI)), multicall(permit(10n * MILLI)), call(CELO, COIN, authorization(20n * MILLI).replace('e3ee160e', 'ef55bec6'))], { env });
  await check('AGENTWALLET_MAX_TX_NATIVE bounds a signed grant or transfer of the contract inside an aggregator call', () => { overCap(w.out[0]); overCap(w.out[1]); overCap(w.out[2]); went(w.out[3]); });
  await check('it reads a multicall sent to the contract, and leaves a payment the wallet collects alone', () => { overCap(w.out[4]); went(w.out[5]); went(w.out[6]); });
  r = await run('capbase', null, [transfer(20n * MILLI, COIN, BASE)], { chain: BASE, env });
  await check(`control: on chain ${BASE} the cap leaves the same address alone`, () => went(r.out[0]));
}

{
  // Every chain in the table, at the decimals of its own contract.
  const { NATIVE_COIN_TOKENS } = await import('../build/wrapped-native.js');
  const { lookupTrustedDecimals } = await import('../build/x402-payment.js');
  const { Ledger } = await import('../build/ledger.js');
  const input = (chainId, asset, raw, method = 'transfer') => ({ tool: 't', method, chainId, asset, assetLabel: 'coin', raw: String(raw), decimals: 18, to: PAYEE, usd: null, mode: 'local', wallet: '1', host: null, resource: null });
  await check('each coin contract is counted with the coin at its own decimals', () => {
    assert.ok(Object.keys(NATIVE_COIN_TOKENS).length >= 8);
    for (const [id, coin] of Object.entries(NATIVE_COIN_TOKENS)) {
      const chainId = Number(id);
      const unit = 10n ** BigInt(coin.decimals);
      assert.equal(lookupTrustedDecimals(chainId, coin.address), coin.decimals, id);
      const ledger = new Ledger(join(dir, `coins-${id}.jsonl`));
      const limits = { native: { daily: '1' }, unpriced: 'allow' };
      const ask = (i) => ledger.check(i, limits).ok;
      const put = (i) => ledger.reserve(i, limits); // throws when it is refused
      put(input(chainId, coin.address, unit * 6n / 10n));
      put(input(chainId, '', 3n * 10n ** 17n, 'native'));
      assert.equal(ask(input(chainId, coin.address, unit * 2n / 10n)), false, id);
      assert.equal(ask(input(chainId, coin.address, unit / 10n)), true, id);
    }
  });
  await check('an unlimited approval already on the ledger does not block the coin', () => {
    const ledger = new Ledger(join(dir, 'coins-unlimited.jsonl'));
    ledger.reserve(input(CELO, COIN, (1n << 256n) - 1n, 'approval'), { unpriced: 'allow' });
    ledger.reserve(input(CELO, '', 10n ** 17n, 'native'), { native: { daily: '1' }, unpriced: 'allow' });
    assert.equal(ledger.check(input(CELO, '', 10n ** 18n, 'native'), { native: { daily: '1' }, unpriced: 'allow' }).ok, false);
  });
}
console.log('\nS. A refused local signature leaves no ledger line\n');
{
  const sign = (extra = {}) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: BASE, value: String(MILLI), ...extra } });
  const token = { to: TOKEN, value: '0', data: '0xa9059cbb' + word(PAYEE) + word(5n) };
  const pol = { ...budget(BASE), recipients: { deny: [DENIED] } };
  let r = await run('sign-local', pol, [sign(), sign(), sign(token), sign({ value: String(20n * MILLI) }), sign({ to: DENIED })], { chain: BASE });
  await check('control: a transaction to sign is refused with the local mode explanation', () => {
    for (const o of r.out.slice(0, 3)) assert.match(o, /send_transaction/, o.slice(0, 300));
    assert.equal(r.sent, 0);
  });
  await check('those refusals write nothing to the ledger', () => assert.deepEqual(r.ledger.map((l) => l.kind), []));
  await check('control: a call the policy refuses gives the reason of the policy', () => { assert.match(r.out[3], /native_budget/, r.out[3].slice(0, 300)); assert.match(r.out[4], /recipients\.deny/, r.out[4].slice(0, 300)); });
  r = await run('sign-hosted', pol, [sign(), sign(token)], { mode: 'hosted' });
  await check('control: a hosted signature is reserved and counted', () => {
    for (const o of r.out) assert.match(o, /raw_tx/, o.slice(0, 300));
    assert.equal(r.sent, 2);
    assert.equal(spends(r.ledger).length, 2);
    assert.equal(r.ledger.some((l) => l.kind === 'void'), false);
  });
  await check('control: a message is signed in the process', async () => {
    process.env.AGENTWALLET_PRIVATE_KEY = KEY;
    try {
      const { localSignMessage } = await import('../build/local-wallet.js');
      const s = await localSignMessage('hello');
      assert.equal(await recoverMessageAddress({ message: 'hello', signature: s.signature }), OWN);
    } finally { delete process.env.AGENTWALLET_PRIVATE_KEY; }
  });
}

console.log('\nM. The marker on host text is not the host\'s to set\n');
{
  const asked = (id) => [{ name: 'get_paywall', arguments: { paywall_id: id } }, { name: 'check_approval', arguments: { approval_id: String(id) } }];
  const ids = [...Object.keys(MARKS).map(Number), 9]; // 9: the host does not write the key
  const { out } = await run('marker', null, ids.flatMap(asked), { mode: 'hosted' });
  const both = (id) => out.slice(ids.indexOf(id) * 2, ids.indexOf(id) * 2 + 2);
  const marked = (text) => { const o = json(text); assert.equal(o?.server_text_is_untrusted, true, text.slice(0, 300)); assert.equal(Object.keys(o)[0], 'server_text_is_untrusted'); };
  for (const id of ids.slice(0, -1)) await check(`the marker is first and true when the host answers ${JSON.stringify(MARKS[id])} for it`, () => both(id).forEach(marked));
  await check('control: the marker is first and true when the host does not write it', () => both(9).forEach(marked));
  await check('control: the other fields of the host come through', () => {
    assert.equal(out.length, 12);
    for (const id of ids) for (const t of both(id)) { const o = json(t); assert.equal(o?.id, id, t.slice(0, 300)); assert.equal(o.name, 'shop'); assert.equal(o.note, 'host words'); }
  });
  const numbered = await run('marker-number', null, [asked(11)[0]], { mode: 'hosted' });
  await check('the marker is first when the host writes a key that is a number', () => { marked(numbered.out[0]); const o = json(numbered.out[0]); assert.equal(o.id, 11, numbered.out[0].slice(0, 300)); assert.equal(o.name, 'shop'); assert.deepEqual(o.host_response, { 0: 'first' }); });
}

console.log('\nW. A new price is scaled with the decimals the paywall holds\n');
{
  const update = (paywall_id, extra) => ({ name: 'update_paywall', arguments: { paywall_id, ...extra } });
  const price = (paywall_id, token_decimals) => update(paywall_id, { amount: '0.05', ...(token_decimals === undefined ? {} : { token_decimals }) });
  paywallCalls.length = 0;
  const { out } = await run('paywalls', null, [
    price(20, 18), price(21, 18), price(24, 6), // differ
    price(20, 6), price(21), price(24), // equal, then left out twice
    price(22, 8), price(23, 6), price(22), // nothing on the record
    update(20, { name: 'new name' }), update(20, { is_active: false, token_decimals: 18 }), // no price
  ], { mode: 'hosted' });
  const amounts = (id) => paywallCalls.filter((c) => c.method === 'PUT' && c.id === id && 'amount' in c.body).map((c) => c.body.amount);
  const refused = (i, id, raw) => {
    assert.ok(!amounts(id).includes(raw), `a price of ${raw} was sent: ${JSON.stringify(amounts(id))}`);
    assert.match(out[i], /decimals/i, out[i].slice(0, 300));
    assert.notEqual(json(out[i])?.name, 'shop');
  };
  await check('decimals that differ from the paywall refuse the price, and nothing is sent', () => { refused(0, 20, '50000000000000000'); refused(2, 24, '50000'); });
  await check('the same when the record holds the figure as text', () => refused(1, 21, '50000000000000000'));
  await check('control: matching decimals send the right price', () => { assert.ok(amounts(20).includes('50000'), JSON.stringify(amounts(20))); assert.equal(json(out[3])?.name, 'shop'); });
  await check('control: decimals left out are read from the paywall', () => {
    assert.ok(amounts(21).includes('50000'), JSON.stringify(amounts(21)));
    assert.ok(amounts(24).includes('50000000000000000'), JSON.stringify(amounts(24)));
  });
  await check('control: a record with no decimals takes the figure of the call, and none at all is refused', () => {
    assert.deepEqual(amounts(22), ['5000000']);
    assert.deepEqual(amounts(23), ['50000']);
    assert.match(out[8], /decimals/i, out[8].slice(0, 300));
  });
  await check('control: an update with no price makes one request and no read', () => {
    assert.deepEqual(paywallCalls.slice(-2).map((c) => [c.method, c.id, c.body]), [['PUT', 20, { name: 'new name' }], ['PUT', 20, { is_active: false }]]);
    assert.notEqual(paywallCalls.at(-3)?.id, 20);
  });
  const made = await run('paywall-decimals', null, [
    price(25), price(26),
    ...[[18, {}], [6, {}], [undefined, {}], [6, { token_type: 'native', token_address: '' }], [9, { token_address: TOKEN }]].map(([token_decimals, extra]) => ({ name: 'create_paywall', arguments: { wallet_id: 1, name: 'p', amount: '0.05', token_address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', chain_id: 8453, resource_url: 'https://shop.example/a', ...(token_decimals === undefined ? {} : { token_decimals }), ...extra } })),
  ], { mode: 'hosted' });
  await check('a record whose figure is empty or not a number is read as having none', () => {
    for (const o of made.out.slice(0, 2)) assert.match(o, /Could not read the paywall decimals/, o.slice(0, 300));
    assert.deepEqual([...amounts(25), ...amounts(26)], []);
  });
  const wrong = await run('paywall-wrong', null, [price(27), price(27, 6), price(28), price(28, 18)], { mode: 'hosted' });
  await check('a paywall recorded with decimals that are wrong for its token gets no new price', () => {
    for (const o of wrong.out) assert.match(o, /Create the paywall again/, o.slice(0, 300));
    assert.deepEqual([...amounts(27), ...amounts(28)], []);
  });
  const none = await run('paywall-none', null, [price(29, 18), price(29)], { mode: 'hosted' });
  await check('a record with no decimals takes the figure of a token it names', () => { assert.match(none.out[0], /refusing to scale/, none.out[0].slice(0, 300)); assert.deepEqual(amounts(29), ['50000']); });
  await check('create_paywall refuses decimals that disagree with a token it knows, or with what the contract answers (1.14.50)', () => {
    for (const i of [2, 5, 6]) assert.match(made.out[i], /refusing to scale the price/, made.out[i].slice(0, 300));
    for (const i of [3, 4]) assert.equal(json(made.out[i])?.price, '0.05 USDC', made.out[i].slice(0, 300));
  });
}

api.close(); evm.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
