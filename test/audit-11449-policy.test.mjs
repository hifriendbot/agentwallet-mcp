/**
 * 1.14.49 regression tests for the spend policy. Each section has controls
 * that held before.
 *
 * A. burn(uint256) at the contract a chain's coin moves through is a spend
 *    of the coin, alone and in a batch.
 * B. A signed permit at a contract this server does not know needs that
 *    contract named while a dollar budget lets unpriced spends through.
 * C. The short permit calls of the Aave L2 pools are refused where the token
 *    they give by number can be a coin that native_budget counts.
 * D. An unlimited Permit2 approve is refused by default at a contract that is
 *    not the Permit2 known for the chain.
 * E. A receiveWithAuthorization that the wallet signed and that pays another
 *    account is counted as the signed transfer it is.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway. AGW_TEST_BUILD names
 * another build folder to run against.
 *
 * Run: node test/audit-11449-policy.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbiItem } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const INDEX = process.env.AGW_TEST_BUILD ? join(process.env.AGW_TEST_BUILD, 'index.js') : fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11449p-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const WALLET = '0x1111111111111111111111111111111111111111'; // the hosted wallet
const CELO = 42220;
const MOONBEAM = 1284;
const BASE = 8453;
const LINEA = 59144; // no registry stablecoin, no coin contract
const CELO_COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438';
const GLMR = '0x0000000000000000000000000000000000000802';
const BATCH = '0x0000000000000000000000000000000000000808';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TOKEN = '0x9999999999999999999999999999999999999999'; // answers decimals(), as a contract that passes calls on can
const NONE = '0x7777777777777777777777777777777777777777'; // declines decimals()
const POOL = '0x3333333333333333333333333333333333333333';
const SPENDER = '0x4444444444444444444444444444444444444444';
const PAYEE = '0x5555555555555555555555555555555555555555';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const ONE = 10n ** 18n;
const MAX160 = (1n << 160n) - 1n;
const FAR = 9999999999n;
const SIG = [27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];

/* The hosted API. */
let signed = 0;
let addressReads = 0;
let addressDown = false;
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (req.method === 'POST' && path === '/wallets/1/send') { signed++; return reply({ tx_hash: '0x' + (0xb000 + signed).toString(16).padStart(64, '0'), chain_id: body.chain_id }); }
    if (req.method === 'POST' && path === '/wallets/1/sign') { signed++; return reply({ raw_tx: '0x02ab' }); }
    if (path === '/eth-call') return [NONE, POOL].includes(String(body.to).toLowerCase()) ? reply({ error: 'execution reverted' }, 400) : reply({ result: '0x' + word(18) });
    if (path === '/wallets/1') { addressReads++; return addressDown ? reply({ error: 'down' }, 500) : reply({ id: 1, address: WALLET }); }
    reply({});
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));

/* A node for local mode: the chain is in the path. */
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const chain = Number(req.url.split('/')[1]);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + chain.toString(16));
        case 'eth_getTransactionCount': return ok('0x0');
        case 'eth_getCode': return ok('0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 24n).toString(16));
        case 'eth_estimateGas': return ok('0x186a0');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': return ok(keccak256(m.params[0]));
        case 'eth_call': {
          if (!String(m.params[0]?.data || '').startsWith('0x313ce567')) return ok('0x');
          return [NONE, POOL].includes(String(m.params[0]?.to).toLowerCase()) ? { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } } : ok('0x' + word(18));
        }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    const msg = JSON.parse(raw);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));

let runs = 0;
/** One server; the calls go one after another. Returns their texts and the spends on the ledger. */
async function run(mode, chain, policy, calls, env = {}) {
  const n = ++runs;
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0' }, mode === 'hosted'
    ? { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }
    : { AGENTWALLET_API_URL: 'http://127.0.0.1:9', AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `http://127.0.0.1:${node.address().port}/${chain}/` }, env);
  const ledger = join(dir, `ledger-${n}.jsonl`);
  if (policy) {
    writeFileSync(join(dir, `policy-${n}.json`), JSON.stringify({ version: 1, ...policy }));
    Object.assign(e, { AGENTWALLET_POLICY: join(dir, `policy-${n}.json`), AGENTWALLET_LEDGER: ledger });
  }
  const child = spawn(process.execPath, mode === 'hosted' ? ['--import', PRELOAD, INDEX] : [INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const m = json(buf.slice(0, i)); buf = buf.slice(i + 1); if (m) { pending.get(m.id)?.(m); pending.delete(m.id); } }
  });
  const exited = new Promise((r) => child.on('exit', r));
  const gone = exited.then(() => { throw new Error(`the server stopped: ${stderr.slice(-400)}`); });
  gone.catch(() => {});
  const ask = (method, params) => { const k = ++id; const p = new Promise((r) => pending.set(k, r)); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: k, method, params }) + '\n'); return Promise.race([p, gone]); };
  const out = [];
  try {
    await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    for (const [to, data, { value = '0', tool = 'send_transaction' } = {}] of calls) {
      const r = await ask('tools/call', { name: tool, arguments: { wallet_id: 1, to, chain_id: chain, value, data } });
      out.push(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)));
    }
  } finally {
    child.kill();
    await exited;
  }
  const spends = existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json).filter((l) => l.kind === 'spend') : [];
  return { out, spends };
}
const went = (t) => assert.match(t, /"tx_hash": ?"0x/, t.slice(0, 500));
const refused = (t, why) => { assert.doesNotMatch(t, /"tx_hash"|"raw_tx"/, `it went out: ${t.slice(0, 200)}`); assert.match(t, why, t.slice(0, 600)); };

const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const multi = (...c) => enc('multicall(bytes[])', c);
const agg = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const batch = (...list) => enc('batchAll(address[],uint256[],bytes[],uint64[])', list.map((c) => c[0]), list.map(() => 0n), list.map((c) => c[1]), []);
const burn = (n) => enc('burn(uint256)', n);
const approve = (n, to = SPENDER) => enc('approve(address,uint256)', to, n);
const permit = (owner, n, spender = SPENDER) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', owner, spender, n, FAR, ...SIG);
const permitBytes = (owner, n) => enc('permit(address,address,uint256,uint256,bytes)', owner, SPENDER, n, FAR, '0x' + '11'.repeat(65));
const p2approve = (n, token = TOKEN) => enc('approve(address,address,uint160,uint48)', token, SPENDER, n, 2n ** 48n - 1n);
const signedMove = (name, from, to, n) => enc(`${name}WithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)`, from, to, n, 0n, FAR, '0x' + '33'.repeat(32), ...SIG);
const signedMoveBytes = (from, to, n) => enc('receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)', from, to, n, 0n, FAR, '0x' + '33'.repeat(32), '0x' + '11'.repeat(65));
const packed = (sel, n) => '0x' + sel + word((n << 16n) | 3n) + word(1) + word(2);
const SHORT = { supplyWithPermit: '680dd47c', repayWithPermit: '94b576de' };
const supply = (token, n, onBehalfOf) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', token, n, onBehalfOf, 0, FAR, ...SIG);
const v2 = enc('removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, PAYEE, 5n, 0n, 0n, PAYEE, FAR, false, ...SIG);

try {
  for (const mode of ['local', 'hosted']) {
    const me = mode === 'local' ? OWN : WALLET;

    console.log(`\nA. A burn of the coin (${mode})\n`);
    {
      const contracts = { allow: [`${CELO}:${CELO_COIN}`, `${CELO}:${TOKEN}`] };
      const native_budget = { [CELO]: { daily: '1' } };
      let r = await run(mode, CELO, { native_budget, contracts }, [[CELO_COIN, burn(1000n * ONE)], [CELO_COIN, burn(6n * ONE / 10n)], [CELO_COIN, burn(6n * ONE / 10n)], [CELO_COIN, multi(burn(ONE / 10n))], [CELO_COIN, burn(5n).slice(0, -2)], [TOKEN, burn(1000n * ONE)], [CELO_COIN, burn(1000n * ONE), { tool: 'simulate_transaction' }]]);
      await check('a burn above native_budget is refused, and what is burned adds up', () => { refused(r.out[0], /native_budget/); refused(r.out[2], /native_budget/); });
      await check('a burn inside the budget goes out and is on the ledger under the coin', () => { went(r.out[1]); assert.deepEqual(r.spends.map((l) => [String(l.asset).toLowerCase(), l.raw]), [[CELO_COIN.toLowerCase(), String(6n * ONE / 10n)]]); });
      await check('a burn in a multicall of the coin is refused', () => refused(r.out[3], /wraps a burn of the chain's coin/));
      await check('a burn with a short amount is refused', () => refused(r.out[4], /truncated|calldata/i));
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[6])?.ok, false, r.out[6].slice(0, 400)); assert.match(r.out[6], /native_budget/); });
      await check('control: burn at another listed contract goes out and reserves nothing', () => went(r.out[5]));
      r = await run(mode, CELO, { native_budget, contracts, assets: { allow: [`${CELO}:${TOKEN}`] } }, [[CELO_COIN, burn(5n)]]);
      await check('a burn of a coin that is not in assets.allow is refused', () => refused(r.out[0], /assets\.allow/));
      r = await run(mode, CELO, { contracts, unpriced_spends: 'refuse' }, [[CELO_COIN, burn(5n)]]);
      await check('with unpriced_spends "refuse" and no budget for the coin a burn is refused', () => refused(r.out[0], /unpriced_spends/));
      r = await run(mode, CELO, { native_budget, contracts, recipients: { allow: [PAYEE] } }, [[CELO_COIN, burn(5n)]]);
      await check('under recipients.allow a burn is refused, as value sent to that contract is', () => refused(r.out[0], /recipients\.allow/));
      r = await run(mode, CELO, { native_budget }, [[CELO_COIN, burn(5n)]]);
      await check('control: the contract still has to be listed', () => refused(r.out[0], /contracts\.allow/));
      r = await run(mode, CELO, { contracts }, [[CELO_COIN, burn(5n)]]);
      await check('control: under a policy that bounds nothing a burn goes out', () => went(r.out[0]));
      r = await run(mode, CELO, null, [[CELO_COIN, burn(5n)]]);
      await check('control: with no policy a burn goes out', () => went(r.out[0]));
      r = await run(mode, MOONBEAM, { native_budget: { [MOONBEAM]: { daily: '1' } }, contracts: { allow: [`${MOONBEAM}:${BATCH}`, `${MOONBEAM}:${GLMR}`, `${MOONBEAM}:${TOKEN}`] } }, [[BATCH, batch([GLMR, burn(1000n * ONE)])], [GLMR, burn(1000n * ONE)], [BATCH, batch([TOKEN, burn(5n)])]]);
      await check('a burn of the coin in a Batch precompile call is refused, and alone above the budget', () => { refused(r.out[0], /wraps a burn of the chain's coin/); refused(r.out[1], /native_budget/); });
      await check('control: a burn at another contract in the batch goes out', () => went(r.out[2]));
    }

    console.log(`\nB. A permit under a dollar budget (${mode})\n`);
    {
      const open = { budget: { daily: '10' }, unpriced_spends: 'allow' };
      const calls = [[TOKEN, permit(me, 10n ** 30n)], [TOKEN, permitBytes(me, 10n ** 30n)], [USDC, permit(me, 11n * 10n ** 6n)], [USDC, permit(me, 5n * 10n ** 6n)], [TOKEN, approve(5n)]];
      let r = await run(mode, BASE, open, calls);
      await check('a permit at a contract that is not known and not listed is refused', () => { for (const t of r.out.slice(0, 2)) refused(t, /has not listed in contracts\.allow/); });
      await check('control: a permit of the stablecoin itself is held to the budget', () => { refused(r.out[2], /budget/); went(r.out[3]); });
      await check('control: a plain approval of an unknown token goes out', () => went(r.out[4]));
      r = await run(mode, BASE, { ...open, contracts: { allow: [`${BASE}:${TOKEN}`] } }, calls.slice(0, 2));
      await check('control: listed in contracts.allow, it goes out', () => r.out.forEach(went));
      r = await run(mode, BASE, open, calls.slice(0, 1), { AGENTWALLET_TOKEN_DECIMALS: `${BASE}:${TOKEN}=18` });
      await check('control: pinned in AGENTWALLET_TOKEN_DECIMALS, it goes out', () => went(r.out[0]));
      r = await run(mode, BASE, { ...open, unknown_calls: 'allow' }, calls.slice(0, 1));
      await check('control: with unknown_calls "allow" it goes out', () => went(r.out[0]));
      r = await run(mode, BASE, { budget: open.budget }, calls.slice(0, 1));
      await check('control: a budget that refuses unpriced spends refuses it on its own', () => refused(r.out[0], /dollar budget cannot count it/));
      r = await run(mode, BASE, { unpriced_spends: 'allow' }, calls.slice(0, 1));
      await check('control: with no dollar budget it goes out', () => went(r.out[0]));
      r = await run(mode, LINEA, open, calls.slice(0, 1));
      await check('control: on a chain where the budget prices no stablecoin it goes out', () => went(r.out[0]));
      r = await run(mode, BASE, { per_host: { 'api.example.com': { daily: '1' } }, contracts: { allow: [POOL] } }, [[TOKEN, approve(5n)], [POOL, v2], [POOL, packed(SHORT.supplyWithPermit, 5n)]]);
      await check('control: a per_host entry alone refuses neither an approval of an unpriced token nor a call that carries its permit', () => r.out.forEach(went));
    }

    console.log(`\nC. The short Aave forms and the coin (${mode})\n`);
    {
      const policy = { native_budget: { [CELO]: { daily: '1' } }, contracts: { allow: [POOL] } };
      const short = Object.values(SHORT).map((s) => [POOL, packed(s, 1000n * ONE)]);
      let r = await run(mode, CELO, policy, [...short, [POOL, multi(short[0][1])], [POOL, packed(SHORT.supplyWithPermit, (1n << 128n) - 1n)],
        [POOL, supply(CELO_COIN, 1000n * ONE, me)], [POOL, supply(CELO_COIN, ONE / 2n, me)], [POOL, supply(TOKEN, 5n, me)], [TOKEN, approve(5n, POOL)], [POOL, '0xf7a73840' + word((5n << 16n) | 3n)], [POOL, v2]]);
      await check('under native_budget they are refused, alone and in a multicall', () => { for (const t of r.out.slice(0, 3)) refused(t, /native_budget\.42220 counts only in a call that names it/); });
      await check('the refusal of an unlimited one says to send the call without the permit', () => refused(r.out[3], /unlimited approval.*send the call without the permit/));
      await check('control: the full form is held to native_budget for the coin', () => { refused(r.out[4], /native_budget/); went(r.out[5]); });
      await check('control: the full form for another token, an approval and the short form with no permit go out', () => r.out.slice(6, 9).forEach(went));
      await check('control: a V2 call, whose permit is of a pool token, goes out', () => went(r.out[9]));
      r = await run(mode, CELO, { contracts: policy.contracts }, short);
      await check('control: with no budget for the coin they go out', () => r.out.forEach(went));
      r = await run(mode, LINEA, { native_budget: { [LINEA]: { daily: '1' } }, contracts: policy.contracts }, short);
      await check('control: on a chain whose coin has no token contract they go out', () => r.out.forEach(went));
    }

    console.log(`\nD. An unlimited Permit2 approve at another deployment (${mode})\n`);
    {
      const calls = [[NONE, p2approve(MAX160)], [NONE, multi(p2approve(MAX160))], [NONE, p2approve(MAX160).slice(0, 10 + 64 * 2)], [NONE, p2approve(MAX160), { tool: 'simulate_transaction' }],
        [NONE, p2approve(5n)], [NONE, multi(p2approve(5n))], [MULTICALL3, agg([NONE, p2approve(MAX160)])]];
      let r = await run(mode, LINEA, null, calls);
      await check('with no policy it is refused, alone and in a multicall', () => { for (const t of r.out.slice(0, 2)) refused(t, /unlimited approval .*refused by default/); });
      await check('and so is one whose amount cannot be read', () => refused(r.out[2], /truncated/));
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[3])?.ok, false, r.out[3].slice(0, 400)); assert.match(r.out[3], /refused by default/); });
      await check('control: a bounded one goes out, and so does one that Multicall3 makes for itself', () => r.out.slice(4).forEach(went));
      r = await run(mode, LINEA, null, calls.slice(0, 2), { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
      await check('control: the operator can allow it', () => r.out.forEach(went));
      r = await run(mode, MOONBEAM, null, [[BATCH, batch([NONE, p2approve(MAX160)])], [BATCH, batch([NONE, p2approve(5n)])]]);
      await check('in a Batch precompile call it is refused, and a bounded one goes out', () => { refused(r.out[0], /refused by default/); went(r.out[1]); });
      r = await run(mode, LINEA, { contracts: { allow: [NONE] } }, [[NONE, p2approve(MAX160)], [NONE, p2approve(5n)]]);
      await check('control: under a policy an unlimited one is refused and a bounded one is reserved', () => { refused(r.out[0], /unlimited approval/); went(r.out[1]); assert.equal(r.spends.length, 1); });
    }

    console.log(`\nE. A receiveWithAuthorization that pays another account (${mode})\n`);
    {
      const contracts = { allow: [`${BASE}:${TOKEN}`] };
      const mine = [signedMove('receive', me, TOKEN, 100n), signedMoveBytes(me, TOKEN, 100n)];
      let r = await run(mode, BASE, { budget: { daily: '1' }, contracts }, [...mine.map((d) => [TOKEN, d]), [TOKEN, signedMove('transfer', me, TOKEN, 100n)], [TOKEN, mine[0], { tool: 'simulate_transaction' }],
        [TOKEN, signedMove('receive', PAYEE, me, 100n)], [TOKEN, signedMove('receive', PAYEE, TOKEN, 100n)], [USDC, signedMove('receive', PAYEE, me, 100n)]]);
      await check('under a dollar budget it is refused, as transferWithAuthorization there is', () => { for (const t of r.out.slice(0, 3)) refused(t, /dollar budget cannot count it/); });
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[3])?.ok, false, r.out[3].slice(0, 400)); assert.match(r.out[3], /dollar budget cannot count it/); });
      await check('control: a payment the wallet collects goes out, and one that another account signed', () => { went(r.out[4]); went(r.out[5]); });
      await check('control: a collection at a token of the registry needs its contract listed, as before', () => refused(r.out[6], /contracts\.allow/));
      r = await run(mode, BASE, { budget: { daily: '1' }, unpriced_spends: 'allow', contracts }, [[TOKEN, mine[0]]]);
      await check('where unpriced spends pass it goes out and is on the ledger, to the account it pays', () => { went(r.out[0]); assert.deepEqual(r.spends.map((l) => [String(l.to).toLowerCase(), l.raw]), [[TOKEN, '100']]); });
      r = await run(mode, BASE, { contracts, recipients: { allow: [PAYEE] } }, [[TOKEN, mine[0]], [TOKEN, signedMove('receive', me, PAYEE, 100n)]]);
      await check('the account it pays is held to recipients.allow', () => { refused(r.out[0], /recipients\.allow/); went(r.out[1]); });
      r = await run(mode, BASE, { unpriced_spends: 'allow', assets: { allow: [`${BASE}:${TOKEN}`] }, contracts: { allow: [PAYEE] } }, [[TOKEN, mine[0]], [TOKEN, signedMove('receive', me, PAYEE, 100n)]]);
      await check('control: the contract called still has to be in contracts.allow, whoever is paid', () => { for (const t of r.out) refused(t, new RegExp(`to ${TOKEN} .*contracts\\.allow`)); });
      if (mode === 'hosted') {
        const before = addressReads;
        r = await run(mode, BASE, { contracts }, [[TOKEN, mine[0]], [TOKEN, mine[0]]]);
        await check('control: the address of the hosted wallet is read once', () => { r.out.forEach(went); assert.equal(addressReads - before, 1); });
        addressDown = true;
        r = await run(mode, BASE, { contracts }, [[TOKEN, mine[0]]]);
        addressDown = false;
        await check('when the address cannot be read the call is refused', () => refused(r.out[0], /could not be read from the AgentWallet API host/));
        r = await run(mode, BASE, { budget: { daily: '1' }, contracts }, [[TOKEN, mine[0], { tool: 'sign_transaction' }]]);
        await check('sign_transaction refuses it as a send does', () => refused(r.out[0], /dollar budget cannot count it/));
      }
    }
  }
} finally {
  api.closeAllConnections?.(); api.close();
  node.closeAllConnections?.(); node.close();
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
