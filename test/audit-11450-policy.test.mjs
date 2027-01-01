/**
 * 1.14.50 regression tests for the spend policy. Each section has controls
 * that held before.
 *
 * A. The short permit calls of the Aave L2 pools are refused where the token
 *    they give by number can be a stablecoin a dollar budget counts, or a
 *    token in contracts.deny.
 * B. A Morpho Blue or Compound III call that pays a position out to another
 *    account is a spend of the token it names.
 * C. The signed approval of one NFT with the signature as bytes is read as the
 *    one with the signature in parts.
 * D. burn(uint256) at a registry stablecoin is counted by the dollar budget.
 * E. On an EVM chain an address without its 0x is refused.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway. AGW_TEST_BUILD names
 * another build folder to run against.
 *
 * Run: node test/audit-11450-policy.test.mjs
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

const INDEX = process.env.AGW_TEST_BUILD ? join(process.env.AGW_TEST_BUILD, 'index.js') : fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11450p-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const WALLET = '0x1111111111111111111111111111111111111111'; // the hosted wallet
const BASE = 8453;
const CELO = 42220;
const MOONBEAM = 1284;
const LINEA = 59144; // no registry stablecoin, no coin contract
const CELO_COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438';
const BATCH = '0x0000000000000000000000000000000000000808';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const WETH = '0x4200000000000000000000000000000000000006';
const TOKEN = '0x9999999999999999999999999999999999999999'; // answers decimals(), and is in no registry
const NONE = '0x7777777777777777777777777777777777777777'; // declines decimals()
const POOL = '0x3333333333333333333333333333333333333333'; // the listed protocol contract
const SPENDER = '0x4444444444444444444444444444444444444444';
const PAYEE = '0x5555555555555555555555555555555555555555';
const ORACLE = '0x6666666666666666666666666666666666666666';
const BARE = 'aabbccddeeffaabbccddeeffaabbccddeeffaabb'; // forty hex digits with no 0x and no zero, so valid base58 too
const ONE = 10n ** 18n;
const USD = 10n ** 6n;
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
    for (const [to, data, { value = '0', tool = 'send_transaction', args } = {}] of calls) {
      const r = await ask('tools/call', { name: tool, arguments: args ?? { wallet_id: 1, to, chain_id: chain, value, data } });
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
const batch = (...list) => enc('batchAll(address[],uint256[],bytes[],uint64[])', list.map((c) => c[0]), list.map(() => 0n), list.map((c) => c[1]), []);
const approve = (n, to = SPENDER) => enc('approve(address,uint256)', to, n);
const transfer = (n, to = PAYEE) => enc('transfer(address,uint256)', to, n);
const burn = (n) => enc('burn(uint256)', n);
const id32 = (n) => '0x' + word((n << 16n) | 3n);
const SHORT = [(n) => enc('supplyWithPermit(bytes32,bytes32,bytes32)', id32(n), SIG[1], SIG[2]), (n) => enc('repayWithPermit(bytes32,bytes32,bytes32)', id32(n), SIG[1], SIG[2])];
const supplyLong = (token, n, who) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', token, n, who, 0, FAR, ...SIG);
const repayLong = (token, n, who) => enc('repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)', token, n, 2n, who, FAR, ...SIG);
const v2 = enc('removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, PAYEE, 5n, 0n, 0n, PAYEE, FAR, false, ...SIG);
const MARKET = '(address,address,address,address,uint256)';
const market = (loan, collateral) => [loan, collateral, ORACLE, SPENDER, 86n * 10n ** 16n];
/* Each pays `n` of `token` to `to`. */
const PAYOUTS = {
  'Morpho withdraw': (to, token, n, me) => enc(`withdraw(${MARKET},uint256,uint256,address,address)`, market(token, WETH), n, 0n, me, to),
  'Morpho borrow': (to, token, n, me) => enc(`borrow(${MARKET},uint256,uint256,address,address)`, market(token, WETH), n, 0n, me, to),
  'Morpho withdrawCollateral': (to, token, n, me) => enc(`withdrawCollateral(${MARKET},uint256,address,address)`, market(WETH, token), n, me, to),
  'Compound withdrawTo': (to, token, n) => enc('withdrawTo(address,address,uint256)', to, token, n),
  'Compound withdrawFrom': (to, token, n, me) => enc('withdrawFrom(address,address,address,uint256)', me, to, token, n),
  'Compound transferAsset': (to, token, n) => enc('transferAsset(address,address,uint256)', to, token, n),
  'Compound transferAssetFrom': (to, token, n, me) => enc('transferAssetFrom(address,address,address,uint256)', me, to, token, n),
};
const SELECTORS = { 'Morpho withdraw': '5c2bea49', 'Morpho borrow': '50d8cd4b', 'Morpho withdrawCollateral': '8720316d', 'Compound withdrawTo': 'c3b35a7e', 'Compound withdrawFrom': '26441318', 'Compound transferAsset': '439e2e45', 'Compound transferAssetFrom': 'c1ee2c18' };
const byShares = (name, to, token, shares, me) => enc(`${name}(${MARKET},uint256,uint256,address,address)`, market(token, WETH), 0n, shares, me, to);
const aaveWithdraw = (to, token, n) => enc('withdraw(address,uint256,address)', token, n, to);
const nftPermit = (id) => enc('permit(address,uint256,uint256,bytes)', SPENDER, id, FAR, '0x' + '11'.repeat(65));
const nftPermitParts = (id) => enc('permit(address,uint256,uint256,uint8,bytes32,bytes32)', SPENDER, id, FAR, ...SIG);
const sim = { tool: 'simulate_transaction' };
const lines = (r) => r.spends.map((l) => [String(l.asset).toLowerCase(), l.raw, l.usd, String(l.to).toLowerCase()]);

try {
  // The two modes run side by side, one server each; what each has to say is printed when it is done.
  await Promise.all(['local', 'hosted'].map(async (mode) => {
    const said = [];
    const section = (title) => said.push(`\n${title} (${mode})\n`);
    const check = async (name, fn) => { try { await fn(); passed++; said.push(`  PASS  ${name}`); } catch (e) { failed++; said.push(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };
    try {
    const me = mode === 'local' ? OWN : WALLET;

    section('A. The short Aave forms');
    {
      const open = { budget: { daily: '10' }, unpriced_spends: 'allow', contracts: { allow: [POOL] } };
      const big = 100_000n * USD;
      let r = await run(mode, BASE, open, [[POOL, SHORT[0](big)], [POOL, SHORT[1](big)], [POOL, multi(SHORT[0](big))], [POOL, SHORT[0](big), sim], [POOL, SHORT[0]((1n << 128n) - 1n)],
        [POOL, supplyLong(USDC, big, me)], [POOL, repayLong(USDC, big, me)], [POOL, supplyLong(USDC, 5n * USD, me)], [POOL, supplyLong(WETH, ONE, me)], [WETH, approve(ONE, POOL)], [POOL, enc('supply(bytes32)', id32(5n))], [POOL, v2]]);
      await check('under a dollar budget that lets unpriced spends through they are refused, alone and in a multicall', () => { for (const t of r.out.slice(0, 3)) refused(t, /can be a stablecoin, which the dollar budget counts only in a call that names it/); });
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[3])?.ok, false, r.out[3].slice(0, 400)); assert.match(r.out[3], /can be a stablecoin/); });
      await check('the refusal of an unlimited one says to send the call without the permit', () => refused(r.out[4], /unlimited approval.*send the call without the permit/));
      await check('control: the full forms are held to the budget for the stablecoin', () => { refused(r.out[5], /budget/); refused(r.out[6], /budget/); went(r.out[7]); });
      await check('control: the full form for another token, its approval, the short form with no permit and a V2 call go out', () => r.out.slice(8).forEach(went));
      const calls = SHORT.map((f) => [POOL, f(big)]);
      r = await run(mode, BASE, { contracts: { allow: [POOL], deny: [`${BASE}:${USDC}`] } }, [...calls, [POOL, multi(SHORT[1](big))], [POOL, supplyLong(USDC, big, me)], [POOL, supplyLong(WETH, ONE, me)]]);
      await check('with a contract denied on the chain they are refused, alone and in a multicall', () => { for (const t of r.out.slice(0, 3)) refused(t, /can be a token in contracts\.deny/); });
      await check('control: the full form is refused for the denied token and goes out for another', () => { refused(r.out[3], /contracts\.deny/); went(r.out[4]); });
      r = await run(mode, BASE, { contracts: { allow: [POOL], deny: [`${CELO}:${CELO_COIN}`] } }, calls);
      await check('control: a contract denied on another chain refuses nothing here', () => r.out.forEach(went));
      r = await run(mode, BASE, { unpriced_spends: 'allow', contracts: { allow: [POOL] } }, calls);
      await check('control: with no budget and no deny list they go out', () => r.out.forEach(went));
      if (mode === 'local') {
        r = await run(mode, LINEA, open, calls);
        await check('control: on a chain where the budget prices no stablecoin they go out', () => r.out.forEach(went));
        r = await run(mode, CELO, { native_budget: { [CELO]: { daily: '1' } }, contracts: { allow: [POOL] } }, calls);
        await check('control: for the coin native_budget counts, the refusal is the one it was', () => { for (const t of r.out) refused(t, /can be the chain's own coin, which native_budget\.42220 counts only in a call that names it; refused rather than passed uncounted\. Send the full form/); });
        r = await run(mode, BASE, { budget: { daily: '10' }, contracts: { allow: [POOL] } }, calls);
        await check('control: a budget that refuses unpriced spends refuses them on that ground', () => { for (const t of r.out) refused(t, /no dollar limit can price because the call does not name it/); });
      }
    }

    section('B. Payouts of a Morpho or Compound position');
    {
      const contracts = { allow: [POOL] };
      const budget = { daily: '10' };
      const names = Object.keys(PAYOUTS);
      await check('the selectors are the ones of the protocols', () => { for (const n of names) assert.equal(PAYOUTS[n](PAYEE, USDC, 1n, me).slice(2, 10), SELECTORS[n], n); });
      let r = await run(mode, BASE, { budget, contracts }, [...names.map((n) => [POOL, PAYOUTS[n](PAYEE, USDC, 11n * USD, me)]), [POOL, aaveWithdraw(PAYEE, USDC, 11n * USD)]]);
      for (const [i, n] of names.entries()) await check(`${n}: above the budget, to another account, it is refused`, () => refused(r.out[i], /budget/));
      await check('control: Aave withdraw is refused the same way', () => refused(r.out.at(-1), /budget/));
      await check('nothing was reserved for them', () => assert.equal(r.spends.length, 0));

      r = await run(mode, BASE, { budget, contracts }, [...names.map((n) => [POOL, PAYOUTS[n](PAYEE, USDC, USD, me)]), [POOL, PAYOUTS['Morpho withdraw'](PAYEE, USDC, 5n * USD, me)], [USDC, transfer(3n * USD)]]);
      await check('inside the budget each goes out and is on the ledger as a spend of the token to the account it pays', () => {
        r.out.slice(0, names.length).forEach(went);
        assert.deepEqual(lines(r).slice(0, names.length), names.map(() => [USDC.toLowerCase(), String(USD), '1', PAYEE]));
      });
      await check('they add up with each other and with a transfer', () => { refused(r.out[names.length], /budget/); went(r.out[names.length + 1]); });

      r = await run(mode, BASE, { budget, contracts }, [...names.map((n) => [POOL, PAYOUTS[n](me, USDC, 1000n * USD, me)]), [POOL, PAYOUTS['Morpho withdrawCollateral'](me, WETH, ONE, me)], [POOL, byShares('withdraw', me, USDC, 7n, me)], [POOL, enc('withdraw(address,uint256)', USDC, 1000n * USD)]]);
      await check('control: paid to the wallet itself each goes out and reserves nothing, whatever the amount or the token', () => { r.out.forEach(went); assert.equal(r.spends.length, 0); });

      r = await run(mode, BASE, { budget, contracts }, [[POOL, PAYOUTS['Morpho withdrawCollateral'](PAYEE, WETH, 1n, me)], [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, TOKEN, 1n, me)], [POOL, multi(PAYOUTS['Morpho borrow'](PAYEE, USDC, USD, me))],
        [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, (1n << 256n) - 1n)], [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, USD).slice(0, -2)], [POOL, PAYOUTS['Morpho withdraw'](PAYEE, USDC, 11n * USD, me), sim], [POOL, PAYOUTS['Morpho withdraw'](PAYEE, USDC, USD, me), sim]]);
      await check('a token no dollar limit can price is refused, as a transfer of it is', () => { for (const t of r.out.slice(0, 2)) refused(t, /dollar budget cannot count it/); });
      await check('in a multicall it is refused, as Aave withdraw is', () => refused(r.out[2], /wraps Morpho borrow .*Send that call as its own transaction/));
      await check('the whole balance is refused, and so is a short amount', () => { refused(r.out[3], /the whole position.*Name the exact amount/); refused(r.out[4], /truncated/); });
      await check('simulate_transaction reports the spend and gives the same answers', () => {
        assert.equal(json(r.out[5])?.ok, false, r.out[5].slice(0, 400)); assert.match(r.out[5], /budget/);
        const m = json(r.out[6]); assert.equal(m?.policy, 'ok', r.out[6].slice(0, 600)); assert.equal(m.moves.kind, 'token'); assert.equal(m.moves.amount, '1.0'); assert.equal(m.moves.to, PAYEE);
      });

      r = await run(mode, BASE, { contracts }, [[POOL, PAYOUTS['Morpho withdraw'](PAYEE, TOKEN, 5n, me)], [NONE, PAYOUTS['Morpho withdraw'](PAYEE, TOKEN, 5n, me)], [NONE, PAYOUTS['Morpho withdraw'](me, TOKEN, 5n, me)]]);
      await check('control: under a policy that bounds nothing it goes out; the contract still has to be listed', () => { went(r.out[0]); for (const t of r.out.slice(1)) refused(t, /contracts\.allow/); });
      r = await run(mode, BASE, { unknown_calls: 'allow', budget }, [[POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, USD)], [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, 10n * USD)]]);
      await check('with unknown_calls "allow" it is counted too', () => { went(r.out[0]); refused(r.out[1], /budget/); });
      r = await run(mode, BASE, { contracts, recipients: { allow: [me, SPENDER] } }, [[POOL, PAYOUTS['Morpho borrow'](PAYEE, USDC, 1n, me)], [POOL, PAYOUTS['Morpho borrow'](SPENDER, USDC, 1n, me)], [POOL, PAYOUTS['Morpho borrow'](me, USDC, 1n, me)]]);
      await check('control: the receiver is held to recipients.allow, and the message names the contract called', () => { refused(r.out[0], new RegExp(`Morpho borrow at ${POOL} .*names ${PAYEE} as the receiver of the borrowed asset.*recipients\\.allow`)); went(r.out[1]); went(r.out[2]); });
      r = await run(mode, BASE, { contracts, assets: { allow: [`${BASE}:${USDC}`] } }, [[POOL, PAYOUTS['Morpho borrow'](PAYEE, TOKEN, 1n, me)], [POOL, PAYOUTS['Morpho borrow'](PAYEE, USDC, 1n, me)]]);
      await check('control: the token is held to assets.allow', () => { refused(r.out[0], /assets\.allow/); went(r.out[1]); });
      r = await run(mode, BASE, { contracts: { allow: [POOL], deny: [ORACLE] } }, [[POOL, PAYOUTS['Morpho borrow'](PAYEE, USDC, 1n, me)], [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, 1n)], [POOL, PAYOUTS['Compound withdrawTo'](ORACLE, USDC, 1n)]]);
      await check('control: a denied contract in any word refuses it', () => { refused(r.out[0], /carries 0x6666666666666666666666666666666666666666 as an argument/); went(r.out[1]); refused(r.out[2], /contracts\.deny/); });

      const shares = [[POOL, byShares('withdraw', PAYEE, USDC, 7n, me)], [POOL, byShares('borrow', PAYEE, TOKEN, 7n, me)], [POOL, byShares('borrow', PAYEE, TOKEN, 7n, me), sim]];
      r = await run(mode, BASE, { budget, contracts }, shares);
      await check('a Morpho call that names only shares is refused under a dollar budget', () => { refused(r.out[0], /names no amount of USDC.*Name the amount in assets/); refused(r.out[1], /names no amount of .*unpriced_spends/); });
      r = await run(mode, BASE, { budget, unpriced_spends: 'allow', contracts }, shares);
      await check('where unpriced spends pass it is still refused for a stablecoin the budget counts', () => refused(r.out[0], /Name the amount in assets/));
      await check('and for another token it goes out, on the ledger with no dollar figure and the shares named', () => { went(r.out[1]); assert.deepEqual(lines(r), [[TOKEN, '0', null, PAYEE]]); assert.match(r.spends[0].asset_label, /7 shares of a position/); assert.match(r.out[2], /7 shares of a position/); });
      r = await run(mode, BASE, { contracts }, shares.slice(0, 2));
      await check('control: with no budget both go out', () => r.out.forEach(went));
      r = await run(mode, BASE, { contracts }, [[POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, (1n << 256n) - 1n)]]);
      await check('control: so does the whole position, and its ledger line carries no amount a later budget would add up', () => { went(r.out[0]); assert.deepEqual(lines(r), [[USDC.toLowerCase(), '0', null, PAYEE]]); assert.match(r.spends[0].asset_label, /the whole position/); });
      r = await run(mode, CELO, { native_budget: { [CELO]: { daily: '1' } }, contracts }, [[POOL, PAYOUTS['Morpho withdraw'](PAYEE, CELO_COIN, 2n * ONE, me)], [POOL, byShares('withdraw', PAYEE, CELO_COIN, 7n, me)], [POOL, PAYOUTS['Morpho withdraw'](PAYEE, CELO_COIN, ONE / 2n, me)]]);
      await check("paid out in the chain's coin it is counted by native_budget", () => { refused(r.out[0], /native_budget/); refused(r.out[1], /Name the amount in assets/); went(r.out[2]); });
      r = await run(mode, MOONBEAM, { contracts: { allow: [BATCH, POOL] } }, [[BATCH, batch([POOL, PAYOUTS['Compound withdrawTo'](PAYEE, TOKEN, 1n)])]]);
      await check('in a Batch precompile call it is refused', () => refused(r.out[0], /wraps Compound withdrawTo/));
      r = await run(mode, BASE, null, [[POOL, PAYOUTS['Morpho withdraw'](PAYEE, USDC, 1000n * USD, me)]]);
      await check('control: with no policy it goes out', () => went(r.out[0]));
      if (mode === 'hosted') {
        r = await run(mode, BASE, { budget, contracts }, [[POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, 11n * USD), { tool: 'sign_transaction' }], [POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, 6n * USD), { tool: 'sign_transaction' }]]);
        await check('sign_transaction counts it as a send does', () => { refused(r.out[0], /budget/); assert.match(r.out[1], /raw_tx/); assert.equal(r.spends.length, 1); });
        addressDown = true;
        r = await run(mode, BASE, { budget, contracts }, [[POOL, PAYOUTS['Compound withdrawTo'](PAYEE, USDC, USD)]]);
        addressDown = false;
        await check('when the address of the wallet cannot be read the call is refused', () => refused(r.out[0], /could not be read from the AgentWallet API host/));
      }
    }

    section('C. The signed approval of one NFT, with the signature as bytes');
    {
      const both = [[NONE, nftPermit(42n)], [NONE, nftPermitParts(42n)]];
      const same = (r, why) => { for (const t of r.out.slice(0, 2)) refused(t, why); };
      let r = await run(mode, BASE, { budget: { daily: '10' }, contracts: { allow: [NONE] } }, [...both, [NONE, multi(nftPermit(42n))]]);
      await check('under a dollar budget it is an unpriced approval, refused', () => same(r, /dollar budget cannot count it/));
      await check('in a multicall it is refused', () => refused(r.out[2], /wraps NFT permit/));
      r = await run(mode, BASE, { contracts: { allow: [NONE], deny: [SPENDER] } }, both);
      await check('the spender is held to contracts.deny', () => same(r, /as the spender it approves/));
      r = await run(mode, BASE, { assets: { allow: [USDC] }, contracts: { allow: [NONE] } }, both);
      await check('the collection is held to assets.allow', () => same(r, /assets\.allow/));
      r = await run(mode, BASE, { contracts: { deny: [ORACLE] } }, both);
      await check('with a contract denied on the chain, the contract called has to be named', () => same(r, /the signed approval of one NFT .*has not listed in contracts\.allow/));
      r = await run(mode, BASE, { contracts: { allow: [NONE] } }, both);
      await check('at a listed collection it goes out, and is on the ledger as one token to the spender', () => { r.out.forEach(went); assert.deepEqual(lines(r), [0, 1].map(() => [NONE, '1', null, SPENDER])); });
      r = await run(mode, BASE, null, both.slice(0, 1));
      await check('control: with no policy it goes out', () => went(r.out[0]));
    }

    section('D. A burn of a stablecoin');
    {
      const contracts = { allow: [USDC, TOKEN, CELO_COIN] };
      let r = await run(mode, BASE, { budget: { daily: '10' }, contracts }, [[USDC, burn(11n * USD)], [USDC, burn(6n * USD)], [USDC, burn(5n * USD)], [USDC, multi(burn(USD))], [USDC, burn(5n).slice(0, -2)], [TOKEN, burn(ONE)]]);
      await check('the budget counts it, and what is burned adds up', () => { refused(r.out[0], /budget/); went(r.out[1]); refused(r.out[2], /budget/); assert.deepEqual(lines(r), [[USDC.toLowerCase(), String(6n * USD), '6', USDC.toLowerCase()]]); });
      await check('in a multicall it is refused, and so is a short amount', () => { refused(r.out[3], /wraps a burn of a stablecoin/); refused(r.out[4], /truncated/); });
      await check('control: a burn at another listed contract goes out and reserves nothing', () => went(r.out[5]));
      r = await run(mode, BASE, { budget: { daily: '10' } }, [[USDC, burn(1n)]]);
      await check('control: the contract still has to be listed', () => refused(r.out[0], /contracts\.allow/));
      r = await run(mode, CELO, { native_budget: { [CELO]: { daily: '1' } }, contracts }, [[CELO_COIN, burn(2n * ONE)], [CELO_COIN, multi(burn(1n))]]);
      await check("control: a burn of the chain's coin is counted as it was", () => { refused(r.out[0], /native_budget/); refused(r.out[1], /wraps a burn of the chain's coin/); });
    }

    section('E. An address without its 0x');
    {
      const body = { wallet_id: 1, chain_id: BASE };
      const calls = (x) => [
        ['', '', { tool: 'transfer', args: { ...body, to: x, amount: '0.1' } }],
        ['', '', { args: { ...body, to: x, value: '1' } }],
        ['', '', { args: { ...body, to: x, value: '0', data: approve(5n) } }],
        ['', '', { tool: 'sign_transaction', args: { ...body, to: x, value: '1' } }],
        ['', '', { tool: 'transfer_token', args: { ...body, token: x, to: PAYEE, amount: '1' } }],
        ['', '', { tool: 'transfer_token', args: { ...body, token: USDC, to: x, amount: '1' } }],
      ];
      const before = signed;
      const policy = { recipients: { deny: [`0x${BARE}`] }, contracts: { allow: [TOKEN] } };
      let r = await run(mode, BASE, policy, [...calls(BARE), ...calls(`0x${BARE}`)]);
      await check('a denied address written without its 0x reaches no signer, in any tool that sends', () => { for (const t of r.out) refused(t, /EVM address|policy denies/i); if (mode === 'hosted') assert.equal(signed, before); assert.equal(r.spends.length, 0); });
      await check('the refusal says how an EVM address is written', () => { for (const t of r.out.slice(0, 3)) assert.match(t, /forty hex digits with no "0x" in front/); });
      r = await run(mode, BASE, policy, [['', '', { tool: 'transfer', args: { ...body, to: PAYEE, amount: '0.1' } }], ['', '', { tool: 'transfer_token', args: { ...body, token: USDC, to: PAYEE, amount: '1' } }], [PAYEE, '0x']]);
      await check('control: ordinary sends go out', () => r.out.forEach(went));
    }
    } finally { console.log(said.join('\n')); }
  }));
} finally {
  api.closeAllConnections?.(); api.close();
  node.closeAllConnections?.(); node.close();
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
