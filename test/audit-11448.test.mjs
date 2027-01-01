/**
 * 1.14.48 regression tests.
 *
 * A. Approvals and permits of one token inside a batch are held to
 *    AGENTWALLET_MAX_TX_TOKEN together.
 * B. A call that carries a permit the token cap cannot compare is refused
 *    while the cap is set, and a V2 one where the policy refuses unpriced spends.
 * C. The calls of a Batch precompile are read as the wallet's own, with the
 *    contracts they reach held to contracts.allow.
 * D. A listing in the x402 index whose URL is longer than is shown is left out.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway.
 *
 * Run: node test/audit-11448.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbiItem } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';
import { summarize } from '../build/discovery.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11448-'));
const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const CHAIN = 59144; // no L1 fee oracle, no coin contract
const PEAQ = 3338;
const TOKEN = '0x000000000000000000000000000000000000e001';
const POOL = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const SPENDER = '0x7777777777777777777777777777777777777777';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const BATCH = '0x0000000000000000000000000000000000000805';
const SIG = [27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];
const FAR = 9999999999n;
const MAX = (1n << 256n) - 1n;
const CAP = 1000000n; // 1 token at 6 decimals

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const multi = (...c) => enc('multicall(bytes[])', c);
const router2 = (...c) => enc('multicall(uint256,bytes[])', FAR, c);
const agg = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const supply = (n, t = TOKEN) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', t, n, PAYEE, 0, FAR, ...SIG);
const repay = (n) => enc('repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)', TOKEN, n, 2n, PAYEE, FAR, ...SIG);
const self = (n, t = TOKEN) => enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', t, n, FAR, ...SIG);
const selfAllowed = (name = 'selfPermitAllowed') => enc(`${name}(address,uint256,uint256,uint8,bytes32,bytes32)`, TOKEN, 0n, FAR, ...SIG);
const swap = enc('exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))', [TOKEN, PAYEE, 500, PAYEE, CAP, 0n, 0n]);
const permit = (spender, n, owner = OWN) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', owner, spender, n, FAR, ...SIG);
const approve = (n, to = SPENDER) => enc('approve(address,uint256)', to, n);
const V2 = {
  removeLiquidityWithPermit: (max) => enc('removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, PAYEE, 5n, 0n, 0n, PAYEE, FAR, max, ...SIG),
  removeLiquidityETHWithPermit: (max) => enc('removeLiquidityETHWithPermit(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, 5n, 0n, 0n, PAYEE, FAR, max, ...SIG),
  removeLiquidityETHWithPermitSupportingFeeOnTransferTokens: (max) => enc('removeLiquidityETHWithPermitSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, 5n, 0n, 0n, PAYEE, FAR, max, ...SIG),
};
const packed = (sel, n) => '0x' + sel + word((n << 16n) | 3n) + word(1) + word(2); // the short forms of the Aave L2 pools
const L2 = { supplyWithPermit: '680dd47c', repayWithPermit: '94b576de' };
const U128 = (1n << 128n) - 1n;
const daiPermit = (allowed, holder = OWN) => enc('permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)', holder, SPENDER, 0n, FAR, allowed, ...SIG);
const transfer = (n) => enc('transfer(address,uint256)', PAYEE, n);
const removeLiquidity = enc('removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)', TOKEN, PAYEE, 5n, 0n, 0n, PAYEE, FAR);
const batch = (list, name = 'batchAll') => enc(`${name}(address[],uint256[],bytes[],uint64[])`, list.map((c) => c[0]), list.map((c) => c[2] ?? 0n), list.map((c) => c[1]), []);

let runs = 0;
/** One server and one node per run; the calls go one after another. */
async function run(calls, { env = {}, chain = CHAIN, policy, coin } = {}) {
  const sent = [];
  const node = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const one = (m) => {
        const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
        switch (m.method) {
          case 'eth_chainId': return ok('0x' + chain.toString(16));
          case 'eth_getTransactionCount': return ok('0x' + (3 + sent.length).toString(16));
          case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
          case 'eth_estimateGas': return ok('0x5208');
          case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
          case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
          case 'eth_getCode': return ok('0x');
          case 'eth_sendRawTransaction': { const hash = keccak256(m.params[0]); sent.push(hash); return ok(hash); }
          case 'eth_call': {
            const data = String(m.params[0]?.data || '');
            if (coin && String(m.params[0].to).toLowerCase() === coin && /^0x(313ce567|70a08231)/.test(data)) return ok('0x' + word(data.startsWith('0x313ce567') ? 18 : 10n ** 21n));
            if (data.startsWith('0x313ce567')) return String(m.params[0].to).toLowerCase().startsWith('0x000000000000000000000000000000000000e0') ? ok('0x' + word(6)) : { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } };
            if (data.startsWith('0xdd62ed3e') || data.startsWith('0x70a08231')) return ok('0x' + word(0));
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
  await new Promise((r) => node.listen(0, '127.0.0.1', r));
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `http://127.0.0.1:${node.address().port}/`, ...env });
  if (policy) {
    const at = join(dir, `policy-${++runs}.json`);
    writeFileSync(at, JSON.stringify({ version: 1, ...policy }));
    e.AGENTWALLET_POLICY = at;
    e.AGENTWALLET_LEDGER = join(dir, `ledger-${runs}.jsonl`);
  }
  const child = spawn(process.execPath, [INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(line); pending.get(m.id)?.(m); pending.delete(m.id); } catch { /* not a message */ } }
  });
  const gone = new Promise((_, reject) => child.on('exit', () => reject(new Error(`the server stopped: ${stderr.slice(-400)}`))));
  gone.catch(() => {});
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); return Promise.race([p, gone]); };
  const out = [];
  try {
    await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    for (const [to, data, value = '0'] of calls) {
      const before = sent.length;
      const r = await ask('tools/call', { name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id: chain, value, data } });
      out.push({ sent: sent.length > before, text: String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)) });
    }
  } finally {
    child.kill();
    node.closeAllConnections?.();
    node.close();
  }
  return out;
}
const went = (r) => assert.equal(r.sent, true, r.text.slice(0, 500));
const refused = (r, why) => { assert.equal(r.sent, false, `it went out: ${r.text.slice(0, 300)}`); if (why) assert.match(r.text, why); };
const TOTAL = /brings what this batch moves or approves of 0x[0-9a-f]{40} to \d+ base units, above AGENTWALLET_MAX_TX_TOKEN/i;
const capped = { env: { AGENTWALLET_MAX_TX_TOKEN: '1' } };

try {
  console.log('\nA. Approvals and permits inside one batch\n');
  {
    const spenders = Array.from({ length: 100 }, (_, i) => '0x' + (0xabc000 + i).toString(16).padStart(40, '0'));
    const over = {
      '64 supplyWithPermit': [POOL, multi(...Array(64).fill(supply(CAP)))],
      '64 repayWithPermit': [POOL, multi(...Array(64).fill(repay(CAP)))],
      'two supplies at 0.6': [POOL, multi(supply(600000n), supply(600000n))],
      'selfPermit and swap in pairs': [POOL, router2(self(CAP), swap, self(CAP), swap)],
      '100 permits through Multicall3': [MULTICALL3, agg(...spenders.map((s) => [TOKEN, permit(s, CAP)]))],
      'one spender twice through Multicall3': [MULTICALL3, agg([TOKEN, permit(SPENDER, CAP)], [TOKEN, permit(SPENDER, CAP)])],
      'two permits in a Batch precompile call through Multicall3': [MULTICALL3, agg([BATCH, batch([[TOKEN, permit(SPENDER, CAP)], [TOKEN, permit(PAYEE, CAP)]])])],
      'a batch in the batch': [MULTICALL3, agg([TOKEN, permit(SPENDER, 600000n)], [MULTICALL3, agg([TOKEN, permit(PAYEE, 600000n)])])],
    };
    const within = {
      'one supply at the cap': [POOL, multi(supply(CAP))],
      'two supplies that make the cap': [POOL, multi(supply(500000n), supply(500000n))],
      'one selfPermit and its swap': [POOL, router2(self(CAP), swap)],
      'two tokens, each at the cap': [POOL, multi(self(CAP), self(CAP, '0x000000000000000000000000000000000000e002'))],
      'permits that make the cap': [MULTICALL3, agg([TOKEN, permit(SPENDER, 500000n)], [TOKEN, permit(PAYEE, 500000n)])],
      'permits another account signed': [MULTICALL3, agg([TOKEN, permit(SPENDER, CAP, PAYEE)], [TOKEN, permit(SPENDER, CAP, POOL)])],
      'approvals one at a time': [TOKEN, approve(CAP)],
      'and to another spender': [TOKEN, approve(CAP, PAYEE)],
    };
    const r = await run([...Object.values(over), ...Object.values(within)], { env: { ...capped.env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${TOKEN}=6` } }); // a permit of the wallet is priced at a token that is pinned (1.14.50)
    let i = 0;
    for (const name of Object.keys(over)) { const x = r[i++]; await check(`above the cap together, refused: ${name}`, () => refused(x, TOTAL)); }
    for (const name of Object.keys(within)) { const x = r[i++]; await check(`control, goes out: ${name}`, () => went(x)); }
  }

  console.log('\nB. A permit the cap cannot compare\n');
  {
    const open = { AGENTWALLET_MAX_TX_TOKEN: '1', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' };
    const allowed = ['selfPermitAllowed', 'selfPermitAllowedIfNecessary'];
    let r = await run([...allowed.map((n) => [POOL, selfAllowed(n)]), [POOL, multi(selfAllowed())], ...Object.values(V2).map((f) => [POOL, f(true)])], { env: open });
    await check('with a cap and unlimited approvals allowed, both selfPermitAllowed calls are refused, alone and in a multicall', () => { for (const x of r.slice(0, 3)) refused(x, /cannot price it/); });
    await check('and so is each V2 call with approveMax', () => { for (const x of r.slice(3)) refused(x, /cannot price it/); });
    r = await run([[POOL, daiPermit(true)], [POOL, multi(daiPermit(true))], [MULTICALL3, agg([POOL, daiPermit(true)])], [POOL, daiPermit(false)], [POOL, daiPermit(true, PAYEE)]], { env: open });
    await check('a DAI-style permit at a contract that is not a token is refused, alone and in a batch', () => { for (const x of r.slice(0, 3)) refused(x, /DAI-style permit/); });
    await check('control: one that takes an allowance away, or that another account signed, goes out', () => r.slice(3).forEach(went));
    const l2 = Object.values(L2);
    r = await run([...l2.map((s) => [POOL, packed(s, 5n)]), [POOL, multi(packed(l2[1], 5n))]], capped);
    await check('with a cap, the short Aave forms are refused, alone and in a multicall', () => r.forEach((x) => refused(x, /gives only by a number/)));
    r = await run([...l2.map((s) => [POOL, packed(s, U128)]), [POOL, multi(packed(l2[1], U128))], ...l2.map((s) => [POOL, packed(s, 5n)])]);
    await check('with no cap and no policy, a short Aave form for an unlimited amount is refused', () => { for (const x of r.slice(0, 3)) refused(x, /unlimited approval/); });
    await check('control: and one for an exact amount goes out', () => r.slice(3).forEach(went));
    r = await run([[POOL, V2.removeLiquidityWithPermit(true)], [POOL, selfAllowed()]], capped);
    await check('the refusal of approveMax under a cap says what works there, and names both settings', () => { for (const x of r) refused(x, /Approve the token for the exact amount and send the call without the permit\..*AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1 as well/); });
    r = await run([[POOL, V2.removeLiquidityWithPermit(true)]]);
    await check('control: without a cap it still says approveMax false', () => refused(r[0], /Send it with approveMax false/));
    r = await run([...Object.values(V2).map((f) => [POOL, f(false)]), [POOL, multi(V2.removeLiquidityWithPermit(false))], [POOL, removeLiquidity]], capped);
    await check('with a cap, each V2 call with a bounded permit is refused, alone and in a multicall', () => { for (const x of r.slice(0, 4)) refused(x, /pool token it does not name/); });
    await check('control: removeLiquidity without a permit goes out', () => went(r[4]));
    r = await run([[POOL, selfAllowed()], [POOL, V2.removeLiquidityWithPermit(false)]], { env: { ...open, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
    await check('control: the operator can let both through', () => r.forEach(went));
    r = await run([...Object.values(V2).map((f) => [POOL, f(false)])]);
    await check('control: with no cap and no policy the bounded V2 calls go out', () => r.forEach(went));

    const contracts = { allow: [POOL] };
    const v2 = [...Object.values(V2).map((f) => [POOL, f(false)]), [POOL, multi(V2.removeLiquidityWithPermit(false))], ...Object.values(L2).map((s) => [POOL, packed(s, 5n)])];
    for (const [name, policy] of [['a dollar budget', { budget: { daily: '5' }, contracts }], ['unpriced_spends "refuse"', { unpriced_spends: 'refuse', contracts }]]) {
      const p = await run([...v2, [POOL, removeLiquidity]], { policy });
      await check(`under ${name} the bounded V2 and short Aave calls are refused, and removeLiquidity goes out`, () => { for (const x of p.slice(0, 6)) refused(x, /carries a permit of .* no dollar limit can price/); went(p[6]); });
    }
    for (const [name, policy] of [['recipients.allow', { contracts, recipients: { allow: [OWN] } }], ['assets.allow', { contracts, assets: { allow: [`${CHAIN}:${PAYEE}`] } }]]) {
      const p = await run(Object.values(L2).map((s) => [POOL, packed(s, 5n)]), { policy });
      await check(`the short Aave forms are held to ${name} as an approval to the pool is`, () => p.forEach((x) => refused(x, name === 'assets.allow' ? /assets\.allow/ : /recipients\.allow/)));
    }
    const named = await run([[POOL, supply(MAX)]], { policy: { budget: { daily: '5' }, contracts } });
    await check('a permit call that names its token still says to name the exact amount', () => refused(named[0], /Name the exact amount instead/));
    for (const [name, policy] of [['a budget that allows unpriced spends', { budget: { daily: '5' }, unpriced_spends: 'allow', contracts }], ['a policy with no dollar limit', { contracts }]]) {
      const p = await run(v2, { policy });
      await check(`control: under ${name} they go out`, () => p.forEach(went));
    }
  }

  console.log('\nC. The Batch precompile\n');
  {
    const operator = enc('setApprovalForAll(address,bool)', SPENDER, true);
    const names = ['batchAll', 'batchSome', 'batchSomeUntilFailure'];
    const nested = (inner) => batch([[BATCH, inner]]);
    // Two targets whose calldata is one and the same piece of the list.
    const blob = '12345678' + '00'.repeat(500);
    const shared = '0x96e292b8' + [0x80, 0xe0, 0x100, 0x3a0].map(word).join('') + word(2) + word(POOL) + word(POOL) + word(0) + word(2) + word(0x40) + word(0x40) + word(504) + blob.padEnd(16 * 64, '0') + word(0);
    const bad = [
      ...names.map((n) => [`an unlimited approval in ${n}`, batch([[PAYEE, '0x'], [TOKEN, approve(MAX)]], n)]),
      ['an operator grant', batch([[TOKEN, operator]])],
      ['an unlimited permit in a router call', batch([[POOL, self(MAX)]])],
      ['an unlimited approval in a multicall in the batch', batch([[TOKEN, multi(approve(MAX))]])],
      ['an unlimited approval in a batch in the batch', nested(batch([[TOKEN, approve(MAX)]]))],
      ['calldata that does not decode', batch([[TOKEN, approve(MAX)]]).slice(0, 10 + 64 * 5)],
      ['a call to the wallet itself', batch([[OWN, '0x12345678']])],
      ['more calls than are read', batch(Array(513).fill([POOL, '0x12345678']))],
      ['calls that share their bytes', shared],
    ];
    const WHY = { 'calldata that does not decode': /could not be decoded/, 'a call to the wallet itself': /wallet's own address/, 'more calls than are read': /513 calls, more than the 512/, 'calls that share their bytes': /could not be decoded/ };
    const good = [
      ['bounded approvals and a transfer', batch([[TOKEN, approve(CAP)], [TOKEN, enc('transfer(address,uint256)', PAYEE, CAP)], [PAYEE, '0x', 5n]])],
      ['a hundred calls', batch(Array(100).fill([POOL, '0x12345678']))],
      ['a list with no calldata', enc('batchAll(address[],uint256[],bytes[],uint64[])', [PAYEE], [5n], [], [])],
      ['an approval that Multicall3 makes for itself', batch([[MULTICALL3, agg([TOKEN, approve(MAX)])]])],
    ];
    let r = await run([...bad, ...good].map(([, d]) => [BATCH, d]), { chain: PEAQ });
    let i = 0;
    for (const [name] of bad) { const x = r[i++]; await check(`with no cap and no policy, refused: ${name}`, () => refused(x, WHY[name] ?? /unlimited|operator|every token/i)); }
    for (const [name] of good) { const x = r[i++]; await check(`control, goes out: ${name}`, () => went(x)); }
    r = await run([[POOL, bad[0][1]]], { chain: PEAQ });
    await check('control: the same calldata at an ordinary contract goes out', () => went(r[0]));
    r = await run([[BATCH, bad[0][1]]], { chain: PEAQ, env: { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' } });
    await check('control: with unlimited approvals allowed it goes out', () => went(r[0]));

    r = await run([batch([[TOKEN, transfer(2n * CAP)]]), batch([[TOKEN, transfer(CAP)], [TOKEN, approve(CAP)]]), batch([[TOKEN, transfer(CAP)], [POOL, '0x12345678']]),
      batch([[TOKEN, approve(CAP, POOL)], [POOL, multi(swap)]]), nested(batch([[TOKEN, transfer(2n * CAP)]])), batch([[TOKEN, transfer(CAP)], [POOL, multi(self(CAP))]])].map((d) => [BATCH, d]), { chain: PEAQ, env: { AGENTWALLET_MAX_TX_TOKEN: '1', AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
    await check('with a cap and unknown token calls allowed, what the batch moves of a token is held to the cap', () => { refused(r[0], /exceeds AGENTWALLET_MAX_TX_TOKEN/); refused(r[1], TOTAL); });
    await check('control: a batch inside the cap goes out, also with a router multicall in it', () => { went(r[2]); went(r[3]); });
    await check('a batch in the batch is refused, and a multicall in it counts with the rest', () => { refused(r[4], /wraps another one/); refused(r[5], TOTAL); });

    const policy = { contracts: { allow: [BATCH, POOL] } };
    r = await run([batch([[TOKEN, approve(MAX)]]), batch([[TOKEN, approve(5n)]]), batch([[PAYEE, '0x', 5n]]), nested(batch([[TOKEN, approve(5n)]])), batch([[POOL, '0x12345678']])].map((d) => [BATCH, d]), { chain: PEAQ, policy });
    await check('under a policy that lists it, an approval in the batch is refused, unlimited or not', () => { refused(r[0], /wraps approve/); refused(r[1], /wraps approve/); });
    await check('and so are a payment of the coin and a batch in the batch', () => { refused(r[2], /pays 5 wei/); refused(r[3], /wraps a Batch precompile call/); });
    await check('control: a call the policy does not price goes out', () => went(r[4]));
    r = await run([batch([[POOL, '0x12345678'], [PAYEE, '0x12345678']]), batch([[POOL, enc('withdraw(uint256)', 5n)], [POOL, enc('deposit()')]])].map((d) => [BATCH, d]), { chain: PEAQ, policy });
    await check('a contract that is not in contracts.allow cannot be called through the batch', () => refused(r[0], /does not list the contract in contracts\.allow/));
    const COIN = '0x0000000000000000000000000000000000000802';
    const burn = enc('burn(uint256)', 10n ** 18n);
    const budget = { contracts: { allow: [BATCH, COIN, POOL] }, native_budget: { 424242: { daily: '0.1' } } };
    const b = await run([[COIN, burn], [BATCH, batch([[COIN, burn]])], [BATCH, batch([[POOL, '0x12345678']])]], { chain: 424242, policy: budget, coin: COIN });
    await check('under a coin budget, a burn at the contract of the coin is refused alone and in the batch', () => { for (const x of b.slice(0, 2)) refused(x, /appears to be the coin of chain 424242/); went(b[2]); });
    await check('control: withdraw and deposit at a listed contract that is not the wrapped coin go out', () => went(r[1]));
    r = await run([[BATCH, batch([[PAYEE, '0x']])], [BATCH, batch([[SPENDER, '0x']])]], { chain: PEAQ, policy: { ...policy, recipients: { allow: [SPENDER] } } });
    await check('an entry with no data is held to recipients.allow as a plain send is', () => { refused(r[0], /recipients\.allow/); went(r[1]); });
    r = await run([[BATCH, batch([[POOL, '0x12345678' + word(PAYEE)]])]], { chain: PEAQ, policy: { ...policy, recipients: { deny: [PAYEE] } } });
    await check('an address on recipients.deny inside the batch is refused', () => refused(r[0], /recipients\.deny|denies/));
  }

  console.log('\nD. Long listings in the x402 index\n');
  {
    const listing = (n, end = '') => ({ resource: 'https://api.example/'.padEnd(n - end.length, 'a') + end, accepts: [] });
    await check('a URL of 500 characters is shown whole, and a longer one is left out', () => {
      const at = listing(500, '?tier=free');
      assert.equal(summarize(at).resource, at.resource);
      assert.equal(summarize(listing(501, '?tier=free')), null);
    });
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
