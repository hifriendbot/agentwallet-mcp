/**
 * 1.14.49 regression tests: AGENTWALLET_MAX_TX_NATIVE and the coin of a chain
 * moved through its token contract.
 *
 * A. What an aggregator other than Multicall3 wraps counts as the wallet's own
 *    calls, a plain transfer, approval or burn too.
 * B. The calls that carry a permit and give no plain amount: the short forms
 *    of the Aave L2 pools and the DAI-style permits.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway.
 *
 * Run: node test/audit-11449-native.test.mjs
 * (AGW_TEST_INDEX names another build/index.js to run it against.)
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, encodePacked, keccak256, parseAbiItem } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const INDEX = process.env.AGW_TEST_INDEX || fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11449-native-'));
const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const CELO = 42220;
const MOONBEAM = 1284;
const ARC = 5042;
const ADDED = 424242; // in no table: the contract of its coin is asked
const COINS = {
  [CELO]: { at: '0x471EcE3750Da237f93B8E339c536989b8978a438', decimals: 18 },
  [MOONBEAM]: { at: '0x0000000000000000000000000000000000000802', decimals: 18 },
  [ARC]: { at: '0x3600000000000000000000000000000000000000', decimals: 6 },
  [ADDED]: { at: '0x00000000000000000000000000000000000c0142', decimals: 18 },
};
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const OTHER_AGG = '0x1111111111111111111111111111111111111111';
const POOL = '0x3333333333333333333333333333333333333333'; // no token: it declines decimals()
const PAYEE = '0x5555555555555555555555555555555555555555';
const SPENDER = '0x7777777777777777777777777777777777777777';
const TOKEN = '0x000000000000000000000000000000000000e001'; // 6 decimals
const SIG = [27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];
const FAR = 9999999999n;
const ONE = 10n ** 18n;
const HALF = ONE / 2n;

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const transfer = (n, to = PAYEE) => enc('transfer(address,uint256)', to, n);
const transferFrom = (from, n) => enc('transferFrom(address,address,uint256)', from, PAYEE, n);
const approve = (n) => enc('approve(address,uint256)', SPENDER, n);
const increase = (n, who = SPENDER) => enc('increaseAllowance(address,uint256)', who, n);
const legacyIncrease = (n) => enc('increaseApproval(address,uint256)', SPENDER, n);
const burn = (n) => enc('burn(uint256)', n);
const permit = (n, owner = OWN) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', owner, SPENDER, n, FAR, ...SIG);
const daiPermit = (allowed, holder = OWN) => enc('permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)', holder, SPENDER, 0n, FAR, allowed, ...SIG);
const collect = (n) => enc('receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)', OWN, OTHER_AGG, n, 0n, FAR, SIG[1], ...SIG);
const selfAllowed = (token, name = 'selfPermitAllowed') => enc(`${name}(address,uint256,uint256,uint8,bytes32,bytes32)`, token, 0n, FAR, ...SIG);
const supplyLong = (token, n) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', token, n, OWN, 0, FAR, ...SIG);
const packed = (selector, n, id = 3n) => '0x' + selector + word((n << 16n) | id) + word(1) + word(2);
const L2 = { supplyWithPermit: '680dd47c', repayWithPermit: '94b576de' };
const U128 = (1n << 128n) - 1n;
const multi = (...c) => enc('multicall(bytes[])', c);
const agg3 = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const agg3Value = (...c) => enc('aggregate3Value((address,bool,uint256,bytes)[])', c.map(([to, data, value = 0n]) => [to, false, value, data]));
const multiSend = (...c) => enc('multiSend(bytes)', '0x' + c.map(([to, data, value = 0n]) => encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, to, value, BigInt((data.length - 2) / 2), data]).slice(2)).join(''));
const batchAll = (...c) => enc('batchAll(address[],uint256[],bytes[],uint64[])', c.map((x) => x[0]), c.map(() => 0n), c.map((x) => x[1]), []);
const SHAPES = {
  aggregate: (...c) => enc('aggregate((address,bytes)[])', c),
  blockAndAggregate: (...c) => enc('blockAndAggregate((address,bytes)[])', c),
  tryAggregate: (...c) => enc('tryAggregate(bool,(address,bytes)[])', false, c),
  tryBlockAndAggregate: (...c) => enc('tryBlockAndAggregate(bool,(address,bytes)[])', false, c),
  aggregate3: agg3,
  aggregate3Value: agg3Value,
  multiSend,
};

let runs = 0;
/** One server and one node per run; the calls go one after another. */
async function run(chain, calls, { env = { AGENTWALLET_MAX_TX_NATIVE: '1' }, policy } = {}) {
  const sent = [];
  const coin = COINS[chain] ?? { at: POOL, decimals: 18 };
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
            const to = String(m.params[0]?.to || '').toLowerCase();
            const isCoin = to === coin.at.toLowerCase();
            if (data.startsWith('0x313ce567')) return isCoin ? ok('0x' + word(coin.decimals)) : to === TOKEN ? ok('0x' + word(6)) : { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } };
            if (data.startsWith('0x70a08231')) return ok('0x' + word(isCoin ? 10n ** BigInt(3 + coin.decimals) : 0));
            if (data.startsWith('0xdd62ed3e')) return ok('0x' + word(0));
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
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_API_URL: 'http://127.0.0.1:9', [`AGENTWALLET_RPC_${chain}`]: `http://127.0.0.1:${node.address().port}/`, ...env });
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
    for (const [to, data, value = 0n, tool = 'send_transaction'] of calls) {
      const before = sent.length;
      const started = Date.now();
      const r = await ask('tools/call', { name: tool, arguments: { wallet_id: 0, to, chain_id: chain, value: String(value), data } });
      out.push({ sent: sent.length > before, ms: Date.now() - started, text: String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)) });
    }
  } finally {
    child.kill();
    node.closeAllConnections?.();
    node.close();
  }
  return out;
}
const went = (r) => assert.equal(r.sent, true, r.text.slice(0, 500));
const refused = (r, why) => { assert.equal(r.sent, false, `it went out: ${r.text.slice(0, 300)}`); assert.match(r.text, why); };
const OVER = /through the coin's token contract.*exceeds AGENTWALLET_MAX_TX_NATIVE \(1\)/;
/** A map of name to call, run in one server; `each` judges every answer. */
const all = async (chain, calls, each, options) => {
  const r = await run(chain, Object.values(calls), options);
  let i = 0;
  for (const name of Object.keys(calls)) { const x = r[i++]; await check(name, () => each(x)); }
};

try {
  console.log('\nA. What another aggregator wraps\n');
  for (const [chain, label] of [[CELO, 'Celo'], [MOONBEAM, 'Moonbeam'], [ADDED, 'an added chain']]) {
    const C = COINS[chain].at;
    await all(chain, {
      ...Object.fromEntries(Object.entries(SHAPES).map(([n, f]) => [`${label}: a transfer of the coin above the cap is refused in ${n}`, [OTHER_AGG, f([C, transfer(1000n * ONE)])]])),
      [`${label}: so is a burn in multiSend`]: [OTHER_AGG, multiSend([C, burn(1000n * ONE)])],
      [`${label}: so is an approval`]: [OTHER_AGG, agg3([C, approve(2n * ONE)])],
      [`${label}: so is an increase of an allowance`]: [OTHER_AGG, agg3([C, increase(2n * ONE)])],
      [`${label}: so is a transferFrom out of the wallet`]: [OTHER_AGG, agg3([C, transferFrom(OWN, 2n * ONE)])],
      [`${label}: so are two transfers that pass the cap together`]: [OTHER_AGG, agg3([C, transfer(HALF)], [C, transfer(HALF + 1n)])],
      [`${label}: so is a transfer that passes it with the value of the transaction`]: [OTHER_AGG, agg3([C, transfer(HALF)]), HALF + 1n],
      [`${label}: so is a transfer with a signed permit beside it`]: [OTHER_AGG, agg3([C, permit(HALF)], [C, transfer(HALF + 1n)])],
      [`${label}: so is a transfer in a multicall at the contract of the coin`]: [OTHER_AGG, agg3([C, multi(transfer(2n * ONE))])],
      [`${label}: so is a transfer in an aggregator inside the aggregator`]: [OTHER_AGG, agg3([OTHER_AGG, agg3([C, transfer(2n * ONE)])])],
      [`${label}: so is a permit call that names the coin`]: [OTHER_AGG, agg3([POOL, supplyLong(C, 2n * ONE)])],
    }, (x) => refused(x, OVER));
    await all(chain, {
      [`${label}: control: a transfer at the cap goes out`]: [OTHER_AGG, agg3([C, transfer(ONE)])],
      [`${label}: control: two that make the cap go out`]: [OTHER_AGG, multiSend([C, transfer(HALF)], [C, transfer(HALF)])],
      [`${label}: control: another token is not counted`]: [OTHER_AGG, agg3([TOKEN, transfer(1000n * ONE)])],
      [`${label}: control: a transferFrom out of another account is not counted`]: [OTHER_AGG, agg3([C, transferFrom(PAYEE, 5n * ONE)])],
      [`${label}: control: a permit another account signed is not counted`]: [OTHER_AGG, agg3([C, permit(5n * ONE, PAYEE)])],
      [`${label}: control: reads and claims go out, 500 of them`]: [OTHER_AGG, agg3(...Array(500).fill([POOL, '0x12345678']))],
      [`${label}: control: reads of the coin go out`]: [OTHER_AGG, SHAPES.tryAggregate([C, enc('balanceOf(address)', OWN)])],
      [`${label}: control: value the aggregator passes on is counted once`]: [OTHER_AGG, agg3Value([PAYEE, '0x', HALF], [SPENDER, '0x', HALF]), ONE],
      [`${label}: control: what Multicall3 does for itself goes out`]: [MULTICALL3, agg3([C, transfer(1000n * ONE)], [C, approve(1000n * ONE)])],
      [`${label}: control: so does another aggregator that Multicall3 calls`]: [MULTICALL3, agg3([OTHER_AGG, agg3([C, transfer(1000n * ONE)])])],
      [`${label}: control: so does Multicall3 called by another aggregator`]: [OTHER_AGG, agg3([MULTICALL3, agg3([C, transfer(1000n * ONE)])])],
    }, went);
  }
  {
    const C = COINS[CELO].at;
    const nested = (n) => (n ? agg3([OTHER_AGG, nested(n - 1)]) : agg3([POOL, '0x12345678']));
    let r = await run(CELO, [
      [OTHER_AGG, agg3([C, transfer(2n * ONE)]), 0n, 'simulate_transaction'], [OTHER_AGG, agg3([C, transfer(HALF)]), 0n, 'simulate_transaction'],
      [OTHER_AGG, agg3([C, transfer(2n * ONE)])], [C, transfer(2n * ONE)],
      [OTHER_AGG, agg3([PAYEE, '0x']), 2n * ONE], [OTHER_AGG, agg3([C, collect(2n * ONE)])],
      [OTHER_AGG, nested(1)], [OTHER_AGG, nested(2)], [OTHER_AGG, agg3(...Array(513).fill([POOL, '0x12345678']))], [OTHER_AGG, agg3([C, '0x'], [C, '0xa9059cbb'])],
      [OTHER_AGG, agg3(...Array(200).fill([OTHER_AGG, agg3(...Array(8).fill([C, transfer(1n)]))]))],
    ]);
    await check('the dry run gives the same answer', () => { assert.match(r[0].text, /"ok": ?false/); assert.match(r[0].text, /AGENTWALLET_MAX_TX_NATIVE/); assert.match(r[1].text, /"token_cap": ?"ok"/); });
    await check('the refusal says why the wrapped calls count, and only there', () => { refused(r[2], /may act for its caller, so every call it wraps is counted as the wallet's own/); refused(r[3], OVER); assert.doesNotMatch(r[3].text, /aggregator/); });
    await check('control: a value above the cap is refused as before', () => refused(r[4], /transaction value exceeds AGENTWALLET_MAX_TX_NATIVE/));
    await check('control: a signed transfer that pays the aggregator is counted as before', () => refused(r[5], OVER));
    await check('control: an aggregator inside the aggregator is read, and one level more is refused, as are more than 512 calls', () => { went(r[6]); refused(r[7], /wraps another/); refused(r[8], /wraps 513 calls, more than the 512/); });
    await check('a transfer with its words cut off is refused', () => refused(r[9], /truncated/));
    await check('control: a call that wraps 1600 small transfers is read within seconds', () => { went(r[10]); assert.ok(r[10].ms < 15000, `${r[10].ms} ms`); });

    r = await run(CELO, [[OTHER_AGG, agg3([C, transfer(1000n * ONE)])]], { env: {} });
    await check('control: with no cap set nothing changes', () => went(r[0]));
    r = await run(CELO, [[C, increase(ONE)], [C, increase(ONE)], [C, multi(increase(HALF), legacyIncrease(HALF + 1n))], [C, increase(ONE + 1n)]]);
    await check('control: an increase of an allowance counts at the amount it adds, and the increases of one transaction together', () => { went(r[0]); went(r[1]); refused(r[2], OVER); refused(r[3], OVER); });

    const batch = '0x0000000000000000000000000000000000000808';
    const G = COINS[ADDED].at;
    r = await run(ADDED, [[OTHER_AGG, agg3([batch, batchAll([G, transfer(2n * ONE)])])], [OTHER_AGG, agg3([batch, batchAll([G, transfer(HALF)])])]]);
    await check('a Batch precompile call inside another aggregator is read too, and one inside the cap goes out', () => { refused(r[0], OVER); went(r[1]); });
    r = await run(ARC, [[OTHER_AGG, agg3([COINS[ARC].at, transfer(1_000_001n)])], [OTHER_AGG, agg3([COINS[ARC].at, transfer(1_000_000n)])]]);
    await check('a coin that shows 6 decimals is read at 6 there', () => { refused(r[0], OVER); went(r[1]); });
  }

  console.log('\nB. Calls that carry a permit and give no plain amount\n');
  {
    const open = { AGENTWALLET_MAX_TX_NATIVE: '1', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' };
    const C = COINS[CELO].at;
    for (const [name, selector] of Object.entries(L2)) {
      await all(CELO, {
        [`the short ${name} above the cap is refused`]: [POOL, packed(selector, 1000n * ONE)],
        [`the short ${name} is refused in a multicall`]: [POOL, multi(packed(selector, 1000n * ONE))],
        [`the short ${name} is refused in another aggregator`]: [OTHER_AGG, agg3([POOL, packed(selector, 1000n * ONE)])],
        [`two short ${name} calls above the cap together are refused`]: [POOL, multi(packed(selector, HALF), packed(selector, HALF + 1n))],
      }, (x) => { refused(x, OVER); assert.match(x.text, /use the long form of the call, which names it/); });
      await all(CELO, {
        [`control: the short ${name} at the cap goes out`]: [POOL, packed(selector, ONE, 0xffffn)],
        [`control: the short ${name} that Multicall3 makes for itself goes out`]: [MULTICALL3, agg3([POOL, packed(selector, 1000n * ONE)])],
      }, went);
      const r = await run(ARC, [[POOL, packed(selector, 1_000_001n)], [POOL, packed(selector, 1_000_000n)]]);
      await check(`the short ${name} is read at the 6 decimals of a coin that shows 6`, () => { refused(r[0], OVER); went(r[1]); });
      const u = await run(CELO, [[POOL, packed(selector, U128)], [POOL, packed(selector, ONE).slice(0, 10 + 40)]], { env: open });
      await check(`with unlimited approvals allowed, the short ${name} for an unlimited amount is still held to the cap, and a short word is refused`, () => { refused(u[0], OVER); refused(u[1], /truncated/); });
    }
    await all(CELO, {
      'control: the long form for another token goes out, whatever the amount': [POOL, supplyLong(TOKEN, 1000n * ONE)],
      'control: the calls with no permit go out: approve an exact amount': [C, approve(ONE)],
      'control: the calls with no permit go out: the short supply': [POOL, '0xf7a73840' + word((1000n * ONE) << 16n)],
      'control: a V2 removeLiquidityWithPermit goes out': [POOL, enc('removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', TOKEN, C, 1000n * ONE, 0n, 0n, OWN, FAR, false, ...SIG)],
    }, went);
    let r = await run(CELO, [
      [POOL, selfAllowed(C)], [POOL, selfAllowed(C, 'selfPermitAllowedIfNecessary')], [POOL, multi(selfAllowed(C))], [POOL, daiPermit(true)], [C, daiPermit(true)], [MULTICALL3, agg3([C, daiPermit(true)])],
      [POOL, selfAllowed(TOKEN)], [TOKEN, daiPermit(true)], [POOL, daiPermit(false)], [POOL, daiPermit(true, PAYEE)],
    ], { env: { ...open, AGENTWALLET_TOKEN_DECIMALS: `${CELO}:${TOKEN}=6` } }); // a permit at another token needs its decimals pinned (1.14.50)
    await check('with unlimited approvals allowed, selfPermitAllowed that names the coin is held to the cap', () => r.slice(0, 3).forEach((x) => refused(x, OVER)));
    await check('and so is a DAI-style permit at the coin or at a contract that is no token, alone and in Multicall3', () => r.slice(3, 6).forEach((x) => refused(x, OVER)));
    await check('control: for another token, taking the allowance away, or signed by another account, they go out', () => r.slice(6).forEach(went));
    r = await run(CELO, [[C, approve((1n << 256n) - 1n)]], { env: open });
    await check('control: a plain unlimited approval of the coin is refused the same way there', () => refused(r[0], OVER));
    r = await run(ADDED, [[POOL, packed(L2.supplyWithPermit, 1000n * ONE)], [POOL, selfAllowed(COINS[ADDED].at)]], { env: open });
    await check('on an added chain a call that names the coin counts, and one that gives a number does not', () => { went(r[0]); refused(r[1], OVER); });
    r = await run(8453, [[OTHER_AGG, agg3([C, transfer(1000n * ONE)])], [POOL, packed(L2.supplyWithPermit, 1000n * ONE)]]).catch((e) => e);
    await check('control: on a chain whose coin has no token contract neither is counted', () => { assert.ok(Array.isArray(r), String(r)); r.forEach(went); });
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
