/**
 * 1.14.49 regression tests of AGENTWALLET_MAX_TX_TOKEN.
 *
 * A. What an aggregator other than Multicall3 wraps, and what a memo call
 *    wraps, is held to the cap as the wallet's own calls.
 * B. transferFrom and approve at a contract with no usable decimals() answer
 *    are refused, and transfer at one that declines it.
 * C. A permit sent to a token outside the registry is priced at its decimals
 *    (since 1.14.50 once the operator has pinned them).
 *
 * Every mock is on 127.0.0.1; the key is a throwaway.
 *
 * Run: node test/audit-11449-token.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, encodePacked, keccak256, parseAbiItem, size } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11449-token-'));
const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const CHAIN = 59144; // no L1 fee oracle, no coin contract
const BASE = 8453;
const WETH = '0x4200000000000000000000000000000000000006'; // the wrapped coin of Base
const ARC = 5042;
const ARC_USDC = '0x3600000000000000000000000000000000000000';
const MULTICALL3_FROM = '0x522fAf9A91c41c443c66765030741e4AaCe147D0';
const ARC_MEMO = '0x5294E9927c3306DcBaDb03fe70b92e01cCede505';
const PEAQ = 3338;
const BATCH = '0x0000000000000000000000000000000000000805';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const OTHER = '0x1111111111111111111111111111111111111111'; // an aggregator that is not Multicall3
const TOKEN = '0x000000000000000000000000000000000000e001'; // 6 decimals, as is every address that begins like it
const TOKEN2 = '0x000000000000000000000000000000000000e002';
const POOL = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const SPENDER = '0x7777777777777777777777777777777777777777';
const SIG = [27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];
const B32 = '0x' + '00'.repeat(32);
const FAR = 9999999999n;
const CAP = 1000000n; // 1 token at 6 decimals

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const multi = (...c) => enc('multicall(bytes[])', c);
const agg = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const tryAgg = (...c) => enc('tryAggregate(bool,(address,bytes)[])', false, c.map(([to, data]) => [to, data]));
const aggValue = (...c) => enc('aggregate3Value((address,bool,uint256,bytes)[])', c.map(([to, data, v = 0n]) => [to, false, v, data]));
const multiSend = (...c) => enc('multiSend(bytes)', '0x' + c.map(([to, data, v = 0n]) => encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, to, v, BigInt(size(data)), data]).slice(2)).join(''));
const memo = (to, data) => enc('memo(address,bytes,bytes32,bytes)', to, data, B32, '0x1234');
const batch = (...c) => enc('batchAll(address[],uint256[],bytes[],uint64[])', c.map((x) => x[0]), c.map(() => 0n), c.map((x) => x[1]), []);
const transfer = (n) => enc('transfer(address,uint256)', PAYEE, n);
const transferFrom = (n) => enc('transferFrom(address,address,uint256)', OWN, PAYEE, n);
const approve = (n) => enc('approve(address,uint256)', SPENDER, n);
const increase = (n) => enc('increaseAllowance(address,uint256)', SPENDER, n);
const permit = (n) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', OWN, SPENDER, n, FAR, ...SIG);
const withdraw = (n) => enc('withdraw(address,uint256,address)', TOKEN, n, PAYEE);
const selfPermit = (n) => enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', TOKEN, n, FAR, ...SIG);
const nft = enc('safeTransferFrom(address,address,uint256)', OWN, PAYEE, 42n);
const other = '0x12345678';
const deposit = '0xd0e30db0';

const REVERT = { error: { code: 3, message: 'execution reverted', data: '0x' } };
/** What decimals() answers at some addresses. The rest: 6 at 0x0...e0xx, a revert elsewhere. */
const at = (n) => `0x00000000000000000000000000000000000000d${n}`;
const SAYS = {
  [at(1)]: { result: '0x' + word(77) },
  [at(2)]: { result: '0x' + word(24) },
  [at(3)]: { result: '0x1234' },
  [at(4)]: { error: { code: -32005, message: 'limit exceeded' } },
  [at(5)]: { error: { code: -32000, message: 'invalid opcode: INVALID' } },
  [at(6)]: { result: '0x' + word(0) },
  [at(7)]: { result: '0x' + word(18) },
};

let runs = 0;
let asked = [];
/** One server and one node per run; the calls go one after another. */
async function run(calls, { env = {}, chain = CHAIN, policy, tool = 'send_transaction' } = {}) {
  const sent = [];
  asked = [];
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
            const to = String(m.params[0].to).toLowerCase();
            if (data.startsWith('0x313ce567')) { asked.push(to); return { jsonrpc: '2.0', id: m.id, ...(SAYS[to] ?? (to.startsWith('0x000000000000000000000000000000000000e0') ? { result: '0x' + word(6) } : REVERT)) }; }
            if (data.startsWith('0xdd62ed3e') || data.startsWith('0x70a08231')) return ok('0x' + word(0));
            return ok(chain === BASE ? '0x' + word(0) : '0x'); // the L1 fee oracle of Base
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
    const file = join(dir, `policy-${++runs}.json`);
    writeFileSync(file, JSON.stringify({ version: 1, ...policy }));
    e.AGENTWALLET_POLICY = file;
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
    for (const [to, data, value = 0n] of calls) {
      const before = sent.length;
      const r = await ask('tools/call', { name: tool, arguments: { wallet_id: 0, to, chain_id: chain, value: String(value), data } });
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
const OVER = /exceeds AGENTWALLET_MAX_TX_TOKEN/;
const TOTAL = /brings what this batch moves or approves of 0x[0-9a-f]{40} to \d+ base units, above AGENTWALLET_MAX_TX_TOKEN/i;
const AS_WALLET = /wrapped for 0x[0-9a-f]{40}, which may run it as the wallet/i;
const capped = { env: { AGENTWALLET_MAX_TX_TOKEN: '1' } };
/** Runs both lists in one server: those of `bad` have to be refused for their reasons, those of `good` go out. */
async function judge(bad, good, options = capped) {
  const r = await run([...Object.values(bad).map((b) => b[0]), ...Object.values(good)], options);
  let i = 0;
  for (const [name, [, ...why]] of Object.entries(bad)) { const x = r[i++]; await check(`refused: ${name}`, () => { refused(x); for (const w of why) assert.match(x.text, w); }); }
  for (const name of Object.keys(good)) { const x = r[i++]; await check(`control, goes out: ${name}`, () => went(x)); }
}

try {
  console.log('\nA. Aggregators that may run their list as the wallet\n');
  const two = 2n * CAP;
  {
    await judge({
      'a transfer in aggregate3': [[OTHER, agg([TOKEN, transfer(two)])], OVER, AS_WALLET],
      'a transfer in tryAggregate': [[OTHER, tryAgg([TOKEN, transfer(two)])], OVER, AS_WALLET],
      'a transfer in multiSend': [[OTHER, multiSend([TOKEN, transfer(two)])], OVER, AS_WALLET],
      'an approve': [[OTHER, agg([TOKEN, approve(two)])], OVER, AS_WALLET],
      'an increaseAllowance': [[OTHER, agg([TOKEN, increase(two)])], OVER, AS_WALLET],
      'an Aave withdrawal': [[OTHER, agg([POOL, withdraw(two)])], OVER, AS_WALLET],
      'a selfPermit': [[OTHER, agg([POOL, selfPermit(two)])], OVER, AS_WALLET],
      'an NFT transfer': [[OTHER, agg([POOL, nft])], /NFT approval or transfer/, AS_WALLET],
      'a call to a token that the cap cannot price': [[OTHER, agg([TOKEN, other])], /can price/, AS_WALLET],
      'two transfers of 0.6 each': [[OTHER, agg([TOKEN, transfer(600000n)], [TOKEN, transfer(600000n)])], TOTAL],
      'a transfer in an aggregator inside another': [[OTHER, agg([OTHER, agg([TOKEN, transfer(two)])])], OVER],
      'a transfer in a multicall inside one': [[OTHER, agg([TOKEN, multi(transfer(two))])], OVER],
      'a transfer in an aggregate call inside a multicall': [[OTHER, multi(agg([TOKEN, transfer(two)]))], OVER],
      'a transfer in a memo call': [[OTHER, memo(TOKEN, transfer(two))], OVER, AS_WALLET],
      'a memo call that does not decode': [[OTHER, memo(TOKEN, transfer(two)).slice(0, 10 + 64 * 3)], /could not be decoded/],
      'three aggregators deep': [[OTHER, agg([OTHER, agg([OTHER, agg([TOKEN, transfer(1n)])])])], /wraps a (batch|multicall) that wraps another/],
      'a Batch precompile call': [[OTHER, agg([BATCH, batch([TOKEN, transfer(1n)])])], /does not read a Batch precompile call/],
    }, {
      'a transfer at the cap': [OTHER, agg([TOKEN, transfer(CAP)])],
      'the same in multiSend': [OTHER, multiSend([TOKEN, transfer(CAP)])],
      'the same with a memo': [OTHER, memo(TOKEN, transfer(CAP))],
      'two tokens, each at the cap': [OTHER, agg([TOKEN, transfer(CAP)], [TOKEN2, transfer(CAP)])],
      'two transfers that make the cap': [OTHER, agg([TOKEN, transfer(500000n)], [TOKEN, transfer(500000n)])],
      'an approve at the cap and the call that uses it': [OTHER, agg([TOKEN, approve(CAP)], [POOL, other])],
      'an increaseAllowance at the cap': [OTHER, agg([TOKEN2, increase(CAP)])],
      'a payment of the coin, with no data': [OTHER, aggValue([PAYEE, '0x', 5n]), 5n],
      'calls to other contracts': [OTHER, agg([POOL, other], [SPENDER, other])],
      'a transfer through Multicall3, which calls as itself': [MULTICALL3, agg([TOKEN, transfer(two)])],
      'an approve and an unpriced call through Multicall3': [MULTICALL3, agg([TOKEN, approve(two)], [TOKEN, other])],
      'Multicall3 inside another aggregator': [OTHER, agg([MULTICALL3, agg([TOKEN, transfer(two)])])],
      'an aggregator inside Multicall3': [MULTICALL3, agg([OTHER, agg([TOKEN, transfer(two)])])],
    });

    let r = await run([[OTHER, agg(...Array(300).fill([POOL, other]))]], capped);
    await check('a batch of 300 calls to one contract goes out, and the contract is asked for decimals() once', () => { went(r[0]); assert.equal(asked.filter((a) => a === POOL).length, 1); });
    r = await run([[OTHER, agg([TOKEN, transfer(two)])], [OTHER, agg([TOKEN, transfer(CAP)])]], { ...capped, tool: 'simulate_transaction' });
    await check('simulate_transaction reports the same', () => { assert.match(r[0].text, OVER); assert.doesNotMatch(r[1].text, /Blocked/); });
    r = await run([[OTHER, agg([TOKEN, transfer(two)])], [OTHER, agg([TOKEN, other], [POOL, nft])]], { env: { ...capped.env, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
    await check('with unknown token calls allowed, what can be priced is held to the cap', () => refused(r[0], OVER));
    await check('control: and the rest goes out', () => went(r[1]));
    r = await run([[OTHER, agg([TOKEN, transfer(two)])], [OTHER, memo(TOKEN, transfer(two))]]);
    await check('control: with no cap both go out', () => r.forEach(went));
    const ether = 10n ** 18n;
    await judge({ 'a wrap of 5 of the coin': [[OTHER, aggValue([WETH, deposit, 5n * ether]), 5n * ether], OVER, AS_WALLET] },
      { 'a wrap of 1 of the coin': [OTHER, aggValue([WETH, deposit, ether]), ether] }, { ...capped, chain: BASE });
  }

  console.log('\n   Arc, whose own Multicall3From and Memo call as the wallet\n');
  {
    await judge({
      'USDC through Multicall3From': [[MULTICALL3_FROM, agg([ARC_USDC, transfer(two)])], OVER],
      'USDC through Memo': [[ARC_MEMO, memo(ARC_USDC, transfer(two))], OVER],
    }, {
      'USDC inside the cap through Multicall3From': [MULTICALL3_FROM, agg([ARC_USDC, transfer(CAP)])],
      'USDC inside the cap through Memo': [ARC_MEMO, memo(ARC_USDC, transfer(CAP))],
    }, { ...capped, chain: ARC });
    let r = await run([[ARC_MEMO, memo(ARC_USDC, approve((1n << 256n) - 1n))], [ARC_MEMO, memo(OWN, other)], [ARC_MEMO, memo(ARC_USDC, approve(CAP))]], { chain: ARC });
    await check('with no cap, an unlimited approval inside a memo is refused', () => refused(r[0], /unlimited/));
    await check("and so is a call to the wallet's own address", () => refused(r[1], /wallet's own address/));
    await check('control: a bounded approval goes out', () => went(r[2]));
    r = await run([[ARC_MEMO, memo(ARC_USDC, transfer(5n))], [ARC_MEMO, memo(ARC_MEMO, other)]], { chain: ARC, policy: { contracts: { allow: [ARC_MEMO] } } });
    await check('under a policy that lists Memo, a transfer in it, which would not be counted, is refused', () => refused(r[0], /policy: .*wraps transfer/));
    await check('control: a call the policy does not price goes out', () => went(r[1]));
    r = await run([[ARC_MEMO, memo(OTHER, other)], [MULTICALL3_FROM, agg([OTHER, other])], [ARC_MEMO, memo(POOL, other)], [MULTICALL3_FROM, agg([POOL, other])]], { chain: ARC, policy: { contracts: { allow: [ARC_MEMO, MULTICALL3_FROM, POOL] } } });
    await check('listing Memo or Multicall3From does not list the contracts they call as the wallet', () => { for (const t of r.slice(0, 2)) refused(t, /contracts\.allow.*in a call that runs them as the wallet/); });
    await check('control: a listed contract is reached through both', () => r.slice(2).forEach(went));
    r = await run([[ARC_MEMO, memo(OTHER, '0x')], [ARC_MEMO, memo(POOL, '0x')]], { chain: ARC, policy: { contracts: { allow: [ARC_MEMO] }, recipients: { allow: [POOL, ARC_MEMO] } } });
    await check('an account that a memo call without data goes to is held to recipients.allow', () => { refused(r[0], /recipients\.allow/); went(r[1]); });

    r = await run([[BATCH, batch([OTHER, agg([TOKEN, transfer(two)])])], [BATCH, batch([OTHER, agg([TOKEN, transfer(CAP)])])]], { chain: PEAQ, env: { ...capped.env, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
    await check('an aggregator call in a Batch precompile call is read the same way', () => refused(r[0], OVER));
    await check('control: and goes out inside the cap', () => went(r[1]));
  }

  console.log('\nB. A token id read as an amount\n');
  {
    const env = { AGENTWALLET_MAX_TX_TOKEN: '1000' };
    const odd = {
      'decimals() is 77': [1, /above 18/], 'decimals() is 24': [2, /above 18/], 'the decimals() answer is short': [3, /32-byte word/],
      'the node will not answer decimals()': [4, /Retry if the node was unavailable/], 'decimals() ends in an invalid opcode': [5, /no usable reply/],
    };
    const bad = {};
    for (const [name, [n, why]] of Object.entries(odd)) {
      bad[`transferFrom of 42 where ${name}`] = [[at(n), transferFrom(42n)], why, /AGENTWALLET_TOKEN_DECIMALS/];
      bad[`approve of 42 where ${name}`] = [[at(n), approve(42n)], why];
    }
    bad['transferFrom of 42 where decimals() reverts'] = [[POOL, transferFrom(42n)], /declines decimals\(\)/];
    bad['transfer of 42 where decimals() reverts'] = [[POOL, transfer(42n)], /declines decimals\(\).*predate ERC-721/];
    bad['approve of 42 in a multicall where decimals() is 77'] = [[at(1), multi(approve(42n))], /above 18/];
    await judge(bad, {
      'transferFrom at a token of 0 decimals': [at(6), transferFrom(42n)],
      'approve at a token of 18 decimals': [at(7), approve(10n ** 18n)],
      'transfer at a token of 6': [TOKEN, transfer(CAP)],
      'approve of 0 at a token': [TOKEN, approve(0n)],
    }, { env });
    let r = await run([[at(2), approve(5n * 10n ** 24n)], [at(2), approve(0n)], [at(2), approve(5000n * 10n ** 24n)]], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${at(2)}=24` } });
    await check('control: a token of 24 decimals that the operator has pinned is priced at them', () => { went(r[0]); went(r[1]); refused(r[2], OVER); });
    r = await run([[at(1), transferFrom(42n)], [POOL, transferFrom(42n)], [POOL, transfer(42n)]], { env: { ...env, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
    await check('control: the operator can let them through', () => r.forEach(went));
    r = await run([[POOL, transfer(1n)], [POOL, approve(0n)]], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${POOL}=0` } });
    await check('control: so does a pin of the decimals', () => r.forEach(went));
    r = await run([[OTHER, agg([at(1), approve(42n)], [TOKEN, transfer(1n)])]], { env, tool: 'simulate_transaction' });
    await check('simulate_transaction gives such a refusal to its end', () => assert.match(r[0].text, /which may run it as the wallet.*AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1\./));
    r = await run([[at(1), transferFrom(42n)], [POOL, transfer(42n)]]);
    await check('control: with no cap they go out', () => r.forEach(went));
  }

  console.log('\nC. A permit at a token outside the registry\n');
  await judge({ 'one above the cap': [[TOKEN, permit(CAP + 1n)], OVER] }, { 'one at the cap': [TOKEN, permit(CAP)] }, { env: { ...capped.env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${TOKEN}=6` } });
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
