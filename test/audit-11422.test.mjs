/**
 * 1.14.22 regression tests (reported privately 2026-12-02, against 1.14.20
 * and 1.14.21).
 *
 * Z. A recipient word of 0 means nothing to SwapRouter02: it is the zero
 *    address, and the swap pays it. Only 1 (the caller) and 2 (the router)
 *    are read specially on its six calls.
 * B. Balancer manageUserBalance names a recipient in every operation of an
 *    array, and each one is checked.
 * K. A call with thousands of unknown argument keys gets a short error.
 * S. The path of the RPC URL, where a provider key sits, stays out of tool
 *    errors on the routes that ask the node outside the signing path.
 * G. A token on the GoPlus trust list is still high risk when the same
 *    record flags it as a honeypot or an imitation.
 * L. Allowance increases sent before the first is mined are checked
 *    against what the earlier ones will leave.
 *
 * Z, B and K run in hosted mode against a loopback mock custodian: a call
 * "went out" when the mock received it. S spawns a local-mode server. L sets
 * local-mode variables in this process, so it must stay last.
 *
 * Run: node test/audit-11422.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseAbiParameters, toFunctionSelector } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11422-'));
const ROUTER = '0x5555555555555555555555555555555555555555'; // stands for a listed router or vault
const WALLET = '0x1111111111111111111111111111111111111111';
const STRANGER = '0x000000000000000000000000000000000000dEaD';
const FILL = '0x7777777777777777777777777777777777777777';
const ONE = '0x0000000000000000000000000000000000000001';
const TWO = '0x0000000000000000000000000000000000000002';
const ZERO = '0x0000000000000000000000000000000000000000';

function session(calls, env, { waitMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['build/index.js'], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    const answeredCount = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length;
    child.stdin.on('error', () => {});
    child.stdout.on('data', (d) => { out += d.toString(); if (answeredCount() >= calls.length) child.kill(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    calls.forEach((c, i) => send({ jsonrpc: '2.0', id: 100 + i, method: 'tools/call', params: c }));
    const timer = setTimeout(() => { child.kill(); }, waitMs);
    child.on('exit', (code) => {
      clearTimeout(timer);
      const responses = out.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      resolve({ responses, stderr: err, code });
    });
    child.on('error', reject);
  });
}
const byId = (r, id = 100) => r.responses.find((x) => x.id === id);
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp ?? null);
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};

const sends = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST' && /^\/wallets\/\d+\/send/.test(req.url)) sends.push(JSON.parse(raw || '{}'));
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: 8453 } : { id: 1, address: WALLET }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const base = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0' };
const sendTx = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value: '0', data } });
const wentOut = (data) => sends.some((s) => String(s.data || '').toLowerCase() === data.toLowerCase());

function filler(p) {
  if (p.type.endsWith('[]')) return [filler({ ...p, type: p.type.slice(0, -2) })];
  if (p.type === 'tuple') return p.components.map(filler);
  if (p.type === 'address') return FILL;
  if (p.type === 'bool') return false;
  if (p.type === 'bytes') return '0x' + '77'.repeat(43);
  if (p.type === 'bytes32') return '0x' + '07'.repeat(32);
  return 7n;
}
/** Calldata for `signature` with each [path, value] placed; a path is an argument index, then a tuple member. */
function encode(signature, placements) {
  const params = parseAbiParameters(signature.slice(signature.indexOf('(') + 1, -1));
  const values = params.map(filler);
  for (const [p, v] of placements) { if (p.length === 1) values[p[0]] = v; else values[p[0]][p[1]] = v; }
  return toFunctionSelector('function ' + signature) + encodeAbiParameters(params, values).slice(2);
}
const allowWallet = policyEnv('allow-wallet', { version: 1, budget: { daily: '100' }, recipients: { allow: [WALLET] }, contracts: { allow: ['8453:' + ROUTER] } }, base);
const allowRouter = policyEnv('allow-router', { version: 1, budget: { daily: '100' }, recipients: { allow: [WALLET, ROUTER] }, contracts: { allow: ['8453:' + ROUTER] } }, base);

/* Z. recipient word 0 on SwapRouter02 */

console.log('\nZ. A recipient word of 0 is the zero address on SwapRouter02\n');

const R02 = [
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256))', [0, 1]],
  ['swapExactTokensForTokens(uint256,uint256,address[],address)', [3]],
  ['swapTokensForExactTokens(uint256,uint256,address[],address)', [3]],
];
const OLD = [
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['collect((uint256,address,uint128,uint128))', [0, 1]],
];
const r02Zero = R02.map(([s, p]) => encode(s, [[p, ZERO]]));
const r02One = R02.map(([s, p]) => encode(s, [[p, ONE]]));
const r02Two = R02.map(([s, p]) => encode(s, [[p, TWO]]));
const oldZero = OLD.map(([s, p]) => encode(s, [[p, ZERO]]));
const rR02Zero = await session(r02Zero.map((d) => sendTx(ROUTER, d)), allowRouter);
const rR02One = await session(r02One.map((d) => sendTx(ROUTER, d)), allowRouter);
const rR02Two = await session(r02Two.map((d) => sendTx(ROUTER, d)), allowRouter);
const rOldZero = await session(oldZero.map((d) => sendTx(ROUTER, d)), allowRouter);

await check('SwapRouter02\'s six swaps with recipient 0 are refused where the router is an allowed recipient, naming the zero address, and never reach the signer', () => {
  const wrong = [];
  R02.forEach(([s], i) => {
    const t = rawText(byId(rR02Zero, 100 + i));
    if (!/not in recipients\.allow/.test(t) || !t.includes(ZERO) || /the called contract itself/.test(t) || wentOut(r02Zero[i])) wrong.push(`${s}: ${t.slice(0, 220)}`);
  });
  assert.deepEqual(wrong, []);
});
await check('control: recipient 1 on them is the wallet and goes out', () => {
  R02.forEach(([s], i) => assert.ok(wentOut(r02One[i]), `${s}: ${rawText(byId(rR02One, 100 + i)).slice(0, 220)}`));
});
await check('control: recipient 2 on them is the router, an allowed recipient here, and goes out', () => {
  R02.forEach(([s], i) => assert.ok(wentOut(r02Two[i]), `${s}: ${rawText(byId(rR02Two, 100 + i)).slice(0, 220)}`));
});
await check('control: the original router and collect still read 0 as the called contract, and go out where it is allowed', () => {
  OLD.forEach(([s], i) => assert.ok(wentOut(oldZero[i]), `${s}: ${rawText(byId(rOldZero, 100 + i)).slice(0, 220)}`));
});

/* B. Balancer manageUserBalance */

console.log('\nB. Each operation of a Balancer manageUserBalance names a recipient the policy checks\n');

const OPS = '(uint8,address,uint256,address,address)[]';
const MUB = toFunctionSelector(`function manageUserBalance(${OPS})`);
const userBalance = (ops) => MUB + encodeAbiParameters(parseAbiParameters(OPS), [ops]).slice(2);
const op = (kind, amount, recipient) => [kind, FILL, amount, WALLET, recipient];
const withdrawStranger = userBalance([op(1, 101n, STRANGER)]);
const transferStranger = userBalance([op(3, 102n, STRANGER)]);
const withdrawWallet = userBalance([op(1, 103n, WALLET)]);
const mixed = userBalance([op(1, 104n, WALLET), op(1, 105n, STRANGER)]);
const many = userBalance(Array.from({ length: 33 }, (_, i) => op(1, BigInt(200 + i), WALLET)));
const broken = MUB + 'ff'.repeat(40);
const wrappedOp = toFunctionSelector('function multicall(bytes[])') + encodeAbiParameters(parseAbiParameters('bytes[]'), [[userBalance([op(1, 106n, STRANGER)])]]).slice(2);
const rB = await session([withdrawStranger, transferStranger, withdrawWallet, mixed, many, broken, wrappedOp].map((d) => sendTx(ROUTER, d)), allowWallet);

await check('the selector read is the Vault\'s own', () => assert.equal(MUB, '0x0e8e3e84'));
await check('an internal-balance withdrawal and an external transfer to an address outside recipients.allow are refused and never reach the signer', () => {
  [withdrawStranger, transferStranger].forEach((d, i) => {
    const t = rawText(byId(rB, 100 + i));
    assert.match(t, /not in recipients\.allow/, t.slice(0, 220));
    assert.ok(t.toLowerCase().includes(STRANGER.toLowerCase()), t.slice(0, 220));
    assert.ok(!wentOut(d), 'reached the signer');
  });
});
await check('control: the same withdrawal to the wallet goes out', () => assert.ok(wentOut(withdrawWallet), rawText(byId(rB, 102)).slice(0, 220)));
await check('one outside recipient among several operations refuses the call', () => {
  assert.match(rawText(byId(rB, 103)), /not in recipients\.allow/);
  assert.ok(!wentOut(mixed));
});
await check('more operations than the policy reads, and operations that cannot be decoded, are refused', () => {
  assert.match(rawText(byId(rB, 104)), /more than the 32/);
  assert.match(rawText(byId(rB, 105)), /could not be decoded/);
  assert.ok(!wentOut(many) && !wentOut(broken));
});
await check('the operation is read inside a multicall as well', () => {
  assert.match(rawText(byId(rB, 106)), /wraps Balancer manageUserBalance/); // a payout is refused inside a batch since 1.14.50
  assert.ok(!wentOut(wrappedOp));
});

/* K. unknown argument keys */

console.log('\nK. Thousands of unknown argument keys get a short error\n');

const flood = {};
for (let i = 0; i < 5000; i++) flood[`k${i}_${'a'.repeat(70)}`] = 1;
const rK = await session([{ name: 'wallet_mode', arguments: flood }, { name: 'wallet_mode', arguments: {} }], base);
await check('5,000 unknown keys come back as an error under 2000 characters that counts the rest', () => {
  const t = JSON.stringify(byId(rK, 100) ?? null);
  assert.ok(t.length < 2000, `the answer is ${t.length} characters`);
  assert.match(t, /and 4992 more/);
});
await check('control: the next call is answered', () => assert.ok(byId(rK, 101)?.result, JSON.stringify(byId(rK, 101)).slice(0, 200)));

/* S. the RPC key in tool errors */

console.log('\nS. A key in the RPC URL stays out of tool errors\n');

const SECRET = 'SECRETKEY11422';
let rpcMode = 'all401';
const keyed = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    let method = '';
    let id = 1;
    try { const j = JSON.parse(body); method = j.method || ''; id = j.id; } catch { /* not JSON */ }
    const reply = (result) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, result })); };
    const deny = () => { res.writeHead(401, { 'content-type': 'text/plain' }); res.end('Unauthorized'); };
    if (rpcMode === 'all401' || method === 'eth_getBalance') return deny();
    if (method === 'eth_chainId') return reply('0x2105');
    if (method === 'eth_estimateGas') return reply('0x5208');
    if (method === 'eth_call') return reply('0x');
    if (method === 'eth_feeHistory') return reply({ oldestBlock: '0x1', baseFeePerGas: ['0x3b9aca00', '0x3b9aca00'], gasUsedRatio: [0.5], reward: [['0x3b9aca00']] });
    if (method === 'eth_getBlockByNumber') return reply({ number: '0x1', baseFeePerGas: '0x3b9aca00', gasLimit: '0x1c9c380', timestamp: '0x1', transactions: [] });
    if (method === 'eth_gasPrice' || method === 'eth_maxPriorityFeePerGas') return reply('0x3b9aca00');
    return reply('0x0');
  });
});
await new Promise((r) => keyed.listen(0, '127.0.0.1', r));
const keyedEnv = { AGENTWALLET_PRIVATE_KEY: '0x' + '11'.repeat(32), AGENTWALLET_RPC_8453: `http://127.0.0.1:${keyed.address().port}/v3/${SECRET}`, AGENTWALLET_TOKEN_RISK: '0' };
const rInfo = await session([{ name: 'get_token_info', arguments: { token: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', chain_id: 8453 } }], keyedEnv);
rpcMode = 'balance401';
const rSim = await session([{ name: 'simulate_transaction', arguments: { wallet_id: 1, to: STRANGER, value: '0', chain_id: 8453 } }], keyedEnv);
await check('get_token_info against a node answering 401 reports the failure without the key', () => {
  const t = JSON.stringify(byId(rInfo) ?? null);
  assert.ok(byId(rInfo), `no answer; stderr: ${rInfo.stderr.slice(0, 300)}`);
  assert.match(t, /HTTP request failed|Unauthorized|401/);
  assert.ok(!t.includes(SECRET), t.slice(0, 400));
});
await check('simulate_transaction whose balance read is refused reports the stage without the key', () => {
  const t = JSON.stringify(byId(rSim) ?? null);
  assert.ok(byId(rSim), `no answer; stderr: ${rSim.stderr.slice(0, 300)}`);
  assert.match(t, /balance/);
  assert.ok(!t.includes(SECRET), t.slice(0, 400));
});
keyed.closeAllConnections?.();
keyed.close();

/* G. the trust list and the worst flags */

console.log('\nG. The GoPlus trust list does not lower a honeypot or an imitation\n');

const { assessGoPlus } = await import('../build/token-risk.js');
await check('a honeypot on the trust list is high risk', () => {
  const r = assessGoPlus({ is_honeypot: '1', trust_list: '1' });
  assert.equal(r.level, 'high');
  assert.equal(r.score, 100);
});
await check('an imitation on the trust list is high risk', () => assert.equal(assessGoPlus({ fake_token: '1', trust_list: '1' }).level, 'high'));
await check('control: a trust-listed token that can pause, blacklist and mint behind a proxy is still low', () => {
  const r = assessGoPlus({ transfer_pausable: '1', is_blacklisted: '1', is_mintable: '1', is_proxy: '1', trust_list: '1' });
  assert.equal(r.level, 'low');
  assert.equal(r.score, 5);
});
await check('control: the same token off the trust list is high', () => assert.equal(assessGoPlus({ transfer_pausable: '1', is_blacklisted: '1', is_mintable: '1', is_proxy: '1' }).level, 'high'));

/* L. allowance increases sent together. Sets local-mode variables: keep last. */

console.log('\nL. Allowance increases sent before the first is mined count each other\n');

const CHAIN = 8453;
const ERC20 = parseAbi(['function increaseAllowance(address,uint256) returns (bool)', 'function approve(address,uint256) returns (bool)']);
const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
let allowanceNow = 0n;
let allowanceDelayMs = 0;
const broadcasts = [];
const unserved = [];
const node = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x0' });
    if (rpc.method === 'eth_estimateGas') return reply({ result: '0x186a0' });
    if (rpc.method === 'eth_sendRawTransaction') { broadcasts.push(rpc.params[0]); return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return reply({ result: word(6) });
      if (data.startsWith('0xdd62ed3e')) return void setTimeout(() => reply({ result: word(allowanceNow) }), allowanceDelayMs);
      return reply({ result: '0x' });
    }
    unserved.push(rpc.method);
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
process.env.AGENTWALLET_PRIVATE_KEY = '0x' + '1'.repeat(64); // throwaway; what it signs goes to the loopback mock only
process.env.AGENTWALLET_MAX_TX_TOKEN = '1'; // 1,000,000 base units at 6 decimals
process.env[`AGENTWALLET_RPC_${CHAIN}`] = `http://127.0.0.1:${node.address().port}/`;
delete process.env.AGENTWALLET_POLICY;
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
const { localSend, localSimulate } = await import('../build/local-wallet.js');

const SPENDER = STRANGER;
const CAP = 1000000n;
const FEES = { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' };
let tokenNo = 0;
const nextToken = () => '0x' + (0xd0 + ++tokenNo).toString(16).padStart(40, '0'); // outside the registry; the mock answers 6 decimals
const inc = (n) => encodeFunctionData({ abi: ERC20, functionName: 'increaseAllowance', args: [SPENDER, n] });
const approve = (n) => encodeFunctionData({ abi: ERC20, functionName: 'approve', args: [SPENDER, n] });
const outcome = async (p) => { try { const r = await p; return { sent: true, message: JSON.stringify(r) }; } catch (e) { return { sent: false, message: String(e.message) }; } };

await check('five cap-sized increases fired together: one is sent, four are refused on the total', async () => {
  const token = nextToken();
  allowanceNow = 0n; allowanceDelayMs = 150;
  const before = broadcasts.length;
  const results = await Promise.all(Array.from({ length: 5 }, () => outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES))));
  allowanceDelayMs = 0;
  const sent = results.filter((r) => r.sent);
  const refusedOnTotal = results.filter((r) => !r.sent && /standing allowance of 2000000/.test(r.message));
  assert.equal(sent.length, 1, results.map((r) => r.message.slice(0, 160)).join('\n'));
  assert.equal(refusedOnTotal.length, 4, results.map((r) => r.message.slice(0, 160)).join('\n'));
  assert.equal(broadcasts.length - before, 1);
  // the first is still not mined: the node says 0, and one more unit is refused
  const next = await outcome(localSend(CHAIN, token, 0n, inc(1n), FEES));
  assert.equal(next.sent, false, next.message);
  assert.match(next.message, /standing allowance of 1000001 .* does not show yet/);
});
await check('once the node shows the first increase, the next is counted once, not twice', async () => {
  const token = nextToken();
  allowanceNow = 0n;
  assert.equal((await outcome(localSend(CHAIN, token, 0n, inc(400000n), FEES))).sent, true);
  allowanceNow = 400000n; // mined
  const fits = await outcome(localSend(CHAIN, token, 0n, inc(600000n), FEES));
  assert.equal(fits.sent, true, fits.message);
  allowanceNow = 1000000n;
  const over = await outcome(localSend(CHAIN, token, 0n, inc(1n), FEES));
  assert.match(over.message, /standing allowance of 1000001/);
});
await check('a send refused before anything is broadcast gives its hold back', async () => {
  const token = nextToken();
  allowanceNow = 0n;
  const burned = await outcome(localSend(CHAIN, token, 0n, inc(CAP), { gas: '100000', maxFeePerGas: '1000000000000000', maxPriorityFeePerGas: '1' }));
  assert.equal(burned.sent, false);
  assert.match(burned.message, /AGENTWALLET_MAX_FEE_NATIVE/);
  const again = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  assert.equal(again.sent, true, again.message);
});
await check('an approve on its way is what an increase sent behind it adds to', async () => {
  const token = nextToken();
  allowanceNow = 0n;
  assert.equal((await outcome(localSend(CHAIN, token, 0n, approve(CAP), FEES))).sent, true);
  const stacked = await outcome(localSend(CHAIN, token, 0n, inc(1n), FEES));
  assert.equal(stacked.sent, false, stacked.message);
  assert.match(stacked.message, /standing allowance of 1000001/);
});
await check('control: a simulation holds nothing, so the send after it goes out', async () => {
  const token = nextToken();
  allowanceNow = 0n;
  await localSimulate(CHAIN, token, 0n, inc(CAP));
  const real = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  assert.equal(real.sent, true, real.message);
});
node.closeAllConnections?.();
node.close();
api.closeAllConnections?.();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
// Not process.exit() straight away: on Windows it can abort inside libuv while
// the HTTP clients above are still closing their sockets.
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
