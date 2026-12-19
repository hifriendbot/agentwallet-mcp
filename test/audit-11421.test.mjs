/**
 * 1.14.21 regression tests (reported privately 2026-12-01 and 2026-12-02,
 * against 1.14.19 and 1.14.20).
 *
 * W. A recipient word of 1 or 2 means "the caller" or "the router" only to
 *    SwapRouter02. The original V3 SwapRouter and the position manager's
 *    collect treat only 0 specially, so on their calls 1 and 2 are checked
 *    as the addresses they are.
 * A. Six more calls that name an account at a listed contract are read for
 *    it: Aave flashLoan, Balancer setRelayerApproval, Compound III
 *    buyCollateral, the signed forms of the Morpho and Compound manager
 *    grants, and the position manager's permit. Each is encoded by viem
 *    from its signature.
 * D. The recipients.deny scan compares the low 20 bytes of a word.
 * R. The resource a payment authorization is keyed by ignores trailing
 *    dots in the host.
 * T. Two AGENTWALLET_TOKEN_DECIMALS entries that disagree are refused, and
 *    a chain id in front of an SPL mint scopes the pin.
 * V. discover_resources shows a native price at 18 decimals on an EVM chain
 *    whose id is above 900.
 * M. AGENTWALLET_MAX_TX_TOKEN reads the calls a multicall wraps.
 *
 * W and A run in hosted mode against a loopback mock custodian: a call
 * "went out" when the mock received it. M sets local-mode variables in this
 * process, so it must stay last.
 *
 * Run: node test/audit-11421.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeAbiParameters, parseAbiParameters, toFunctionSelector } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11421-'));
const ROUTER = '0x5555555555555555555555555555555555555555'; // stands for a listed router, pool, vault or market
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
const ledgerLines = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean) : []);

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
const allowWallet = policyEnv('allow', { version: 1, budget: { daily: '100' }, recipients: { allow: [WALLET] }, contracts: { allow: ['8453:' + ROUTER] } }, base);

/* W. recipient words 1 and 2 */

console.log('\nW. A recipient word of 1 or 2 is the caller or the router only on SwapRouter02\n');

const OLD = [
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['collect((uint256,address,uint128,uint128))', [0, 1]],
];
const R02 = [
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256))', [0, 1]],
  ['swapExactTokensForTokens(uint256,uint256,address[],address)', [3]],
  ['swapTokensForExactTokens(uint256,uint256,address[],address)', [3]],
];
const oldOne = OLD.map(([s, p]) => encode(s, [[p, ONE]]));
const oldTwo = OLD.map(([s, p]) => encode(s, [[p, TWO]]));
const oldZero = OLD.map(([s, p]) => encode(s, [[p, ZERO]]));
const oldWallet = OLD.map(([s, p]) => encode(s, [[p, WALLET]]));
const r02One = R02.map(([s, p]) => encode(s, [[p, ONE]]));
const r02Two = R02.map(([s, p]) => encode(s, [[p, TWO]]));
const rOldOne = await session(oldOne.map((d) => sendTx(ROUTER, d)), allowWallet);
const rOldTwo = await session(oldTwo.map((d) => sendTx(ROUTER, d)), allowWallet);
const rOldZero = await session(oldZero.map((d) => sendTx(ROUTER, d)), allowWallet);
const rOldWallet = await session(oldWallet.map((d) => sendTx(ROUTER, d)), allowWallet);
const rR02One = await session(r02One.map((d) => sendTx(ROUTER, d)), allowWallet);
const rR02Two = await session(r02Two.map((d) => sendTx(ROUTER, d)), allowWallet);

await check('the original router\'s four swaps and collect with recipient 1 are refused, naming 0x...01, and never reach the signer', () => {
  const wrong = [];
  OLD.forEach(([s], i) => {
    const t = rawText(byId(rOldOne, 100 + i));
    if (!/not in recipients\.allow/.test(t) || !t.includes(ONE) || /the called contract itself/.test(t) || wentOut(oldOne[i])) wrong.push(`${s}: ${t.slice(0, 220)}`);
  });
  assert.deepEqual(wrong, []);
});
await check('the same calls with recipient 2 are refused, naming 0x...02 and not the called contract', () => {
  const wrong = [];
  OLD.forEach(([s], i) => {
    const t = rawText(byId(rOldTwo, 100 + i));
    if (!/not in recipients\.allow/.test(t) || !t.includes(TWO) || /the called contract itself/.test(t) || wentOut(oldTwo[i])) wrong.push(`${s}: ${t.slice(0, 220)}`);
  });
  assert.deepEqual(wrong, []);
});
await check('recipient 0 on those calls is still read as the called contract, and refused when it is not an allowed recipient', () => {
  OLD.forEach(([s], i) => {
    const t = rawText(byId(rOldZero, 100 + i));
    assert.match(t, /the called contract itself/, `${s}: ${t.slice(0, 220)}`);
    assert.ok(!wentOut(oldZero[i]), `${s} reached the signer`);
  });
});
await check('control: the same calls paying the wallet go out', () => {
  OLD.forEach(([s], i) => assert.ok(wentOut(oldWallet[i]), `${s}: ${rawText(byId(rOldWallet, 100 + i)).slice(0, 220)}`));
});
await check('SwapRouter02\'s six calls keep their reading: recipient 1 is the wallet and goes out', () => {
  R02.forEach(([s], i) => assert.ok(wentOut(r02One[i]), `${s}: ${rawText(byId(rR02One, 100 + i)).slice(0, 220)}`));
});
await check('and recipient 2 on them is the router itself, refused when it is not an allowed recipient', () => {
  R02.forEach(([s], i) => {
    const t = rawText(byId(rR02Two, 100 + i));
    assert.match(t, /the called contract itself/, `${s}: ${t.slice(0, 220)}`);
    assert.ok(!wentOut(r02Two[i]), `${s} reached the signer`);
  });
});

/* A. six more account words */

console.log('\nA. Six more calls that name an account are checked against recipients.allow\n');

const FLASH = 'flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)';
const RELAYER = 'setRelayerApproval(address,address,bool)';
const BUY = 'buyCollateral(address,uint256,uint256,address)';
const MORPHO_SIG = 'setAuthorizationWithSig((address,address,bool,uint256,uint256),(uint8,bytes32,bytes32))';
const ALLOW_SIG = 'allowBySig(address,address,bool,uint256,uint256,uint8,bytes32,bytes32)';
const NFT_PERMIT = 'permit(address,uint256,uint256,uint8,bytes32,bytes32)';
/* [name, calldata naming a stranger, calldata naming the wallet, what the refusal must say] */
const NEW = [
  ['flashLoan receiver', encode(FLASH, [[[0], STRANGER], [[4], WALLET]]), encode(FLASH, [[[0], WALLET], [[4], WALLET]]), /receiver of the borrowed assets/],
  ['flashLoan onBehalfOf', encode(FLASH, [[[0], WALLET], [[4], STRANGER]]), encode(FLASH, [[[0], WALLET], [[4], WALLET]]), /account the debt is opened for/],
  ['setRelayerApproval', encode(RELAYER, [[[0], WALLET], [[1], STRANGER], [[2], true]]), encode(RELAYER, [[[0], WALLET], [[1], WALLET], [[2], true]]), /relayer granted/],
  ['buyCollateral', encode(BUY, [[[3], STRANGER]]), encode(BUY, [[[3], WALLET]]), /recipient of the collateral bought/],
  ['setAuthorizationWithSig', encode(MORPHO_SIG, [[[0, 0], WALLET], [[0, 1], STRANGER], [[0, 2], true]]), encode(MORPHO_SIG, [[[0, 0], WALLET], [[0, 1], WALLET], [[0, 2], true]]), /account authorized to manage the positions/],
  ['allowBySig', encode(ALLOW_SIG, [[[0], WALLET], [[1], STRANGER], [[2], true]]), encode(ALLOW_SIG, [[[0], WALLET], [[1], WALLET], [[2], true]]), /manager granted the position/],
  ['position permit', encode(NFT_PERMIT, [[[0], STRANGER]]), encode(NFT_PERMIT, [[[0], WALLET]]), /not in recipients\.allow/], // since 1.14.38 it is priced as an NFT approval; its spender is still held to the list
];
const revoke = [
  encode(RELAYER, [[[0], WALLET], [[1], STRANGER], [[2], false]]),
  encode(MORPHO_SIG, [[[0, 0], WALLET], [[0, 1], STRANGER], [[0, 2], false]]),
  encode(ALLOW_SIG, [[[0], WALLET], [[1], STRANGER], [[2], false]]),
];
const rNewStranger = await session(NEW.map((n) => sendTx(ROUTER, n[1])), allowWallet);
const rNewWallet = await session(NEW.map((n) => sendTx(ROUTER, n[2])), allowWallet);
const rRevoke = await session(revoke.map((d) => sendTx(ROUTER, d)), allowWallet);

await check('the selectors are the ones the reports name', () => {
  assert.deepEqual([FLASH, RELAYER, BUY, MORPHO_SIG, ALLOW_SIG, NFT_PERMIT].map((s) => toFunctionSelector('function ' + s)),
    ['0xab9c4b5d', '0xfa6e671d', '0xe4e6e779', '0x8069218f', '0xbb24d994', '0x7ac2ff7b']);
});
await check('each call naming a stranger is refused for that account and never reaches the signer', () => {
  const wrong = [];
  NEW.forEach(([name, bad, , says], i) => {
    const t = rawText(byId(rNewStranger, 100 + i));
    if (!/not in recipients\.allow/.test(t) || !t.toLowerCase().includes(STRANGER.toLowerCase()) || !says.test(t) || wentOut(bad)) wrong.push(`${name}: ${t.slice(0, 240)}`);
  });
  assert.deepEqual(wrong, []);
});
// Since 1.14.37 a manager grant is refused under a policy whoever it names; the other calls go out.
const GRANTS = new Set(['setRelayerApproval', 'setAuthorizationWithSig', 'allowBySig']);
await check('control: the same calls naming the wallet go out, except the three manager grants and the position permit', () => {
  NEW.forEach(([name, , good], i) => {
    const t = rawText(byId(rNewWallet, 100 + i));
    if (GRANTS.has(name)) { assert.match(t, /standing grant/, `${name}: ${t.slice(0, 240)}`); assert.ok(!wentOut(good), name); }
    // Since 1.14.38 the position permit is an NFT approval, which this dollar budget cannot price.
    else if (name === 'position permit') { assert.match(t, /dollar budget cannot count it/, `${name}: ${t.slice(0, 240)}`); assert.ok(!wentOut(good), name); }
    else assert.ok(wentOut(good), `${name}: ${t.slice(0, 240)}`);
  });
});
await check('a grant taken away (the flag is false) is not a grant and goes out', () => {
  revoke.forEach((d, i) => assert.ok(wentOut(d), rawText(byId(rRevoke, 100 + i)).slice(0, 240)));
});
await check('none of this reserved anything: the ledger has no line', () => {
  assert.deepEqual(ledgerLines(allowWallet), []);
});
api.closeAllConnections?.();
api.close();

/* D. the deny scan */

console.log('\nD. recipients.deny is matched on the low 20 bytes of an argument word\n');

const { deniedCalldataWord } = await import('../build/policy.js');
const DENIED = '0x' + 'bad0'.repeat(10);
const denyPolicy = { version: 1, recipients: { deny: [DENIED] } };
const clean = '0'.repeat(24) + DENIED.slice(2);
const dirty = '000000000000000000000001' + DENIED.slice(2);
const dirtyHigh = 'ff'.repeat(12) + DENIED.slice(2);
const other = '0'.repeat(24) + 'ab'.repeat(20);
await check('a clean word is refused, as before', () => {
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + other + clean), DENIED);
});
await check('a word with a non-zero byte above the address is refused too', () => {
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + dirty + other), DENIED);
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + other + other + dirtyHigh), DENIED);
});
await check('control: other addresses are not matched; the address off a word boundary is matched since 1.14.30', () => {
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + other + other), null);
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + '00' + clean + '00'.repeat(31)), DENIED);
});

/* R. the resource key */

console.log('\nR. One host is one resource, however many dots follow it\n');

const { authorizationResource, approvalResourceUrl, parseDecimalPins, pinnedDecimals } = await import('../build/x402-payment.js');
await check('trailing dots do not make a second resource', () => {
  const plain = authorizationResource('https://example.com/pay?id=1');
  assert.equal(plain, 'https://example.com/pay?id=1');
  assert.equal(authorizationResource('https://example.com./pay?id=1'), plain);
  assert.equal(authorizationResource('https://example.com../pay?id=1'), plain);
  assert.equal(authorizationResource('https://EXAMPLE.com.:443/pay?id=1'), plain);
  assert.equal(approvalResourceUrl('https://example.com./pay?id=1'), 'https://example.com/pay');
});
await check('a port, an IP literal and a loopback address are kept as written', () => {
  assert.equal(authorizationResource('https://example.com.:8443/pay'), 'https://example.com:8443/pay');
  assert.equal(authorizationResource('http://127.0.0.1:8080/pay'), 'http://127.0.0.1:8080/pay');
  assert.equal(authorizationResource('http://[::1]:3000/pay'), 'http://[::1]:3000/pay');
});
await check('control: another host, path or query is another resource', () => {
  const plain = authorizationResource('https://example.com/pay?id=1');
  for (const u of ['https://example.org/pay?id=1', 'https://a.example.com/pay?id=1', 'https://example.com/pay?id=2', 'https://example.com/buy?id=1', 'http://example.com/pay?id=1']) {
    assert.notEqual(authorizationResource(u), plain, u);
  }
});

/* T. decimal pins */

console.log('\nT. Decimal pins that disagree are refused; a mint\'s chain id scopes its pin\n');

const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
await check('the same token pinned twice at different decimals is refused, in either letter case', () => {
  assert.throws(() => parseDecimalPins(`8453:${USDC_BASE}=6,8453:${USDC_BASE}=18`), /an earlier entry pins at 6 decimals/);
  assert.throws(() => parseDecimalPins(`8453:${USDC_BASE.toLowerCase()}=6,8453:${USDC_BASE}=18`), /an earlier entry pins at 6 decimals/);
  assert.throws(() => parseDecimalPins(`${MINT}=9,${MINT}=6`), /an earlier entry pins at 9 decimals/);
});
await check('control: a repeat that agrees, and the same address on two chains, are accepted', () => {
  assert.equal(parseDecimalPins(`8453:${USDC_BASE}=6,8453:${USDC_BASE}=6`).size, 1);
  assert.equal(parseDecimalPins(`8453:${USDC_BASE}=6,1:${USDC_BASE}=18`).size, 2);
});
await check('a mint with a chain id is pinned on that cluster only; without one, on every cluster', () => {
  const before = process.env.AGENTWALLET_TOKEN_DECIMALS;
  try {
    process.env.AGENTWALLET_TOKEN_DECIMALS = `900:${MINT}=9`;
    assert.equal(pinnedDecimals(900, MINT), 9);
    assert.equal(pinnedDecimals(901, MINT), null);
    process.env.AGENTWALLET_TOKEN_DECIMALS = `${MINT}=9`;
    assert.equal(pinnedDecimals(900, MINT), 9);
    assert.equal(pinnedDecimals(901, MINT), 9);
  } finally {
    if (before === undefined) delete process.env.AGENTWALLET_TOKEN_DECIMALS; else process.env.AGENTWALLET_TOKEN_DECIMALS = before;
  }
});
await check('a mint behind a chain id that is not a Solana cluster is refused', () => {
  assert.throws(() => parseDecimalPins(`8453:${MINT}=9`), /Solana chain id/);
});

/* V. discovery display */

console.log('\nV. A native price on an EVM chain above id 900 is shown at 18 decimals\n');

const { summarize } = await import('../build/discovery.js');
const nativePrice = (network, amount) => summarize({ resource: 'https://example.com/r', accepts: [{ scheme: 'exact', network, amount }] }).prices[0];
await check('1 coin on Mantle, Linea and Zora reads as 1', () => {
  for (const id of [5000, 59144, 7777777]) {
    const p = nativePrice(`eip155:${id}`, '1000000000000000000');
    assert.equal(p.chain_id, id);
    assert.equal(p.amount, '1', `chain ${id}`);
  }
});
await check('Base (id 8453, above 900 as well) reads as 1, and the asset is still labelled native', () => {
  const p = nativePrice('eip155:8453', '1000000000000000000');
  assert.equal(p.amount, '1');
  assert.equal(p.asset, 'native');
});

/* M. the local cap and multicall. Sets local-mode variables: keep last. */

console.log('\nM. AGENTWALLET_MAX_TX_TOKEN reads the calls a multicall wraps\n');

const NPM = '0xC36442b4a4522E871399CD717aBDD847Ab11FE88';       // declines decimals(): not a token
const TOKENLIKE = '0x2222222222222222222222222222222222222222'; // answers decimals() = 18
const rpc = createServer((req, res) => {
  let b = ''; req.on('data', (c) => { b += c; });
  req.on('end', () => {
    const r = JSON.parse(b);
    const send = (payload) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: r.id, ...payload })); };
    if (r.method === 'eth_chainId') return send({ result: '0x2105' });
    if (r.method === 'eth_call' && r.params?.[0]?.data === '0x313ce567') {
      const to = String(r.params[0].to || '').toLowerCase();
      if (to === NPM.toLowerCase()) return send({ error: { code: 3, message: 'execution reverted' } });
      if (to === TOKENLIKE.toLowerCase()) return send({ result: '0x' + '0'.repeat(62) + '12' });
    }
    send({ error: { code: -32601, message: `mock: ${r.method} not served` } });
  });
});
await new Promise((r) => rpc.listen(0, '127.0.0.1', r));
process.env.AGENTWALLET_RPC_8453 = `http://127.0.0.1:${rpc.address().port}`;
process.env.AGENTWALLET_PRIVATE_KEY = '0x' + '3'.repeat(64); // throwaway; nothing below is ever signed
process.env.AGENTWALLET_MAX_TX_TOKEN = '25';
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
delete process.env.AGENTWALLET_POLICY;
const { localSend } = await import('../build/local-wallet.js');

const w = (v) => (typeof v === 'bigint' ? v.toString(16) : v.toLowerCase().replace(/^0x/, '')).padStart(64, '0');
const transferFrom = '0x23b872dd' + w(WALLET) + w(STRANGER) + w(100n);
const approvalForAll = '0xa22cb465' + w(STRANGER) + w(1n);
const ordinary = '0x12345678' + w(7n);
const erc20Small = '0xa9059cbb' + w(STRANGER) + w(1n);
const batch = (calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);
const batchDeadline = (calls) => '0x5ae401dc' + encodeAbiParameters([{ type: 'uint256' }, { type: 'bytes[]' }], [4102444800n, calls]).slice(2);
const batchHash = (calls) => '0x1f0464d1' + encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes[]' }], ['0x' + '07'.repeat(32), calls]).slice(2);
async function outcome(to, data) {
  try { await localSend(8453, to, 0n, data); return { guard: false, message: 'sent' }; } catch (e) { return { guard: /Blocked by local guard|AGENTWALLET_MAX_TX_TOKEN/.test(e.message), message: e.message }; }
}

await check('control: an NFT transferFrom sent on its own is refused', async () => {
  const o = await outcome(NPM, transferFrom);
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /token id/);
});
await check('the same transferFrom wrapped in multicall(bytes[]) is refused, and the refusal says where it sat', async () => {
  const o = await outcome(NPM, batch([transferFrom]));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /token id/);
  assert.match(o.message, /wrapped in a multicall/);
});
await check('setApprovalForAll wrapped in a multicall is refused', async () => {
  const o = await outcome(NPM, batch([ordinary, approvalForAll]));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /NFT approval or transfer/);
});
await check('the two Uniswap multicall variants are read the same way', async () => {
  for (const data of [batchDeadline([transferFrom]), batchHash([transferFrom])]) {
    const o = await outcome(NPM, data);
    assert.equal(o.guard, true, o.message);
    assert.match(o.message, /token id/);
  }
});
await check('a multicall inside a multicall, and one that cannot be decoded, are refused', async () => {
  const nested = await outcome(NPM, batch([batch([ordinary])]));
  assert.equal(nested.guard, true, nested.message);
  assert.match(nested.message, /wraps another multicall/);
  const broken = await outcome(NPM, '0xac9650d8' + 'ff'.repeat(40));
  assert.equal(broken.guard, true, broken.message);
  assert.match(broken.message, /could not be decoded/);
});
await check('control: a multicall of ordinary calls at a contract that is not a token still passes the guard', async () => {
  const o = await outcome(NPM, batch([ordinary, ordinary]));
  assert.equal(o.guard, false, o.message);
});
await check('control: a multicall sent to a token contract is still refused, whatever it wraps', async () => {
  const o = await outcome(TOKENLIKE, batch([erc20Small]));
  assert.equal(o.guard, true, o.message);
  assert.match(o.message, /refused rather than let through uncapped/);
});
rpc.closeAllConnections?.();
rpc.close();

console.log(`\n${passed} passed, ${failed} failed`);
// Not process.exit() straight away: on Windows it can abort inside libuv while
// the HTTP clients above are still closing their sockets.
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
