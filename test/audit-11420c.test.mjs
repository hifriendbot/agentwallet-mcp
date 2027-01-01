/**
 * 1.14.20 regression tests, third file: four more reports received against
 * 1.14.19 (reported privately 2026-12-01).
 *
 * G. A swap router is the contract an operator is most likely to list, and
 *    its calls name the recipient of the proceeds. The Uniswap V2 and V3
 *    router calls, the V3 position manager's mint and collect, and the
 *    Balancer V2 vault's join, exit and swaps are read for that recipient,
 *    which is checked against the recipient lists like the account of a
 *    deposit. Each shape is encoded here by viem from its signature, with
 *    the recipient placed by its position in the signature, so the word
 *    index in the server's table is checked against a real ABI encoder.
 * N. contracts.deny binds a send with no calldata. A plain send to a
 *    contract runs its receive or fallback code (a wrapped-native token
 *    mints on it), and the transfer tool builds exactly that.
 * P. pay_x402 "upto": when the Permit2 approval made for a payment has been
 *    broadcast and the signature after it fails, the payment's ledger line
 *    stays counted and the error names the approval.
 * K. An encrypted keyfile that names weaker scrypt parameters than the tool
 *    has ever written, or more work than it will run, is refused.
 * C. AGENTWALLET_CHAIN_ID is checked at startup. It was read with parseInt,
 *    so "0x2105" ran as chain 0 and "8453abc" as 8453.
 *
 * Hosted mode against a loopback mock custodian: a call "went out" when the
 * mock received it.
 *
 * Run: node test/audit-11420c.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createCipheriv, randomBytes, scryptSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeAbiParameters, parseAbiParameters, toFunctionSelector } from 'viem';

const { encryptKeyfile, decryptKeyfile } = await import('../build/keyfile.js');

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11420c-'));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';   // Base USDC
const WETH = '0x4200000000000000000000000000000000000006';   // Base WETH9
const ROUTER = '0x5555555555555555555555555555555555555555'; // stands for a listed router, position manager or vault
const WALLET = '0x1111111111111111111111111111111111111111';  // the wallet's own address
const STRANGER = '0x000000000000000000000000000000000000dEaD';
const FILL = '0x7777777777777777777777777777777777777777';   // every address argument that is not the recipient
const SIG = '0x' + 'a1'.repeat(65);

/** One server process; `calls` are sent together, or one after the other's answer when `sequential`. */
function session(calls, env, { waitMs = 20000, open = false, sequential = false } = {}) {
  return new Promise((resolve, reject) => {
    const args = open ? ['--import', PRELOAD, 'build/index.js'] : ['build/index.js'];
    const child = spawn(process.execPath, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    let sent = 0;
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    const sendCall = () => { send({ jsonrpc: '2.0', id: 100 + sent, method: 'tools/call', params: calls[sent] }); sent++; };
    const answeredCount = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length;
    child.stdin.on('error', () => {});
    child.stdout.on('data', (d) => {
      out += d.toString();
      if (sequential && sent < calls.length && answeredCount() >= sent) sendCall();
      if (answeredCount() >= calls.length) child.kill();
    });
    child.stderr.on('data', (d) => { err += d.toString(); });
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    if (sequential) sendCall(); else while (sent < calls.length) sendCall();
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
const outcomes = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).map((e) => (e.kind === 'spend' ? 'spend' : e.outcome)) : []);
const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');

/* The mock custodian for G and N: records every send it is asked to sign. */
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
const sendTx = (to, data, value = '0') => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value, data } });
const wentOut = (data) => sends.some((s) => String(s.data || '').toLowerCase() === data.toLowerCase());

/* G. swap, liquidity and position calls name a recipient */

console.log('\nG. The recipient a router, position manager or vault call names is checked\n');

/* [signature, where the recipient sits in the signature (argument, then tuple member), where a second account sits] */
const SHAPES = [
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256,uint256))', [0, 1]],
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactOutputSingle((address,address,uint24,address,uint256,uint256,uint160))', [0, 3]],
  ['exactInput((bytes,address,uint256,uint256))', [0, 1]],
  ['exactOutput((bytes,address,uint256,uint256))', [0, 1]],
  ['swapExactTokensForTokens(uint256,uint256,address[],address)', [3]],
  ['swapTokensForExactTokens(uint256,uint256,address[],address)', [3]],
  ['unwrapWETH9(uint256,address)', [1]],
  ['sweepToken(address,uint256,address)', [2]],
  ['unwrapWETH9WithFee(uint256,address,uint256,address)', [1], [3]],
  ['sweepTokenWithFee(address,uint256,address,uint256,address)', [2], [4]],
  ['swapExactTokensForTokens(uint256,uint256,address[],address,uint256)', [3]],
  ['swapTokensForExactTokens(uint256,uint256,address[],address,uint256)', [3]],
  ['swapExactETHForTokens(uint256,address[],address,uint256)', [2]],
  ['swapTokensForExactETH(uint256,uint256,address[],address,uint256)', [3]],
  ['swapExactTokensForETH(uint256,uint256,address[],address,uint256)', [3]],
  ['swapETHForExactTokens(uint256,address[],address,uint256)', [2]],
  ['swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', [3]],
  ['swapExactETHForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)', [2]],
  ['swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', [3]],
  ['addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)', [6]],
  ['addLiquidityETH(address,uint256,uint256,uint256,address,uint256)', [4]],
  ['removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)', [5]],
  ['removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)', [4]],
  ['removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', [5]],
  ['removeLiquidityETHWithPermit(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', [4]],
  ['removeLiquidityETHSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256)', [4]],
  ['removeLiquidityETHWithPermitSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', [4]],
  ['mint((address,address,uint24,int24,int24,uint256,uint256,uint256,uint256,address,uint256))', [0, 9]],
  ['collect((uint256,address,uint128,uint128))', [0, 1]],
  ['joinPool(bytes32,address,address,(address[],uint256[],bytes,bool))', [2]],
  ['exitPool(bytes32,address,address,(address[],uint256[],bytes,bool))', [2]],
  ['swap((bytes32,uint8,address,address,uint256,bytes),(address,bool,address,bool),uint256,uint256)', [1, 2]],
  ['batchSwap(uint8,(bytes32,uint256,uint256,uint256,bytes)[],address[],(address,bool,address,bool),int256[],uint256)', [3, 2]],
];
/** A value of the right ABI type for every argument: a filler address, small numbers, one-element arrays. */
function filler(p) {
  if (p.type.endsWith('[]')) return [filler({ ...p, type: p.type.slice(0, -2) })];
  if (p.type === 'tuple') return p.components.map(filler);
  if (p.type === 'address') return FILL;
  if (p.type === 'bool') return false;
  if (p.type === 'bytes') return '0x' + '77'.repeat(43); // a swap path: 43 bytes
  if (p.type === 'bytes32') return '0x' + '07'.repeat(32);
  return 7n;
}
/** Calldata for a shape with `account` where its recipient goes, and `second` where a second account goes. */
function encode([signature, path, secondPath], account, second = account) {
  const params = parseAbiParameters(signature.slice(signature.indexOf('(') + 1, -1));
  const values = params.map(filler);
  const place = (p, v) => { if (p.length === 1) values[p[0]] = v; else values[p[0]][p[1]] = v; };
  place(path, account);
  if (secondPath) place(secondPath, second);
  return toFunctionSelector('function ' + signature) + encodeAbiParameters(params, values).slice(2);
}
const nameOf = (s) => s[0].slice(0, s[0].indexOf('('));

const LISTED = ['8453:' + ROUTER];
const allowWallet = policyEnv('g-allow', { version: 1, budget: { daily: '100' }, unpriced_spends: 'allow', recipients: { allow: [WALLET] }, contracts: { allow: LISTED } }, base);
const allowBoth = policyEnv('g-both', { version: 1, budget: { daily: '100' }, recipients: { allow: [WALLET, ROUTER] }, contracts: { allow: LISTED } }, base);
const denyStranger = policyEnv('g-deny', { version: 1, recipients: { deny: [STRANGER] }, contracts: { allow: LISTED } }, base);

// every shape, paying a stranger and paying the wallet, one session each (a session runs its calls side by side)
const toStranger = SHAPES.map((s) => encode(s, STRANGER));
const toWallet = SHAPES.map((s) => encode(s, WALLET));
const rStranger = await session(toStranger.map((d) => sendTx(ROUTER, d)), allowWallet, { waitMs: 60000 });
const rWallet = await session(toWallet.map((d) => sendTx(ROUTER, d)), allowWallet, { waitMs: 60000 });

check(`the ${SHAPES.length} shapes are ${new Set(toStranger.map((d) => d.slice(0, 10))).size} different selectors`, () => {
  assert.equal(new Set(toStranger.map((d) => d.slice(0, 10))).size, SHAPES.length);
});
check('under recipients.allow, every shape that pays a stranger is refused and never reaches the signer', () => {
  const wrong = [];
  SHAPES.forEach((s, i) => {
    const t = rawText(byId(rStranger, 100 + i));
    if (!/not in recipients\.allow/.test(t) || !t.toLowerCase().includes(STRANGER.toLowerCase()) || wentOut(toStranger[i])) wrong.push(`${s[0]} (${toStranger[i].slice(0, 10)}): ${t.slice(0, 200)}`);
  });
  assert.deepEqual(wrong, []);
});
check('control: the same shapes paying the wallet go out, with nothing reserved', () => {
  const wrong = [];
  SHAPES.forEach((s, i) => { if (!wentOut(toWallet[i])) wrong.push(`${s[0]}: ${rawText(byId(rWallet, 100 + i)).slice(0, 200)}`); });
  assert.deepEqual(wrong, []);
  assert.deepEqual(outcomes(allowWallet), []);
});

const feeShapes = SHAPES.filter((s) => s[2]);
const feeCalls = feeShapes.map((s) => encode(s, WALLET, STRANGER));
const rFee = await session(feeCalls.map((d) => sendTx(ROUTER, d)), allowWallet, { waitMs: 30000 });
check('a call that pays the wallet and a fee to a stranger is refused for the fee recipient', () => {
  feeShapes.forEach((s, i) => {
    const t = rawText(byId(rFee, 100 + i));
    assert.match(t, /recipient of the fee/, `${s[0]}: ${t.slice(0, 300)}`);
    assert.ok(!wentOut(feeCalls[i]), `${s[0]} reached the signer`);
  });
});

const rDeny = await session([sendTx(ROUTER, encode(SHAPES[4], STRANGER)), sendTx(ROUTER, encode(SHAPES[2], STRANGER))], denyStranger, { waitMs: 30000 });
check('under recipients.deny alone, a swap paid to a denied address is refused (a struct behind an offset as well)', () => {
  for (const id of [100, 101]) assert.match(rawText(byId(rDeny, id)), /recipients\.deny/, rawText(byId(rDeny, id)).slice(0, 300));
});

// SwapRouter02 reads 1 as the caller and 2 as the router itself; the older router and the position manager read 0 as themselves
const ROUTER02_SINGLE = SHAPES[4];
const sentinel = (shape, n) => encode(shape, '0x' + n.toString(16).padStart(40, '0'));
const sentinelCalls = [sentinel(ROUTER02_SINGLE, 1), sentinel(ROUTER02_SINGLE, 2), sentinel(SHAPES[0], 0), sentinel(SHAPES[32], 0)];
const rSelf = await session(sentinelCalls.map((d) => sendTx(ROUTER, d)), allowWallet, { waitMs: 30000 });
const rSelfBoth = await session(sentinelCalls.slice(1).map((d) => sendTx(ROUTER, d)), allowBoth, { waitMs: 30000 });
check('a recipient word of 1 (the caller) is the wallet and goes out', () => {
  assert.ok(wentOut(sentinelCalls[0]), rawText(byId(rSelf, 100)).slice(0, 300));
});
check('a recipient word of 2 or 0 (the contract itself) is checked as the called contract: refused when it is not an allowed recipient', () => {
  for (const id of [101, 102, 103]) {
    const t = rawText(byId(rSelf, id));
    assert.match(t, /not in recipients\.allow/, t.slice(0, 300));
    assert.ok(t.toLowerCase().includes(ROUTER.toLowerCase()), t.slice(0, 300));
    assert.match(t, /the called contract itself/, t.slice(0, 300));
  }
});
check('and goes out when the operator lists the contract as a recipient too', () => {
  // the same calldata was refused above under the other policy, so count what the mock holds now
  sentinelCalls.slice(1).forEach((d, i) => assert.ok(wentOut(d), rawText(byId(rSelfBoth, 100 + i)).slice(0, 300)));
});

// the struct of exactInput sits behind an offset word; a call that moves it is refused, not read at the usual place
const movedStruct = (() => {
  const d = encode(SHAPES[6], STRANGER); // exactInput((bytes,address,uint256,uint256)) paying a stranger
  const body = d.slice(10 + 64);         // the struct as encoded
  // offset 0xa0: the words at the usual place now read as a struct paying the wallet, and the real struct follows them
  return d.slice(0, 10) + word(0xa0) + word(0x80) + pad32(WALLET) + word(7) + word(7) + body;
})();
const truncated = encode(ROUTER02_SINGLE, STRANGER).slice(0, 10 + 64 * 3); // cut before the recipient word
const rOdd = await session([sendTx(ROUTER, movedStruct), sendTx(ROUTER, truncated)], allowWallet, { waitMs: 30000 });
check('a struct moved behind a non-standard offset is refused, not read where the wallet was planted', () => {
  assert.match(rawText(byId(rOdd, 100)), /standard encoding/, rawText(byId(rOdd, 100)).slice(0, 300));
  assert.ok(!wentOut(movedStruct));
});
check('calldata cut before the recipient word is refused', () => {
  assert.match(rawText(byId(rOdd, 101)), /truncated/, rawText(byId(rOdd, 101)).slice(0, 300));
  assert.ok(!wentOut(truncated));
});

// a multicall: swap into the router's own custody, then pay the proceeds out
const multicall = (calls) => '0x5ae401dc' + encodeAbiParameters(parseAbiParameters('uint256, bytes[]'), [1900000000n, calls]).slice(2);
const UNWRAP = SHAPES[10];
const mcStranger = multicall([sentinel(ROUTER02_SINGLE, 2), encode(UNWRAP, STRANGER)]);
const mcWallet = multicall([sentinel(ROUTER02_SINGLE, 2), encode(UNWRAP, WALLET)]);
const rMc = await session([sendTx(ROUTER, mcStranger), sendTx(ROUTER, mcWallet)], allowBoth, { waitMs: 30000 });
check('inside a multicall: a swap held by the router and then unwrapped to a stranger is refused', () => {
  const t = rawText(byId(rMc, 100));
  assert.match(t, /not in recipients\.allow/, t.slice(0, 300));
  assert.match(t, /unwrapWETH9/, t.slice(0, 300));
  assert.ok(!wentOut(mcStranger));
});
check('control: the same multicall unwrapped to the wallet goes out', () => {
  assert.ok(wentOut(mcWallet), rawText(byId(rMc, 101)).slice(0, 300));
});

// what stays the operator's call: a shape that is not in the table, and no policy at all
const decrease = toFunctionSelector('function decreaseLiquidity((uint256,uint128,uint256,uint256,uint256))') + word(123) + word(10n ** 18n) + word(0) + word(0) + word(1900000000);
const rRest = await session([sendTx(ROUTER, decrease)], allowWallet, { waitMs: 30000 });
const noPolicyCall = encode(SHAPES[8], STRANGER);
const rNoPolicy = await session([sendTx(ROUTER, noPolicyCall)], base, { waitMs: 30000 });
check('control: a call that names no recipient (decreaseLiquidity) still passes at a listed contract', () => {
  assert.ok(wentOut(decrease), rawText(byId(rRest, 100)).slice(0, 300));
});
check('control: without a policy nothing is refused on this ground', () => {
  assert.ok(wentOut(noPolicyCall), rawText(byId(rNoPolicy, 100)).slice(0, 300));
});

/* N. contracts.deny and a send with no calldata */

console.log('\nN. contracts.deny binds a send with no calldata\n');

const denyWeth = policyEnv('n-deny', { version: 1, contracts: { deny: ['8453:' + WETH] } }, base);
const denyElsewhere = policyEnv('n-other-chain', { version: 1, contracts: { deny: ['1:' + WETH] } }, base);
const before = sends.length;
const rN = await session([
  sendTx(WETH, '', '1000000000000000'),
  sendTx(WETH, '0x', '0'),
  { name: 'transfer', arguments: { wallet_id: 1, to: WETH, amount: '0.001', chain_id: 8453 } },
  { name: 'simulate_transaction', arguments: { wallet_id: 1, to: WETH, value: '1000000000000000', data: '', chain_id: 8453 } },
  sendTx(WETH, '0x00', '0'),
], denyWeth, { waitMs: 30000 });
const reachedDenied = sends.slice(before).filter((s) => String(s.to || '').toLowerCase() === WETH.toLowerCase()).length;
check('send_transaction with empty calldata ("" and "0x") to a denied contract is refused', () => {
  for (const id of [100, 101]) assert.match(rawText(byId(rN, id)), /contracts\.deny/, rawText(byId(rN, id)).slice(0, 300));
});
check('the transfer tool to a denied contract is refused', () => {
  assert.match(rawText(byId(rN, 102)), /contracts\.deny/, rawText(byId(rN, 102)).slice(0, 300));
});
check('simulate_transaction reports the refusal instead of "ok"', () => {
  assert.match(rawText(byId(rN, 103)), /contracts\.deny/, rawText(byId(rN, 103)).slice(0, 400));
});
check('control: non-empty calldata to the denied contract is refused, as before; nothing reached the signer', () => {
  assert.match(rawText(byId(rN, 104)), /contracts\.deny/, rawText(byId(rN, 104)).slice(0, 300));
  assert.equal(reachedDenied, 0);
});
const mark = sends.length;
const rN2 = await session([sendTx(FILL, '', '1000')], denyWeth, { waitMs: 30000 });
const rN3 = await session([sendTx(WETH, '', '2000')], denyElsewhere, { waitMs: 30000 });
check('control: a plain send to an address that is not denied goes out', () => {
  assert.ok(sends.slice(mark).some((s) => String(s.to).toLowerCase() === FILL.toLowerCase() && String(s.value) === '1000'), rawText(byId(rN2, 100)).slice(0, 300));
});
check('control: a deny entry scoped to another chain does not refuse the send on this one', () => {
  assert.ok(sends.slice(mark).some((s) => String(s.to).toLowerCase() === WETH.toLowerCase() && String(s.value) === '2000'), rawText(byId(rN3, 100)).slice(0, 300));
});
api.close(); api.closeAllConnections?.();

/* P. the Permit2 approval made for an "upto" payment */

console.log('\nP. An "upto" payment whose Permit2 approval went out stays counted when the signature fails\n');

async function custodian({ allowance }) {
  const seen = { approvals: [], permit2: 0 };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      if (req.method === 'GET' && req.url === '/wallets/1') return res.end(JSON.stringify({ id: 1, address: WALLET }));
      if (req.method === 'POST' && req.url === '/eth-get-code') return res.end(JSON.stringify({ code: '0x' }));
      if (req.method === 'POST' && req.url === '/eth-call') {
        const isAllowance = String(body.data || '').toLowerCase().startsWith('0xdd62ed3e');
        return res.end(JSON.stringify({ result: isAllowance ? '0x' + word(allowance) : '0x' }));
      }
      if (req.method === 'POST' && req.url === '/wallets/1/send') { seen.approvals.push(body); allowance = BigInt('0x' + body.data.slice(74, 138)); /* mined at once (1.14.50) */ return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'c7'.repeat(32), chain_id: 8453 })); }
      if (req.method === 'POST' && req.url === '/wallets/1/x402/permit2') { seen.permit2++; res.statusCode = 403; return res.end(JSON.stringify({ error: 'Daily spending limit exceeded' })); }
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => { srv.close(); srv.closeAllConnections?.(); } };
}
async function paywall() {
  const srv = createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      res.statusCode = 402;
      res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'upto', network: 'base', maxAmountRequired: '600000', asset: USDC, payTo: STRANGER, maxTimeoutSeconds: 60, extra: { facilitatorAddress: '0x00000000000000000000000000000000000000FA' } }] }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}/paid`, close: () => { srv.close(); srv.closeAllConnections?.(); } };
}
const wall = await paywall();
const uptoEnv = (name, url) => policyEnv(name, { version: 1, budget: { daily: '5' } }, { AGENTWALLET_API_URL: url, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_MAX_AUTOPAY: '1', AGENTWALLET_PERMIT2_AUTO_APPROVE: '1' });
const pay = { name: 'pay_x402', arguments: { url: wall.url, wallet_id: 1 } };

const cNeeds = await custodian({ allowance: 0n });
const envNeeds = uptoEnv('p-approval', cNeeds.url);
const rNeeds = await session([pay], envNeeds, { open: true, waitMs: 40000 });
const cHas = await custodian({ allowance: 10n ** 12n });
const envHas = uptoEnv('p-no-approval', cHas.url);
const rHas = await session([pay], envHas, { open: true, waitMs: 40000 });
wall.close(); cNeeds.close(); cHas.close();

check('the approval was broadcast, the signature failed: the payment\'s line stays counted, not voided', () => {
  assert.equal(cNeeds.seen.approvals.length, 1, `approvals the custodian was asked to send: ${cNeeds.seen.approvals.length}\n${rawText(byId(rNeeds))}\n${rNeeds.stderr.slice(-600)}`);
  assert.equal(cNeeds.seen.permit2, 1);
  assert.deepEqual(outcomes(envNeeds), ['spend', 'unknown'], JSON.stringify(outcomes(envNeeds)));
});
check('the error names the approval and its transaction', () => {
  const t = rawText(byId(rNeeds));
  assert.match(t, /Daily spending limit exceeded/, t.slice(0, 400));
  assert.match(t, /Permit2 approval made for this payment was already broadcast/, t.slice(0, 600));
  assert.ok(t.includes('0x' + 'c7'.repeat(32)), t.slice(0, 600));
});
check('control: with no approval sent, a failed signature still voids the line', () => {
  assert.equal(cHas.seen.approvals.length, 0);
  assert.equal(cHas.seen.permit2, 1, rawText(byId(rHas)).slice(0, 300));
  assert.deepEqual(outcomes(envHas), ['spend', 'void'], JSON.stringify(outcomes(envHas)));
  assert.doesNotMatch(rawText(byId(rHas)), /already broadcast/);
});

/* K. the scrypt parameters an encrypted keyfile names */

console.log('\nK. A keyfile that names weak or oversized scrypt parameters is refused\n');

const PASS = 'correct horse battery';
const MATERIAL = '0x' + '11'.repeat(32); // a throwaway test key
/** A keyfile in the tool's format, sealed under whatever parameters the caller names. */
function craft({ N, r, p }, derive = true) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = derive ? scryptSync(PASS, salt, 32, { N, r, p, maxmem: 256 * 1024 * 1024 }) : randomBytes(32);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(MATERIAL, 'utf8')), c.final()]);
  return JSON.stringify({ 'agentwallet-keyfile': 1, kdf: 'scrypt', N, r, p, salt: salt.toString('base64'), cipher: 'aes-256-gcm', iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') });
}
check('control: a file the tool writes opens (N=2^17, r=8, p=1)', () => {
  const sealed = encryptKeyfile(MATERIAL, PASS, 'evm');
  const j = JSON.parse(sealed);
  assert.deepEqual([j.N, j.r, j.p], [1 << 17, 8, 1]);
  assert.equal(decryptKeyfile(sealed, PASS), MATERIAL);
});
check('control: a hand-made file at the published parameters opens', () => {
  assert.equal(decryptKeyfile(craft({ N: 1 << 17, r: 8, p: 1 }), PASS), MATERIAL);
});
check('a file sealed at N=2, r=1 is refused though its passphrase is right', () => {
  assert.throws(() => decryptKeyfile(craft({ N: 2, r: 1, p: 1 }), PASS), /weaker scrypt parameters/);
});
check('N=1024 and N=2^16 are refused, and so is r=4 at the published N', () => {
  assert.throws(() => decryptKeyfile(craft({ N: 1024, r: 8, p: 1 }), PASS), /weaker scrypt parameters/);
  assert.throws(() => decryptKeyfile(craft({ N: 1 << 16, r: 8, p: 1 }), PASS), /weaker scrypt parameters/);
  assert.throws(() => decryptKeyfile(craft({ N: 1 << 17, r: 4, p: 1 }), PASS), /weaker scrypt parameters/);
});
check('a file that asks for p=4096, or r=64, is refused before any work is done', () => {
  const t0 = Date.now();
  assert.throws(() => decryptKeyfile(craft({ N: 1 << 17, r: 8, p: 4096 }, false), PASS), /above what this tool will run/);
  assert.throws(() => decryptKeyfile(craft({ N: 1 << 17, r: 64, p: 1 }, false), PASS), /above what this tool will run/);
  assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`);
});
check('the refusal never includes the passphrase', () => {
  try { decryptKeyfile(craft({ N: 2, r: 1, p: 1 }), PASS); assert.fail('opened'); } catch (e) { assert.ok(!String(e.message).includes(PASS)); }
});

/* C. the default chain */

console.log('\nC. AGENTWALLET_CHAIN_ID is checked at startup\n');

const BAD_CHAINS = ['0x2105', '8453abc', '8453.9', '-1', 'abc', '0', '08453'];
const startup = (value) => session([], { ...base, AGENTWALLET_CHAIN_ID: value }, { waitMs: 15000 });
// one server at a time, so the file stays light on a machine short of memory
const badStarts = [];
for (const v of BAD_CHAINS) badStarts.push(await startup(v));
const goodStarts = [];
for (const v of ['8453', '1', '']) goodStarts.push(await startup(v));
check('a default chain that is not decimal digits stops the server, naming the variable', () => {
  BAD_CHAINS.forEach((v, i) => {
    const r = badStarts[i];
    assert.equal(r.code, 1, `"${v}": exit ${r.code}, ${r.stderr.slice(0, 200)}`);
    assert.match(r.stderr, /AGENTWALLET_CHAIN_ID must be a chain id in decimal digits/, `"${v}": ${r.stderr.slice(0, 200)}`);
    assert.equal(byId(r, 1), undefined, `"${v}" answered initialize`);
  });
});
check('control: 8453, 1 and a blank value start the server', () => {
  goodStarts.forEach((r, i) => assert.ok(byId(r, 1)?.result, `case ${i}: ${r.stderr.slice(0, 200)}`));
});

console.log(`\n${passed} passed, ${failed} failed`);
// Not process.exit() straight away: on Windows it can abort inside libuv while
// the HTTP clients above are still closing their sockets. Let the loop drain,
// and force the exit only if something keeps it open.
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
