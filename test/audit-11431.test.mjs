/**
 * 1.14.31 regression tests. Each section has a control that held before
 * 1.14.31 and a check that 1.14.30 does not pass.
 *
 * N. The two Permit2 nonce calls are named the right way round in the
 *    policy's refusal.
 * D. A local SPL send that names no token_decimals uses the mint's own
 *    decimals, where it used to assume 6 and refuse every other mint.
 * M. pay_x402 and quote_x402 spell the HTTP method one way: "get" or HEAD
 *    with a body is sent with no body, where fetch used to refuse it.
 * Q. quote_x402 refuses a payment in the chain's coin whose payTo is in
 *    contracts.deny, as pay_x402 does when it comes to send.
 * S. A pay_x402 call removes only its own entry from the signing gate: a
 *    fresh_authorization call that overlapped a failing one keeps its entry,
 *    and a third call waits for it and re-sends its authorization.
 * H. What an approval or an increase holds against AGENTWALLET_MAX_TX_TOKEN
 *    is kept past its five minutes until the chain has used the send's
 *    nonce.
 *
 * N, D, M, Q and S drive build/index.js in child processes that carry none
 * of this process's AGENTWALLET_* variables. H imports build/local-wallet.js
 * into this process, sets local-mode variables and moves Date.now forward:
 * keep it last.
 *
 * Every mock is on 127.0.0.1; the keys are throwaways and what they sign goes
 * to the loopback mocks only.
 *
 * Run: node test/audit-11431.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbi, parseTransaction } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { Keypair, PublicKey, Transaction } from '@solana/web3.js';
import { WebSocketServer } from 'ws';
import bs58 from 'bs58';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11431-'));
const CHAIN = 8453;
const KEY = '0x' + '1'.repeat(64); // throwaway
const ACCOUNT = privateKeyToAccount(KEY);
const WALLET = ACCOUNT.address;
const SELLER = '0x000000000000000000000000000000000000dEaD';
const DENIED = '0x000000000000000000000000000000000000bEEF';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** An environment for a child that carries none of this process's AGENTWALLET_* variables. */
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};
const withPolicy = (name, policy, env) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...env, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};

/**
 * One server process. `calls` are made one after another; an entry written
 * as { at, call } is instead sent `at` milliseconds after the first, without
 * waiting for the ones before it, and the answers come back in the order
 * the calls were listed.
 */
async function session(env, calls, { preload = false } = {}) {
  const child = spawn(process.execPath, [...(preload ? ['--import', PRELOAD] : []), INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  const write = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  child.stdin.on('error', () => {});
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let m;
      try { m = JSON.parse(line); } catch { continue; }
      if (m.method === 'elicitation/create' && m.id !== undefined) write({ jsonrpc: '2.0', id: m.id, result: { action: 'cancel' } });
      else if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((r) => child.on('exit', r));
  const call = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, resolve);
    write({ jsonrpc: '2.0', id: n, method, params });
    setTimeout(() => { if (pending.has(n)) { pending.delete(n); resolve({ error: { message: 'no answer in 45 s; stderr: ' + stderr.slice(-400) } }); } }, 45000);
  });
  const text = (r) => String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r));
  await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  let out;
  if (calls.some((c) => c.at !== undefined)) {
    out = await Promise.all(calls.map(async (c) => { await sleep(c.at); return text(await call('tools/call', c.call)); }));
  } else {
    out = [];
    for (const c of calls) out.push(text(await call('tools/call', c)));
  }
  child.kill();
  await exited;
  return { out, stderr };
}

/* A loopback custodian for the plain hosted sections: every POST is recorded. */
const posts = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST') posts.push({ url: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: CHAIN, result: '0x' } : { id: 1, address: WALLET }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });

/* A loopback node for the local-mode children: it never mines and records what it is handed. */
const raws = [];
const node = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const msg = JSON.parse(body);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + CHAIN.toString(16));
        case 'eth_getTransactionCount': return ok('0x0');
        case 'eth_estimateGas': return ok('0x5208');
        case 'eth_getBalance': return ok('0x8ac7230489e80000');
        case 'eth_getCode': return ok('0x');
        case 'eth_gasPrice': case 'eth_maxPriorityFeePerGas': return ok('0x3b9aca00');
        case 'eth_feeHistory': return ok({ oldestBlock: '0x1', baseFeePerGas: ['0x3b9aca00', '0x3b9aca00'], gasUsedRatio: [0.5], reward: [['0x3b9aca00']] });
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0x3b9aca00', gasLimit: '0x1c9c380', timestamp: '0x1', transactions: [] });
        case 'eth_call': return ok('0x');
        case 'eth_sendRawTransaction': { const tx = parseTransaction(m.params[0]); raws.push({ to: String(tx.to).toLowerCase(), value: tx.value ?? 0n }); return ok(keccak256(m.params[0])); }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const local = (extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });

/* One paywall for M, Q and S. It records what each request carried. */
const hits = [];
const paywall = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const paid = Boolean(req.headers['x-payment'] || req.headers['payment-signature']);
    hits.push({ method: req.method, url: req.url, body: raw, paid });
    res.setHeader('content-type', 'application/json');
    if (req.url.startsWith('/echo')) return res.end(JSON.stringify({ ok: true }));
    const m = req.url.match(/^\/price\/(native|usdc)\/(\d+)\/(0x[0-9a-fA-F]{40})/);
    if (!m) { res.statusCode = 404; return res.end('{}'); }
    if (paid) return res.end(JSON.stringify({ paid: true }));
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: m[2], asset: m[1] === 'usdc' ? USDC : '', payTo: m[3], resource: `http://127.0.0.1:${paywall.address().port}${req.url}` }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const at = (path) => `http://127.0.0.1:${paywall.address().port}${path}`;
const hitsFor = (tag) => hits.filter((h) => h.url.includes(tag));

/* N. the names of the two Permit2 nonce calls */

console.log('\nN. The Permit2 nonce calls are named the right way round\n');

await check('the selectors are what the names hash to', () => {
  assert.equal(keccak256(new TextEncoder().encode('invalidateUnorderedNonces(uint256,uint256)')).slice(0, 10), '0x3ff9dcb1');
  assert.equal(keccak256(new TextEncoder().encode('invalidateNonces(address,address,uint48)')).slice(0, 10), '0x65d9723c');
});
const sendTx = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data } });
const postsBeforeN = posts.length;
const nRun = await session(withPolicy('n', { version: 1, budget: { daily: '100' } }, hosted()), [
  sendTx(PERMIT2, '0x3ff9dcb1' + word(0) + word(1)),
  sendTx(PERMIT2, '0x65d9723c' + addr(USDC) + addr(SELLER) + word(1)),
  sendTx(PERMIT2, '0xcc53287f' + word(32) + word(0)),
]);
await check('under a policy each is refused under its own name', () => {
  assert.match(nRun.out[0], /selector 0x3ff9dcb1 aimed at Permit2 is Permit2 invalidateUnorderedNonces, which/, nRun.out[0] + nRun.stderr);
  assert.match(nRun.out[1], /selector 0x65d9723c aimed at Permit2 is Permit2 invalidateNonces, which/, nRun.out[1]);
});
await check('control: another Permit2 call keeps its name, and none of the three reached the custodian', () => {
  assert.match(nRun.out[2], /selector 0xcc53287f aimed at Permit2 is Permit2 lockdown, which/, nRun.out[2]);
  assert.equal(posts.length - postsBeforeN, 0, JSON.stringify(posts.slice(postsBeforeN)));
});

/* D. a local SPL send with no token_decimals */

console.log('\nD. A local SPL send that names no decimals uses the mint\'s own\n');

const SOL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SOL_ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const ATA_RENT = (128 + 165) * 6960;
const solKey = Keypair.generate();
const mint9 = Keypair.generate().publicKey.toBase58(); // a mint with 9 decimals
const recipient = Keypair.generate().publicKey.toBase58();
const destAta = PublicKey.findProgramAddressSync(
  [new PublicKey(recipient).toBuffer(), new PublicKey(SOL_TOKEN_PROGRAM).toBuffer(), new PublicKey(mint9).toBuffer()],
  new PublicKey(SOL_ATA_PROGRAM),
)[0].toBase58();
const mintAccount = (parsed) => ({
  data: parsed
    ? { program: 'spl-token', parsed: { type: 'mint', info: { decimals: 9, supply: '1000000000000', isInitialized: true, mintAuthority: null, freezeAuthority: null } }, space: 82 }
    : [Buffer.alloc(82).toString('base64'), 'base64'],
  executable: false, lamports: 1461600, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 82,
});
const tokenAccount = () => ({ data: [Buffer.alloc(165).toString('base64'), 'base64'], executable: false, lamports: ATA_RENT, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 165 });
const solBroadcasts = [];
const solRpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const slot = { context: { slot: 1 } };
    if (method === 'getGenesisHash') return reply({ result: SOL_GENESIS });
    if (method === 'getAccountInfo') {
      if (params[0] === mint9) return reply({ result: { ...slot, value: mintAccount(params[1]?.encoding === 'jsonParsed') } });
      if (params[0] === destAta) return reply({ result: { ...slot, value: tokenAccount() } });
      return reply({ result: { ...slot, value: null } });
    }
    if (method === 'getMinimumBalanceForRentExemption') return reply({ result: ATA_RENT });
    if (method === 'getLatestBlockhash') return reply({ result: { ...slot, value: { blockhash: bs58.encode(Buffer.alloc(32, 7)), lastValidBlockHeight: 1000 } } });
    if (method === 'getBlockHeight') return reply({ result: 10 });
    if (method === 'getSignatureStatuses') return reply({ result: { ...slot, value: [{ slot: 1, confirmations: 1, err: null, confirmationStatus: 'confirmed' }] } });
    if (method === 'sendTransaction') {
      const tx = Transaction.from(Buffer.from(params[0], 'base64'));
      solBroadcasts.push(bs58.encode(tx.signature));
      return reply({ result: bs58.encode(tx.signature) });
    }
    return reply({ error: { code: -32601, message: `mock: ${method} not served` } });
  });
});
await new Promise((r) => solRpc.listen(0, '127.0.0.1', r));
const solWs = new WebSocketServer({ host: '127.0.0.1', port: solRpc.address().port + 1 });
await new Promise((r) => solWs.once('listening', r));
solWs.on('connection', (socket) => socket.on('message', (m) => {
  const { id, method } = JSON.parse(String(m));
  socket.send(JSON.stringify({ jsonrpc: '2.0', id, result: method === 'signatureSubscribe' ? 1 : true }));
  if (method === 'signatureSubscribe') setTimeout(() => socket.send(JSON.stringify({ jsonrpc: '2.0', method: 'signatureNotification', params: { result: { context: { slot: 2 }, value: { err: null } }, subscription: 1 } })), 20);
}));
const solEnv = cleanEnv({
  AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(solKey.secretKey)), AGENTWALLET_SOLANA_RPC_900: `http://127.0.0.1:${solRpc.address().port}`,
  AGENTWALLET_API_URL: 'http://127.0.0.1:9',
});
const splSend = (value, decimals) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 900, to: recipient, value, token_mint: mint9, ...(decimals === undefined ? {} : { token_decimals: decimals }) } });

const dNone = await session(solEnv, [splSend('1000')]);
const dNoneSent = solBroadcasts.length;
const dRight = await session(solEnv, [splSend('1001', 9)]);
const dRightSent = solBroadcasts.length - dNoneSent;
const dWrong = await session(solEnv, [splSend('1002', 6)]);
const dWrongSent = solBroadcasts.length - dNoneSent - dRightSent;
await check('a 9-decimal mint sent with no token_decimals is signed and broadcast', () => {
  assert.doesNotMatch(dNone.out[0], /decimals 6 was passed/, dNone.out[0]);
  assert.equal(dNoneSent, 1, dNone.out[0] + dNone.stderr.slice(-600));
});
await check('control: the same send with token_decimals 9 goes out as before', () => {
  assert.equal(dRightSent, 1, dRight.out[0] + dRight.stderr.slice(-600));
});
await check('control: a caller who names the wrong decimals is still refused, and nothing is broadcast', () => {
  assert.match(dWrong.out[0], /decimals 6 was passed but .* has 9 decimals/, dWrong.out[0]);
  assert.equal(dWrongSent, 0);
});
solWs.close();
solRpc.closeAllConnections?.();
solRpc.close();

/* M. one spelling of the HTTP method */

console.log('\nM. "get" or HEAD with a body is sent without the body\n');

const quote = (url, extra = {}) => ({ name: 'quote_x402', arguments: { url, ...extra } });
const pay = (url, extra = {}) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1, ...extra } });
const BODY = '{"item":"a"}';
const mRun = await session(local(), [
  quote(at('/echo?m=q-get'), { method: 'get', body: BODY }),
  quote(at('/echo?m=q-head'), { method: 'HEAD', body: BODY }),
  pay(at('/echo?m=p-get'), { method: 'get', body: BODY }),
  pay(at('/echo?m=p-head'), { method: 'head', body: BODY }),
  pay(at('/echo?m=p-post'), { method: 'post', body: BODY }),
  quote(at('/echo?m=q-put'), { method: 'PUT', body: BODY }),
], { preload: true });
await check('quote_x402 with method "get" and a body reaches the endpoint as a GET with no body', () => {
  assert.doesNotMatch(mRun.out[0], /cannot have body|TypeError/i, mRun.out[0]);
  assert.equal(json(mRun.out[0])?.status, 200, mRun.out[0] + mRun.stderr.slice(-400));
  assert.deepEqual(hitsFor('m=q-get').map((h) => [h.method, h.body]), [['GET', '']]);
});
await check('and so does HEAD, in either spelling, from both tools', () => {
  assert.doesNotMatch(mRun.out[1] + mRun.out[3], /cannot have body|TypeError/i, mRun.out[1] + mRun.out[3]);
  assert.deepEqual(hitsFor('m=q-head').map((h) => [h.method, h.body]), [['HEAD', '']]);
  assert.deepEqual(hitsFor('m=p-head').map((h) => [h.method, h.body]), [['HEAD', '']]);
});
await check('pay_x402 with method "get" and a body reaches the endpoint as a GET with no body', () => {
  assert.doesNotMatch(mRun.out[2], /cannot have body|TypeError/i, mRun.out[2]);
  assert.deepEqual(hitsFor('m=p-get').map((h) => [h.method, h.body]), [['GET', '']]);
});
await check('control: a POST in lower case and a PUT still carry their body', () => {
  assert.deepEqual(hitsFor('m=p-post').map((h) => [h.method, h.body]), [['POST', BODY]]);
  assert.deepEqual(hitsFor('m=q-put').map((h) => [h.method, h.body]), [['PUT', BODY]]);
});

/* Q. quote_x402 and a payTo in contracts.deny */

console.log('\nQ. quote_x402 refuses a payment in the chain\'s coin to a contract in contracts.deny\n');

const WEI = '100000000000000'; // 0.0001 of the chain's coin
const denyPolicy = (name) => withPolicy(name, { version: 1, native_budget: { [CHAIN]: { daily: '1' } }, contracts: { deny: [`${CHAIN}:${DENIED}`] } }, local({ AGENTWALLET_AUTOPAY_ASSETS: 'native' }));
const qRun = await session(denyPolicy('q-quote'), [
  quote(at(`/price/native/${WEI}/${DENIED}?t=q1`)),
  quote(at(`/price/native/${WEI}/${SELLER}?t=q2`)),
], { preload: true });
const rawsBeforeQ = raws.length;
const qPay = await session(denyPolicy('q-pay'), [pay(at(`/price/native/${WEI}/${DENIED}?t=q3`))], { preload: true });
await check('the quote says the payment would not be made, and why', () => {
  const q = json(qRun.out[0]);
  assert.ok(q, qRun.out[0] + qRun.stderr.slice(-400));
  assert.equal(q.would_pay, false, qRun.out[0]);
  assert.ok(q.refusals.some((r) => /contracts\.deny/.test(r)), JSON.stringify(q.refusals));
});
await check('control: the same price to a recipient that is not denied would be paid', () => {
  const q = json(qRun.out[1]);
  assert.equal(q?.would_pay, true, qRun.out[1]);
  assert.deepEqual(q.refusals, []);
});
await check('pay_x402 refuses the same payment by the same rule, signs nothing and delivers nothing', () => {
  assert.match(qPay.out[0], /contracts\.deny/, qPay.out[0] + qPay.stderr.slice(-400));
  assert.equal(raws.length - rawsBeforeQ, 0, 'the node was handed a transfer');
  assert.equal(hitsFor('t=q3').filter((h) => h.paid).length, 0);
  const r = json(qPay.out[0]);
  assert.ok(r && r.payment_made === false && r.policy_refusal === true, qPay.out[0]);
});

/* S. the signing gate and a fresh_authorization call */

console.log('\nS. A call that leaves the signing gate removes only its own entry\n');

/* A custodian whose signing answers are slow: the first asks 600 ms and returns no signature, the second 1500 ms. */
const TYPES = { TransferWithAuthorization: [
  { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
  { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
] };
const signing = [];
const apiS = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', async () => {
    res.setHeader('content-type', 'application/json');
    if (req.method !== 'POST' || !/\/x402\/authorize$/.test(req.url)) return res.end(JSON.stringify({ id: 1, address: WALLET }));
    const b = JSON.parse(raw);
    const n = signing.push(b.nonce);
    if (n === 1) { await sleep(600); return res.end(JSON.stringify({ error: 'the signer is busy' })); }
    if (n === 2) await sleep(1500);
    const signature = await ACCOUNT.signTypedData({
      domain: { name: b.name, version: b.version, chainId: Number(b.chain_id), verifyingContract: b.asset },
      types: TYPES, primaryType: 'TransferWithAuthorization',
      message: { from: WALLET, to: b.to, value: BigInt(b.value), validAfter: BigInt(b.valid_after), validBefore: BigInt(b.valid_before), nonce: b.nonce },
    });
    res.end(JSON.stringify({ signature }));
  });
});
await new Promise((r) => apiS.listen(0, '127.0.0.1', r));
const hostedS = cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${apiS.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/` });
const priced = at(`/price/usdc/10000/${SELLER}?t=s1`); // 0.01 USDC
const sRun = await session(hostedS, [
  { at: 0, call: pay(priced) },                                  // signs first; its signer answers late with no signature
  { at: 250, call: pay(priced, { fresh_authorization: true }) }, // does not wait; still signing when the first one leaves
  { at: 1100, call: pay(priced) },                               // arrives after the first has left and before the second is done
], { preload: true });
await check('the first call fails with nothing signed, and the fresh call pays', () => {
  assert.match(sRun.out[0], /did not return a valid authorization signature/, sRun.out[0] + sRun.stderr.slice(-400));
  const second = json(sRun.out[1]);
  assert.ok(second, sRun.out[1]);
  assert.equal(second.payment_made, true, sRun.out[1]);
  assert.equal(second.authorization_reused, false);
});
await check('the third call waits for the fresh one and re-sends its authorization: two signing requests, not three', () => {
  const third = json(sRun.out[2]);
  assert.ok(third, sRun.out[2]);
  assert.equal(third.authorization_reused, true, sRun.out[2]);
  assert.equal(signing.length, 2, `the custodian was asked to sign ${signing.length} times`);
});
const before = signing.length;
const sControl = await session(hostedS, [
  { at: 0, call: pay(at(`/price/usdc/10000/${SELLER}?t=s2`)) },
  { at: 150, call: pay(at(`/price/usdc/10000/${SELLER}?t=s2`)) },
], { preload: true });
await check('control: two plain calls for one purchase still share one signature', () => {
  const [a, b] = sControl.out.map(json);
  assert.ok(a && b, sControl.out.join('\n'));
  assert.equal(signing.length - before, 1);
  assert.deepEqual([a.authorization_reused, b.authorization_reused].sort(), [false, true]);
});
for (const s of [api, apiS, paywall, node]) { s.closeAllConnections?.(); s.close(); }

/* H. an allowance hold past its five minutes. Sets local-mode variables and moves the clock: keep last. */

console.log('\nH. What a pending approval holds against the token cap is kept until the chain has used its nonce\n');

const ERC20 = parseAbi(['function increaseAllowance(address,uint256) returns (bool)', 'function approve(address,uint256) returns (bool)']);
const hex64 = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const chain = { mined: 5, countFails: false, allowance: new Map(), broadcasts: [], hashes: new Set() }; // five transactions mined before the test starts
const nodeH = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') {
      if (rpc.params[1] === 'latest') return chain.countFails ? reply({ error: { code: -32000, message: 'mock: the count is not available' } }) : reply({ result: '0x' + chain.mined.toString(16) });
      return reply({ result: '0x' + (5 + chain.broadcasts.length).toString(16) }); // pending: everything handed to the node
    }
    if (rpc.method === 'eth_estimateGas') return reply({ result: '0x186a0' });
    if (rpc.method === 'eth_sendRawTransaction') { chain.broadcasts.push(parseTransaction(rpc.params[0])); chain.hashes.add(keccak256(rpc.params[0])); return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_getTransactionByHash') return reply({ result: chain.hashes.has(rpc.params[0]) ? { hash: rpc.params[0], blockNumber: null } : null }); // asked since 1.14.46
    if (rpc.method === 'eth_call') {
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return reply({ result: hex64(6) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: hex64(chain.allowance.get(String(rpc.params[0].to).toLowerCase()) ?? 0n) });
      return reply({ result: '0x' });
    }
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => nodeH.listen(0, '127.0.0.1', r));
process.env.AGENTWALLET_PRIVATE_KEY = KEY;
process.env.AGENTWALLET_MAX_TX_TOKEN = '1'; // 1,000,000 base units at 6 decimals
process.env[`AGENTWALLET_RPC_${CHAIN}`] = `http://127.0.0.1:${nodeH.address().port}/`;
delete process.env.AGENTWALLET_POLICY;
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
const { localSend } = await import('../build/local-wallet.js');

const realNow = Date.now;
let skew = 0;
Date.now = () => realNow() + skew;
const SIX_MINUTES = 6 * 60 * 1000;
const CAP = 1000000n;
const FEES = { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' };
let tokenNo = 0;
const nextToken = () => '0x' + (0xe0 + ++tokenNo).toString(16).padStart(40, '0'); // outside the registry; the mock answers 6 decimals
const inc = (n) => encodeFunctionData({ abi: ERC20, functionName: 'increaseAllowance', args: [SELLER, n] });
const approve = (n) => encodeFunctionData({ abi: ERC20, functionName: 'approve', args: [SELLER, n] });
const outcome = async (p) => { try { const r = await p; return { sent: true, message: JSON.stringify(r) }; } catch (e) { return { sent: false, message: String(e.message) }; } };
const lastNonce = () => chain.broadcasts.at(-1).nonce;

const tokenA = nextToken();
await check('control: inside the five minutes a second increase is refused on the total, as before', async () => {
  assert.equal((await outcome(localSend(CHAIN, tokenA, 0n, inc(CAP), FEES))).sent, true);
  const next = await outcome(localSend(CHAIN, tokenA, 0n, inc(CAP), FEES));
  assert.equal(next.sent, false, next.message);
  assert.match(next.message, /standing allowance of 2000000 .* does not show yet/);
});
await check('six minutes later the first increase is still not mined: a second cap-sized increase is still refused', async () => {
  skew += SIX_MINUTES;
  const sentBefore = chain.broadcasts.length;
  const next = await outcome(localSend(CHAIN, tokenA, 0n, inc(CAP), FEES));
  assert.equal(next.sent, false, 'a second cap-sized increase was signed behind a pending one: ' + next.message.slice(0, 200));
  assert.match(next.message, /standing allowance of 2000000 .* until its transaction is mined/);
  assert.equal(chain.broadcasts.length, sentBefore);
});
await check('once it is mined the node\'s own figure is what counts: one more unit is refused, with no word of a pending send', async () => {
  chain.mined = lastNonce() + 1;
  chain.allowance.set(tokenA, CAP);
  const next = await outcome(localSend(CHAIN, tokenA, 0n, inc(1n), FEES));
  assert.equal(next.sent, false, next.message);
  assert.match(next.message, /standing allowance of 1000001 /);
  assert.doesNotMatch(next.message, /does not show yet/);
});
await check('a send whose nonce the chain used without raising the allowance (it failed there, or was replaced) is let go', async () => {
  const token = nextToken();
  assert.equal((await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES))).sent, true);
  skew += SIX_MINUTES;
  chain.mined = lastNonce() + 1; // the nonce is used; the allowance on chain is still 0
  const next = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  assert.equal(next.sent, true, next.message);
});
await check('a mined count the node will not give keeps the hold', async () => {
  const token = nextToken();
  assert.equal((await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES))).sent, true);
  const nonce = lastNonce();
  skew += SIX_MINUTES;
  chain.mined = nonce + 1;
  chain.countFails = true;
  const blind = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  chain.countFails = false;
  assert.equal(blind.sent, false, 'signed without knowing whether the earlier increase was mined: ' + blind.message.slice(0, 200));
  assert.match(blind.message, /standing allowance of 2000000 /);
  const seen = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES)); // the count is back, and the allowance on chain is 0
  assert.equal(seen.sent, true, seen.message);
});
await check('a pending approve holds its amount past the five minutes too', async () => {
  const token = nextToken();
  assert.equal((await outcome(localSend(CHAIN, token, 0n, approve(CAP), FEES))).sent, true);
  skew += SIX_MINUTES;
  const next = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  assert.equal(next.sent, false, 'a cap-sized increase was signed behind a pending cap-sized approve: ' + next.message.slice(0, 200));
  assert.match(next.message, /standing allowance of 2000000 /);
});
await check('control: a send refused before it took a nonce gives its hold back at once', async () => {
  const token = nextToken();
  const tooDear = await outcome(localSend(CHAIN, token, 0n, inc(CAP), { gas: '100000', maxFeePerGas: '900000000000000', maxPriorityFeePerGas: '1' }));
  assert.equal(tooDear.sent, false, tooDear.message);
  assert.match(tooDear.message, /AGENTWALLET_MAX_FEE_NATIVE/);
  const next = await outcome(localSend(CHAIN, token, 0n, inc(CAP), FEES));
  assert.equal(next.sent, true, next.message);
});
Date.now = realNow;
nodeH.closeAllConnections?.();
nodeH.close();

/* SUMMARY */

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
