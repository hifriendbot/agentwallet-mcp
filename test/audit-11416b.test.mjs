/**
 * 1.14.16 regression tests for the second report received against 1.14.15
 * (reported privately 2026-11-28). Two of its six findings were the deny-list
 * and increaseApproval findings already covered by audit-11416.test.mjs and
 * allowance-total-cap.test.mjs; the rest are here.
 *
 * A. A policy with per_host ceilings and no budget defaulted unpriced_spends
 *    to "allow", so a native or non-registry x402 payment to a host with a
 *    dollar ceiling went out uncounted. The default is "refuse" whenever the
 *    policy sets a budget or a per_host entry.
 * B. The hosted 402 auto-pay retried the original request through api(), which
 *    reserved the same send a second time; and a host the policy refuses left
 *    its hourly auto-pay slot taken.
 * C. Local Solana: a broadcast the node did not answer cleanly voided the
 *    reservation although the signed transaction had reached the node; and the
 *    recipient's token account was read twice, once for the policy and once
 *    for the signer, so an account closed in between had its rent paid with
 *    nothing reserved.
 * D. A priced shape that names its token in the calldata (Aave Pool.withdraw)
 *    was accepted at any contract, so one selector reached every contract
 *    under unknown_calls "refuse". The contract called must be listed.
 *
 * Run: node test/audit-11416b.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, PublicKey, Transaction, SendTransactionError } from '@solana/web3.js';
import { WebSocketServer } from 'ws';
import bs58 from 'bs58';

const { parsePolicy, describePolicy, perHostRules } = await import('../build/policy.js');
const { Ledger } = await import('../build/ledger.js');
const solana = await import('../build/local-solana.js');

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11416b-'));
const DEAD_API = 'http://127.0.0.1:1';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEAD = '0x000000000000000000000000000000000000dEaD';
const OTHER = '0x00000000000000000000000000000000000000A1';
const STRANGER = '0xcacacacacacacacacacacacacacacacacacacaca';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';

function callTools(calls, env, { waitMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['build/index.js'], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    calls.forEach((c, i) => send({ jsonrpc: '2.0', id: 100 + i, method: 'tools/call', params: c }));
    const want = calls.length;
    const answered = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length >= want;
    const poll = setInterval(() => { if (answered()) { clearInterval(poll); child.kill(); } }, 50);
    const timer = setTimeout(() => { child.kill(); }, waitMs);
    child.on('exit', (code) => {
      clearTimeout(timer); clearInterval(poll);
      const responses = out.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      resolve({ responses, stderr: err, code });
    });
    child.on('error', reject);
  });
}
const byId = (r, id = 100) => r.responses.find((x) => x.id === id);
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp ?? null);
const textOf = (resp) => { try { return JSON.parse(resp?.result?.content?.[0]?.text); } catch { return null; } };
const one = (call, env, waitMs = 8000) => callTools([call], env, { waitMs });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerOf = (env) => new Ledger(env.AGENTWALLET_LEDGER);

/**
 * A loopback API host that meters /send and /sign: a request with no payment
 * proof is answered 402 with `accept`; the fee payment (X-AGW-SKIP-X402) and
 * the retried request (X-PAYMENT) are answered and counted.
 */
async function meteredApi(accept) {
  const seen = { fees: [], sends: [], signs: [] };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      const m = /^\/wallets\/1\/(send|sign)$/.exec(req.url);
      if (req.method === 'POST' && m) {
        if (req.headers['x-agw-skip-x402'] === 'true') { seen.fees.push(body); return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'fe'.repeat(32), chain_id: 8453 })); }
        if (!req.headers['x-payment']) { res.statusCode = 402; return res.end(JSON.stringify({ error: 'metered route', x402Version: 1, accepts: [accept] })); }
        if (m[1] === 'send') { seen.sends.push(body); return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'bb'.repeat(32), chain_id: 8453 })); }
        seen.signs.push(body);
        return res.end(JSON.stringify({ success: true, signed_tx: '0xdead', chain_id: 8453 }));
      }
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}
const hostedEnv = (url, extra = {}) => ({ AGENTWALLET_API_URL: url, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', ...extra });

/* A. per_host without a budget */

console.log('\nA. a per_host ceiling refuses what it cannot price, with or without a budget\n');

const lp = (policy) => ({ policy: parsePolicy(JSON.stringify(policy)), path: '/x/policy.json', hash: null, ledgerPath: null });
check('spend_policy\'s default for unpriced_spends: refuse under a budget or a per_host entry, allow otherwise, and the operator\'s own word wins', () => {
  assert.equal(describePolicy(lp({ version: 1, per_host: { 'api.example.com': { daily: '0.50' } } })).unpriced_spends, 'refuse');
  assert.equal(describePolicy(lp({ version: 1, per_host: { '*.example.com': { per_payment: '0.10' } } })).unpriced_spends, 'refuse');
  assert.equal(describePolicy(lp({ version: 1, budget: { daily: '1' } })).unpriced_spends, 'refuse');
  assert.equal(describePolicy(lp({ version: 1, recipients: { deny: [OTHER] } })).unpriced_spends, 'allow');
  assert.equal(describePolicy(lp({ version: 1, native_budget: { 8453: { daily: '1' } } })).unpriced_spends, 'allow');
  assert.equal(describePolicy(lp({ version: 1, per_host: { 'api.example.com': { daily: '0.50' } }, unpriced_spends: 'allow' })).unpriced_spends, 'allow');
});
check('the ledger refuses an unpriced spend to a host with a ceiling, and does not refuse one that names no host', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { daily: '0.50' } } }));
  const L = new Ledger(join(dir, 'a-unit-ledger.jsonl'));
  const native = (host) => ({ tool: 't', mode: 'hosted', wallet: '1', chainId: 8453, asset: '', assetLabel: 'ETH', raw: '250000000000000000', decimals: 18, usd: null, to: DEAD, host, resource: null, method: 'native' });
  const limits = (host) => ({ usd: p.budget, native: undefined, hosts: host ? perHostRules(p, host) : [], unpriced: 'refuse' });
  assert.match(L.check(native('api.example.com'), limits('api.example.com')).reason, /the dollar ceiling per_host\["api\.example\.com"\] cannot price; refused/); // worded for the host since 1.14.17
  assert.equal(L.check(native('other.example.org'), limits('other.example.org')).ok, true, 'a host with no entry has no ceiling to protect');
  assert.equal(L.check(native(null), limits(null)).ok, true, 'a plain transfer is not an x402 payment');
});

const nativeFee = { scheme: 'exact', network: 'base', maxAmountRequired: '250000000000000000', asset: '', payTo: DEAD }; // 0.25 ETH
const apiA = await meteredApi(nativeFee);
const envA = hostedEnv(apiA.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1', AGENTWALLET_AUTOPAY_ASSETS: 'native' });
const signCall = { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, value: '0', data: '' } };
const perHostOnly = policyEnv('a-per-host', { version: 1, per_host: { '127.0.0.1': { daily: '0.50' } } }, envA);
const perHostAllow = policyEnv('a-per-host-allow', { version: 1, per_host: { '127.0.0.1': { daily: '0.50' } }, unpriced_spends: 'allow' }, envA);
const perHostNative = policyEnv('a-per-host-native', { version: 1, per_host: { '127.0.0.1': { daily: '0.50' } }, native_budget: { 8453: { daily: '0.3' } } }, envA);
const listsOnly = policyEnv('a-lists', { version: 1, recipients: { deny: [OTHER] } }, envA);

const aReport = await one({ name: 'spend_policy', arguments: {} }, perHostOnly);
const aRefused = await one(signCall, perHostOnly, 15000);
const feesAfterRefused = apiA.seen.fees.length;
const aAllowed = await one(signCall, perHostAllow, 15000);
const feesAfterAllowed = apiA.seen.fees.length;
const aNative1 = await one(signCall, perHostNative, 15000);
const aNative2 = await one(signCall, perHostNative, 15000);
const feesAfterNative = apiA.seen.fees.length;
const aLists = await one(signCall, listsOnly, 15000);
const feesAfterLists = apiA.seen.fees.length;
apiA.close();

check('a per_host-only policy reports unpriced_spends "refuse"', () => {
  const sp = textOf(byId(aReport));
  assert.ok(sp, rawText(byId(aReport)) + aReport.stderr);
  assert.equal(sp.policy.unpriced_spends, 'refuse');
});
check('a native 402 fee to a host with a dollar ceiling is refused, and nothing is paid', () => {
  assert.match(rawText(byId(aRefused)), /the dollar ceiling per_host\["127\.0\.0\.1"\] cannot price; refused/, rawText(byId(aRefused)));
  assert.equal(feesAfterRefused, 0, 'no fee may reach the custodian');
  assert.equal(ledgerOf(perHostOnly).spentNative(8453).daily, 0n);
});
check('control: the same policy with unpriced_spends "allow" pays it, as the operator asked', () => {
  assert.match(rawText(byId(aAllowed)), /autopay_payment/, rawText(byId(aAllowed)));
  assert.equal(feesAfterAllowed - feesAfterRefused, 1);
});
// Until 1.14.17 native_budget for the chain let this fee through, counted
// there. A dollar ceiling on the host is not answered by a budget in the coin
// (reported privately 2026-11-30): the host is refused the coin unless
// unpriced_spends is "allow". test/audit-11417.test.mjs covers the rule and
// its controls.
check('since 1.14.17: native_budget for the chain does not stand in for the host\'s dollar ceiling; the fee is refused both times', () => {
  assert.match(rawText(byId(aNative1)), /the dollar ceiling per_host\["127\.0\.0\.1"\] cannot price; refused/, rawText(byId(aNative1)));
  assert.match(rawText(byId(aNative2)), /the dollar ceiling per_host\["127\.0\.0\.1"\] cannot price; refused/, rawText(byId(aNative2)));
  assert.equal(feesAfterNative - feesAfterAllowed, 0);
});
check('control: a policy with no budget and no per_host entry still lets a native fee through', () => {
  assert.match(rawText(byId(aLists)), /autopay_payment/, rawText(byId(aLists)));
  assert.equal(feesAfterLists - feesAfterNative, 1);
});

/* B. hosted 402 auto-pay: one reservation, and a refused host keeps no slot */

console.log('\nB. the hosted 402 auto-pay reserves the send once\n');

const usdcFee = { scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC_BASE, payTo: DEAD }; // 0.01 USDC
const apiB = await meteredApi(usdcFee);
const envB = hostedEnv(apiB.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1' });
const sendOneUsdc = { name: 'transfer_token', arguments: { wallet_id: 1, chain_id: 8453, token: USDC_BASE, to: DEAD, amount: '1' } };
const tight = policyEnv('b-tight', { version: 1, budget: { daily: '1.50' } }, envB);
const bSend = await one(sendOneUsdc, tight, 15000);
const bFees = apiB.seen.fees.length;
const bSends = apiB.seen.sends.length;
const bList = await one({ name: 'list_payments', arguments: { limit: 10 } }, tight);
const bSecond = await one(sendOneUsdc, tight, 15000);
const bFeesAfterSecond = apiB.seen.fees.length;
const deniedHost = policyEnv('b-denied-host', { version: 1, budget: { daily: '5' }, hosts: { deny: ['127.0.0.1'] } }, { ...envB, AGENTWALLET_MAX_AUTOPAY_PER_HOUR: '1' });
const feesBeforeDenied = apiB.seen.fees.length;
const bDenied = await callTools([sendOneUsdc, sendOneUsdc], deniedHost, { waitMs: 15000 });
const feesAfterDenied = apiB.seen.fees.length;
apiB.close();

check('a 1.00 send with a 0.01 fee goes out under a 1.50 daily budget: the fee is paid and the retried send reaches the custodian', () => {
  assert.match(rawText(byId(bSend)), /autopay_payment/, rawText(byId(bSend)));
  assert.match(rawText(byId(bSend)), /0xbbbb/);
  assert.equal(bFees, 1);
  assert.equal(bSends, 1);
});
check('the ledger holds two lines for it, the send and the fee, and 1.01 spent', () => {
  const lines = textOf(byId(bList)).payments;
  assert.equal(lines.length, 2, JSON.stringify(lines));
  assert.deepEqual(lines.map((p) => p.usd).sort(), ['0.01', '1']);
  for (const p of lines) assert.equal(p.outcome, 'broadcast', JSON.stringify(p));
  assert.equal(ledgerOf(tight).spentUsd().daily, 1_010_000_000_000_000_000n);
});
check('control: a second 1.00 send is refused by the budget before any fee is paid', () => {
  assert.match(rawText(byId(bSecond)), /daily budget of 1\.50 would be exceeded/, rawText(byId(bSecond)));
  assert.equal(bFeesAfterSecond, 1);
});
check('a host the policy refuses takes no hourly auto-pay slot: both calls are refused for the host, neither for the count', () => {
  for (const id of [100, 101]) {
    assert.match(rawText(byId(bDenied, id)), /x402 auto-pay refused: policy denies host 127\.0\.0\.1/, rawText(byId(bDenied, id)));
    assert.doesNotMatch(rawText(byId(bDenied, id)), /already made in the last hour/);
  }
  assert.equal(feesAfterDenied, feesBeforeDenied, 'nothing was paid');
  assert.equal(ledgerOf(deniedHost).spentUsd().daily, 0n, 'both reserved sends were released');
});

/* C. local Solana */

console.log('\nC. local Solana: an unanswered broadcast stays counted, and the token account is read once\n');

check('a broadcast failure is classified by what it proves', () => {
  const f = solana.classifyBroadcastFailure;
  assert.equal(typeof f, 'function', 'classifyBroadcastFailure is exported');
  assert.equal(f(new SendTransactionError({ action: 'simulate', signature: '', transactionMessage: 'Transaction simulation failed', logs: [] })), 'refused');
  assert.equal(f(new Error('403 Forbidden: bad api key')), 'refused');
  assert.equal(f(new Error('429 Too Many Requests: slow down')), 'refused');
  assert.equal(f(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })), 'never-sent');
  assert.equal(f(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } })), 'never-sent');
  assert.equal(f(new Error('502 Bad Gateway: upstream')), 'unknown');
  assert.equal(f(new Error('504 Gateway Timeout: ')), 'unknown');
  assert.equal(f(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } })), 'unknown');
  assert.equal(f(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' })), 'unknown');
  assert.equal(f(new Error('Expected the value to satisfy a union of `type | type`')), 'unknown', 'an answer web3.js could not parse');
  assert.equal(f('a string'), 'unknown');
});

const SOL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SOL_ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const ATA_RENT = (128 + 165) * 6960;
const solKey = Keypair.generate();
const mint = Keypair.generate().publicKey.toBase58();
const recipient = Keypair.generate().publicKey.toBase58();
const destAta = PublicKey.findProgramAddressSync(
  [new PublicKey(recipient).toBuffer(), new PublicKey(SOL_TOKEN_PROGRAM).toBuffer(), new PublicKey(mint).toBuffer()],
  new PublicKey(SOL_ATA_PROGRAM),
)[0].toBase58();
const mintAccount = (parsed) => ({
  data: parsed
    ? { program: 'spl-token', parsed: { type: 'mint', info: { decimals: 0, supply: '1000', isInitialized: true, mintAuthority: null, freezeAuthority: null } }, space: 82 }
    : [Buffer.alloc(82).toString('base64'), 'base64'],
  executable: false, lamports: 1461600, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 82,
});
const tokenAccount = () => ({ data: [Buffer.alloc(165).toString('base64'), 'base64'], executable: false, lamports: ATA_RENT, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 165 });

// What the node does with a broadcast, and what it says about the recipient's token account on each read.
const node = { send: 'ok', ata: () => null, ataReads: 0, broadcasts: [] };
const solRpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const slot = { context: { slot: 1 } };
    if (method === 'getGenesisHash') return reply({ result: SOL_GENESIS });
    if (method === 'getAccountInfo') {
      if (params[0] === mint) return reply({ result: { ...slot, value: mintAccount(params[1]?.encoding === 'jsonParsed') } });
      if (params[0] === destAta) { node.ataReads++; return reply({ result: { ...slot, value: node.ata(node.ataReads) } }); }
      return reply({ result: { ...slot, value: null } });
    }
    if (method === 'getMinimumBalanceForRentExemption') return reply({ result: ATA_RENT });
    if (method === 'getLatestBlockhash') return reply({ result: { ...slot, value: { blockhash: bs58.encode(Buffer.alloc(32, 7)), lastValidBlockHeight: 1000 } } });
    if (method === 'getBlockHeight') return reply({ result: 10 });
    if (method === 'getSignatureStatuses') return reply({ result: { ...slot, value: [{ slot: 1, confirmations: 1, err: null, confirmationStatus: 'confirmed' }] } });
    if (method === 'sendTransaction') {
      const tx = Transaction.from(Buffer.from(params[0], 'base64'));
      node.broadcasts.push({ signature: bs58.encode(tx.signature), createsAta: tx.instructions.some((ix) => ix.programId.toBase58() === SOL_ATA_PROGRAM) });
      if (node.send === '502') { res.statusCode = 502; return res.end('Bad Gateway'); }
      if (node.send === 'preflight') return reply({ error: { code: -32002, message: 'Transaction simulation failed: Attempt to debit an account but found no record of a prior credit.', data: { err: 'AccountNotFound', logs: [] } } });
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
const solBase = {
  AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(solKey.secretKey)), AGENTWALLET_SOLANA_RPC_900: `http://127.0.0.1:${solRpc.address().port}`,
  AGENTWALLET_API_URL: DEAD_API, AGENTWALLET_MAX_TX_SOL: '0.01', AGENTWALLET_TOKEN_RISK: '0',
};
const solSend = { name: 'transfer', arguments: { wallet_id: 1, chain_id: 900, to: recipient, amount: '0.008' } };
const splSend = { name: 'transfer_token', arguments: { wallet_id: 1, chain_id: 900, token: mint, to: recipient, amount: '1' } };
const payments = { name: 'list_payments', arguments: { limit: 10 } };

// A 502 after the node was handed the signed transaction.
const lost = policyEnv('c-502', { version: 1, native_budget: { 900: { daily: '0.01' } } }, solBase);
node.send = '502';
const cLost = await one(solSend, lost, 20000);
const lostBroadcast = node.broadcasts.at(-1);
const cLostList = await one(payments, lost);
const cLostAgain = await one(solSend, lost, 20000);
const broadcastsAfterLost = node.broadcasts.length;
// The node's own refusal: a JSON-RPC error from its preflight simulation.
const refusedByNode = policyEnv('c-preflight', { version: 1, native_budget: { 900: { daily: '0.01' } } }, solBase);
node.send = 'preflight';
const cPreflight = await one(solSend, refusedByNode, 20000);
const cPreflightList = await one(payments, refusedByNode);
node.send = 'ok';

// The recipient's token account is there for the first read and closed before the next.
const tiny = { version: 1, native_budget: { 900: { daily: '0.0001' } }, assets: { allow: ['900:' + mint] } };
const closed = policyEnv('c-closed', tiny, solBase);
node.ataReads = 0;
node.ata = (n) => (n === 1 ? tokenAccount() : null);
const broadcastsBeforeClosed = node.broadcasts.length;
const cClosed = await one(splSend, closed, 20000);
const broadcastsAfterClosed = node.broadcasts.length;
const cClosedList = await one(payments, closed);
// Controls: the account exists throughout; and the account is missing throughout, with a budget that holds its rent.
const exists = policyEnv('c-exists', tiny, solBase);
node.ata = () => tokenAccount();
const cExists = await one(splSend, exists, 20000);
const existsBroadcast = node.broadcasts.at(-1);
const missing = policyEnv('c-missing', { version: 1, native_budget: { 900: { daily: '0.003' } }, assets: { allow: ['900:' + mint] } }, solBase);
node.ata = () => null;
const broadcastsBeforeMissing = node.broadcasts.length;
const cMissing = await one(splSend, missing, 20000);
const missingBroadcast = node.broadcasts.length > broadcastsBeforeMissing ? node.broadcasts.at(-1) : null;
solWs.close();
solRpc.close();

check('a SOL transfer the node took and answered 502 stays counted against native_budget, and the error carries the signature', () => {
  const t = rawText(byId(cLost));
  assert.ok(lostBroadcast, 'the signed transaction reached the node');
  assert.ok(t.includes(lostBroadcast.signature), t);
  assert.match(t, /MAY be live/);
  assert.equal(ledgerOf(lost).spentNative(900).daily, 8_000_000_000_000_000n, 'the 0.008 SOL stays in the daily sum');
  const line = textOf(byId(cLostList)).payments[0];
  assert.equal(line.outcome, 'unknown', JSON.stringify(line));
});
check('so a retry that would pass the budget only because the first was forgotten is refused before it is signed', () => {
  assert.match(rawText(byId(cLostAgain)), /native_budget\.900 daily budget of 0\.01 would be exceeded/, rawText(byId(cLostAgain)));
  assert.equal(broadcastsAfterLost, 1, 'the retry was not broadcast');
});
check('control: a transaction the node refused in its preflight simulation never went out, and its reservation is released', () => {
  const t = rawText(byId(cPreflight));
  assert.match(t, /refused by the node|Simulation failed/i, t);
  assert.doesNotMatch(t, /MAY be live/);
  assert.equal(ledgerOf(refusedByNode).spentNative(900).daily, 0n);
  assert.equal(textOf(byId(cPreflightList)).payments[0].outcome, 'void');
});
check('a token account closed between the policy\'s reading and the signer\'s is not created on unreserved rent: the send is refused, nothing is signed', () => {
  const t = rawText(byId(cClosed));
  assert.match(t, /token account/i, t);
  assert.match(t, /Nothing was signed/);
  assert.equal(broadcastsAfterClosed, broadcastsBeforeClosed, 'nothing was broadcast');
  assert.equal(ledgerOf(closed).spentNative(900).daily, 0n);
  for (const p of textOf(byId(cClosedList)).payments) assert.equal(p.outcome, 'void', JSON.stringify(p));
});
check('control: a send to an account that exists goes out with no create instruction and no rent', () => {
  assert.match(rawText(byId(cExists)), /"signature"/, rawText(byId(cExists)));
  assert.equal(existsBroadcast.createsAta, false);
  assert.equal(ledgerOf(exists).spentNative(900).daily, 0n);
});
check('control: a send to a recipient with no account creates it, and the rent is on the ledger', () => {
  assert.match(rawText(byId(cMissing)), /"signature"/, rawText(byId(cMissing)));
  assert.equal(missingBroadcast?.createsAta, true);
  assert.equal(ledgerOf(missing).spentNative(900).daily, BigInt(ATA_RENT) * 10n ** 9n);
});

/* D. a token named in the calldata does not vouch for the contract called */

console.log('\nD. Aave Pool.withdraw is priced only at a contract the operator listed\n');

const sends = [];
const apiD = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST' && req.url.startsWith('/wallets/')) sends.push({ path: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: 8453 } : { ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
  });
});
await new Promise((r) => apiD.listen(0, '127.0.0.1', r));
const envD = hostedEnv(`http://127.0.0.1:${apiD.address().port}`);
const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const aaveWithdraw = (asset, amt, to) => '0x69328dec' + pad32(asset) + word(amt) + pad32(to);
const permit2Approve = (token, spender, amt) => '0x87517c45' + pad32(token) + pad32(spender) + word(amt) + word(4102444800n);
const send = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to, value: '0', data } });

const budgetOnly = policyEnv('d-budget', { version: 1, budget: { daily: '5' } }, envD);
const listed = policyEnv('d-listed', { version: 1, budget: { daily: '5' }, contracts: { allow: ['8453:' + STRANGER] } }, envD);
const listedElsewhere = policyEnv('d-listed-chain-1', { version: 1, budget: { daily: '5' }, contracts: { allow: ['1:' + STRANGER] } }, envD);
const open = policyEnv('d-open', { version: 1, budget: { daily: '5' }, unknown_calls: 'allow' }, envD);

const dZero = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 0, DEAD)), budgetOnly);
const dAmount = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), budgetOnly);
const dOtherChain = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), listedElsewhere);
const dSim = await one({ name: 'simulate_transaction', arguments: { wallet_id: 1, to: STRANGER, value: '0', data: aaveWithdraw(USDC_BASE, 0, DEAD), chain_id: 8453 } }, budgetOnly);
const sendsAfterRefused = sends.length;
const dListed = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), listed);
const dOpen = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), open);
const dNoPolicy = await one(send(STRANGER, aaveWithdraw(USDC_BASE, 1000000, DEAD)), envD);
const dPermit2 = await one(send(PERMIT2, permit2Approve(USDC_BASE, DEAD, 1000000)), budgetOnly);
const dListedReport = await one({ name: 'list_payments', arguments: { limit: 5 } }, listed);
apiD.close();

check('Pool.withdraw aimed at a contract the policy does not list is refused, whatever amount it names', () => {
  for (const r of [dZero, dAmount, dOtherChain]) {
    assert.match(rawText(byId(r)), /contracts\.allow/, rawText(byId(r)));
    assert.match(rawText(byId(r)), /Nothing was signed/);
    assert.doesNotMatch(rawText(byId(r)), /tx_hash/);
  }
});
check('simulate_transaction reports the same refusal', () => {
  const s = textOf(byId(dSim));
  assert.ok(s, rawText(byId(dSim)));
  assert.equal(s.ok, false);
  assert.match(s.policy, /contracts\.allow/);
});
check('none of the refused calls reached the custodian', () => {
  assert.equal(sendsAfterRefused, 0, JSON.stringify(sends));
});
check('controls: the same call goes out when the pool is in contracts.allow, under unknown_calls "allow", and with no policy', () => {
  for (const [name, r] of [['listed', dListed], ['unknown_calls allow', dOpen], ['no policy', dNoPolicy]]) assert.match(rawText(byId(r)), /tx_hash/, `${name}: ${rawText(byId(r))}`);
});
check('control: at a listed pool it is still priced as a transfer of the token it names', () => {
  const line = textOf(byId(dListedReport)).payments[0];
  assert.equal(line.usd, '1', JSON.stringify(line));
  assert.equal(String(line.asset).toLowerCase(), USDC_BASE.toLowerCase());
});
check('control: Permit2 is known by its address and needs no listing', () => {
  assert.match(rawText(byId(dPermit2)), /tx_hash/, rawText(byId(dPermit2)));
});

console.log(`\naudit-11416b: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
