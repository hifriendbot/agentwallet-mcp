/**
 * 1.14.42 regression tests: local Solana signing, and node errors in results.
 * Each section has controls that held before.
 *
 * B. A node that answers a broadcast with "already been processed" has seen
 *    that transaction, so the spend stays counted, the error names the
 *    signature, and an identical pay_x402 sends no second transfer.
 * S. No part of a configured RPC URL's path, query value or user and
 *    password reaches a tool result, and the rest of the node's words do.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11442d.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair, PublicKey, SendTransactionError, Transaction } from '@solana/web3.js';
import { WebSocketServer } from 'ws';
import bs58 from 'bs58';

const { classifyBroadcastFailure } = await import('../build/local-solana.js');

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11442d-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const SOL_KEY = Keypair.fromSeed(Buffer.alloc(32, 0x42)); // the same, for Solana
const SOL_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SOL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SOL_ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const PAYEE = '0x5555555555555555555555555555555555555555';
const ORACLE = '0x420000000000000000000000000000000000000f';
const DEAD_API = 'http://127.0.0.1:9';

/* What the RPC URLs below hold and no result may repeat. */
const PATH_KEY = 'pathsegmentkeyABCDEFGHIJKLMNOPQRSTUVWXYZ';
const QUERY_KEY = 'queryvaluekeyabcdefghijklmnopqrstuvwxyz0';
const RPC_USER = 'n0de0perat0r';
const RPC_PASS = 'n0dep4ssphr4se';
const SECRETS = [PATH_KEY, QUERY_KEY, RPC_USER, RPC_PASS];
/** Not even a piece of one: any eight characters in a row count. */
const holdsNoSecret = (text, what = 'result') => {
  for (const s of SECRETS) for (let i = 0; i + 8 <= s.length; i++) {
    assert.ok(!String(text).includes(s.slice(i, i + 8)), `the ${what} repeats part of the RPC URL (${s.slice(i, i + 8)}...): ${String(text).slice(0, 900)}`);
  }
};

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_API_URL: DEAD_API, ...extra };
};
const policyEnv = (name, pol, extra = {}) => {
  const file = join(dir, `${name}.json`);
  const ledger = join(dir, `${name}-ledger.jsonl`);
  writeFileSync(file, JSON.stringify({ version: 1, ...pol }));
  return { env: cleanEnv({ AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: ledger, ...extra }), ledger };
};
const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);

/** One server; `call` returns a tool's text, so a mock can be changed between two calls. */
async function open(env, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = json(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (m && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    }
  });
  const exited = new Promise((r) => child.on('exit', r));
  const ask = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 30000).unref();
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
  });
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  return { call: (tool) => ask('tools/call', tool), close: async () => { child.kill(); await exited; } };
}

/* A Solana node. `node.send` is how it answers a broadcast; `node.read` how it fails a read. */
const FRESH = Keypair.generate().publicKey.toBase58();  // no token account
const SELLER = Keypair.generate().publicKey.toBase58(); // has one
const ataOf = (owner) => PublicKey.findProgramAddressSync(
  [new PublicKey(owner).toBuffer(), new PublicKey(SOL_TOKEN_PROGRAM).toBuffer(), new PublicKey(SOL_USDC).toBuffer()],
  new PublicKey(SOL_ATA_PROGRAM),
)[0].toBase58();
const SELLER_ATA = ataOf(SELLER);
const PROCESSED = 'Transaction simulation failed: This transaction has already been processed';
const node = { send: 'ok', read: null, broadcasts: [], tries: 0, hashes: 0 };
const sendErrors = {
  processed: { code: -32002, message: PROCESSED, data: { accounts: null, err: 'AlreadyProcessed', logs: [], unitsConsumed: 0 } },
  funds: { code: -32002, message: 'Transaction simulation failed: Attempt to debit an account but found no record of a prior credit.', data: { err: 'AccountNotFound', logs: [] } },
  blockhash: { code: -32002, message: 'Transaction simulation failed: Blockhash not found', data: { err: 'BlockhashNotFound', logs: [] } },
};
const solNode = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const http = (status, text) => { res.statusCode = status; res.end(text); };
    const slot = { context: { slot: 1 } };
    if (node.read && method !== 'sendTransaction') return node.read({ http, reply, url: req.url });
    if (method === 'getGenesisHash') return reply({ result: SOL_GENESIS });
    if (method === 'getAccountInfo') {
      const account = (space, lamports) => ({ data: [Buffer.alloc(space).toString('base64'), 'base64'], executable: false, lamports, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space });
      return reply({ result: { ...slot, value: params[0] === SOL_USDC ? account(82, 1461600) : params[0] === SELLER_ATA ? account(165, 2039280) : null } });
    }
    if (method === 'getMinimumBalanceForRentExemption') return reply({ result: 2039280 });
    // A new blockhash each time, so a second transfer is a second transaction.
    if (method === 'getLatestBlockhash') return reply({ result: { ...slot, value: { blockhash: bs58.encode(Buffer.alloc(32, ++node.hashes)), lastValidBlockHeight: 1000 } } });
    if (method === 'getBlockHeight') return reply({ result: 10 });
    if (method === 'getSignatureStatuses') return reply({ result: { ...slot, value: [{ slot: 1, confirmations: 1, err: null, confirmationStatus: 'confirmed' }] } });
    if (method === 'sendTransaction') {
      const signature = bs58.encode(Transaction.from(Buffer.from(params[0], 'base64')).signature);
      if (!node.broadcasts.includes(signature)) node.broadcasts.push(signature);
      node.tries++;
      if (node.send === '429-then-processed') return node.tries === 1 ? http(429, 'slow down') : reply({ error: sendErrors.processed });
      if (sendErrors[node.send]) return reply({ error: sendErrors[node.send] });
      if (typeof node.send === 'function') return node.send({ http, reply, url: req.url });
      if (/^\d+$/.test(node.send)) return http(Number(node.send), 'no answer for this one');
      return reply({ result: signature });
    }
    reply({ error: { code: -32601, message: `mock: ${method} not served` } });
  });
});
// The confirmation socket is one port above the node's.
let solWs;
for (let tries = 0; ; tries++) {
  await new Promise((r) => solNode.listen(0, '127.0.0.1', r));
  solWs = new WebSocketServer({ host: '127.0.0.1', port: solNode.address().port + 1 });
  const ok = await new Promise((r) => { solWs.once('listening', () => r(true)); solWs.once('error', () => r(false)); });
  if (ok) break;
  if (tries > 10) throw new Error('no two free ports in a row');
  await new Promise((r) => solNode.close(r));
}
solWs.on('connection', (socket) => socket.on('message', (m) => {
  const { id, method } = JSON.parse(String(m));
  socket.send(JSON.stringify({ jsonrpc: '2.0', id, result: method === 'signatureSubscribe' ? 1 : true }));
  if (method === 'signatureSubscribe') setTimeout(() => socket.send(JSON.stringify({ jsonrpc: '2.0', method: 'signatureNotification', params: { result: { context: { slot: 2 }, value: { err: null } }, subscription: 1 } })), 20);
}));
const SOL_HOST = `127.0.0.1:${solNode.address().port}`;
const SOL_URL = `http://${SOL_HOST}/v2/${PATH_KEY}?api-key=${QUERY_KEY}`;
const solEnv = (extra = {}) => ({ AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(SOL_KEY.secretKey)), AGENTWALLET_SOLANA_RPC: SOL_URL, ...extra });

/* A paywall that asks for 0.25 USDC on Solana until a payment header arrives. */
const receipts = [];
const paywall = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    const path = req.url.split('?')[0];
    res.setHeader('content-type', 'application/json');
    const header = req.headers['x-payment'] || req.headers['payment-signature'];
    if (header) { receipts.push({ path, txHash: json(Buffer.from(String(header), 'base64').toString('utf8'))?.payload?.txHash }); return res.end(JSON.stringify({ ok: true })); }
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'solana', maxAmountRequired: '250000', asset: SOL_USDC, payTo: path.startsWith('/fresh') ? FRESH : SELLER, maxTimeoutSeconds: 300 }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const WALL = `http://127.0.0.1:${paywall.address().port}`;
const pay = (path, extra = {}) => ({ name: 'pay_x402', arguments: { url: WALL + path, wallet_id: 0, ...extra } });
const quote = (path) => ({ name: 'quote_x402', arguments: { url: WALL + path } });
const payments = { name: 'list_payments', arguments: { limit: 50 } };
const receiptsCsv = { name: 'export_receipts', arguments: { format: 'csv' } };
const receiptsJsonl = { name: 'export_receipts', arguments: { format: 'jsonl' } };
const solTransfer = { name: 'transfer', arguments: { wallet_id: 0, chain_id: 900, to: FRESH, amount: '0.008' } };

console.log('\nB. A broadcast the node says it has already processed\n');
{
  const refusal = (transactionMessage, more = {}, action = 'simulate') => Object.assign(new SendTransactionError({ action, signature: '', transactionMessage, logs: [] }), more);
  await check('the node\'s "already been processed" leaves the outcome unknown, for a preflight and for a send', () => {
    assert.equal(classifyBroadcastFailure(refusal(PROCESSED)), 'unknown');
    assert.equal(classifyBroadcastFailure(refusal(PROCESSED, {}, 'send')), 'unknown');
    assert.equal(classifyBroadcastFailure(refusal(PROCESSED.toUpperCase())), 'unknown', 'in any case');
  });
  await check('the same words in the message alone, or in transactionMessage alone', () => {
    assert.equal(classifyBroadcastFailure(refusal(undefined, { message: PROCESSED })), 'unknown', 'message');
    assert.equal(classifyBroadcastFailure(refusal(PROCESSED, { message: 'Simulation failed.' })), 'unknown', 'transactionMessage');
  });
  await check('the err value AlreadyProcessed in the text', () => {
    assert.equal(classifyBroadcastFailure(refusal('Transaction simulation failed: AlreadyProcessed')), 'unknown', 'text');
  });
  await check('control: an ordinary preflight failure and an HTTP 4xx are refusals', () => {
    for (const m of [sendErrors.funds.message, sendErrors.blockhash.message, 'Transaction simulation failed: Error processing Instruction 0: custom program error: 0x1']) assert.equal(classifyBroadcastFailure(refusal(m)), 'refused', m);
    assert.equal(classifyBroadcastFailure(refusal('Transaction simulation failed', { data: { err: 'BlockhashNotFound', logs: [] } })), 'refused');
    assert.equal(classifyBroadcastFailure(new Error('403 Forbidden: bad api key')), 'refused');
    assert.equal(classifyBroadcastFailure(new Error('429 Too Many Requests: slow down')), 'refused');
  });
  await check('control: a 5xx and a reset are unknown, a refused connection was never sent', () => {
    assert.equal(classifyBroadcastFailure(new Error('502 Bad Gateway: upstream')), 'unknown');
    assert.equal(classifyBroadcastFailure(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } })), 'unknown');
    assert.equal(classifyBroadcastFailure(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } })), 'never-sent');
  });

  // End to end: the first call meets the node's answer, the second finds a node that takes everything.
  const p = policyEnv('b', { budget: { daily: '100' }, native_budget: { 900: { daily: '0.01' } } }, solEnv());
  const s = await open(p.env, { preload: true });
  const twice = async (path, mode) => {
    const mark = node.broadcasts.length;
    const paid = receipts.length;
    Object.assign(node, { send: mode, tries: 0 });
    const first = await s.call(pay(path));
    node.send = 'ok';
    const line = json(await s.call(payments))?.payments?.[0];
    const second = await s.call(pay(path));
    return { first, second, line, sigs: node.broadcasts.slice(mark), receipts: receipts.slice(paid) };
  };
  const kept = (r) => {
    assert.ok(r.sigs.length >= 1, r.first.slice(0, 400));
    assert.ok(r.first.includes(r.sigs[0]), `the error names the signature: ${r.first.slice(0, 500)}`);
    assert.equal(r.line?.outcome, 'unknown', JSON.stringify(r.line));
    assert.equal(r.sigs.length, 1, `${r.sigs.length} transfers were sent for one purchase: ${r.second.slice(0, 400)}`);
    assert.deepEqual(r.receipts.map((x) => x.txHash), [r.sigs[0]], 'the endpoint was handed the first transfer as the receipt');
  };
  const released = (r) => {
    assert.equal(r.line?.outcome, 'void', JSON.stringify(r.line));
    assert.equal(r.sigs.length, 2, r.second.slice(0, 400));
    assert.equal(json(r.second)?.payment_made, true, r.second.slice(0, 400));
    assert.equal(json(r.second)?.tx_hash, r.sigs[1]);
  };
  let r = await twice('/processed', 'processed');
  await check('pay_x402: the spend stays counted, the error names the signature, and an identical call sends no second transfer', () => kept(r));
  r = await twice('/retried', '429-then-processed');
  await check('the same when a rate-limited broadcast is tried again and the node has it by then', () => kept(r));
  r = await twice('/bad-gateway', '502');
  await check('control: a 502 keeps the spend counted, and an identical call sends no second transfer', () => kept(r));
  for (const [path, mode, what] of [['/funds', 'funds', 'no funds'], ['/blockhash', 'blockhash', 'Blockhash not found'], ['/forbidden', '403', 'HTTP 403']]) {
    r = await twice(path, mode);
    await check(`control: a transfer the node refused is released, and the next call pays (${what})`, () => released(r));
  }

  const mark = node.broadcasts.length;
  node.send = 'processed';
  const one = await s.call(solTransfer);
  node.send = 'ok';
  const two = await s.call(solTransfer);
  await s.close();
  await check('transfer: the amount stays in the budget, so a repeat above what is left is refused', () => {
    assert.ok(one.includes(node.broadcasts[mark]), one.slice(0, 500));
    assert.match(two, /native_budget/, two.slice(0, 400));
    assert.equal(node.broadcasts.length - mark, 1);
  });
}

console.log('\nS. What a node says reaches a result without the RPC URL\'s secrets\n');
{
  /* Solana: the quote reads the recipient's token account. */
  let s = await open(cleanEnv(solEnv()), { preload: true });
  const quoted = async (read) => { node.read = read; const text = await s.call(quote('/fresh')); node.read = null; return text; };
  const echoes = [
    ['the request path', ({ http, url }) => http(404, `The requested URL ${url.split('?')[0]} was not found on this server`), /requested URL .*was not found on this server/],
    ['the path segment alone', ({ http }) => http(401, `Must be authenticated: ${PATH_KEY} is not a known app`), /Must be authenticated/],
    ['the query value alone', ({ reply }) => reply({ error: { code: -32000, message: `invalid api key ${QUERY_KEY}, access denied` } }), /invalid api key .*access denied/],
    ['the whole URL', ({ http }) => http(403, `no access to ${SOL_URL} for this origin`), /no access to .* for this origin/],
  ];
  for (const [what, read, useful] of echoes) {
    const text = await quoted(read);
    await check(`quote_x402: a node that repeats ${what} does not put it in the refusals`, () => {
      assert.equal(json(text)?.would_pay, false, text.slice(0, 500));
      assert.match(String(json(text)?.refusals?.join(' ')), useful, text.slice(0, 500));
      holdsNoSecret(text);
    });
  }
  let text = await quoted(({ http }) => http(503, 'the node is catching up'));
  await check('control: the quote still says why the read failed', () => {
    assert.equal(json(text)?.would_pay, false);
    assert.match(String(json(text)?.refusals?.join(' ')), /503.*the node is catching up/, text.slice(0, 500));
  });
  text = await quoted(null);
  await check('control: a node that answers is quoted as payable, with the rent', () => {
    assert.equal(json(text)?.would_pay, true, text.slice(0, 500));
    assert.match(String(json(text)?.token_account_rent), /0\.00203928/);
  });
  node.read = echoes[0][1];
  text = [await s.call(pay('/fresh')), await s.call({ name: 'get_balance', arguments: { wallet_id: 0, chain_id: 900 } })];
  node.read = null;
  await check('control: a payment and a balance read that fail the same way repeat nothing', () => {
    for (const t of text) { assert.match(t, /was not found on this server/, t.slice(0, 400)); holdsNoSecret(t); }
  });
  await s.close();

  s = await open(cleanEnv(solEnv({ AGENTWALLET_SOLANA_RPC: SOL_URL.replace('://', `://${RPC_USER}:${RPC_PASS}@`) })), { preload: true });
  text = await s.call(quote('/fresh'));
  await s.close();
  await check('quote_x402: an RPC URL with a user and password in it is not repeated when the request cannot be built', () => {
    assert.equal(json(text)?.would_pay, false, text.slice(0, 500));
    assert.match(text, /credentials/i, text.slice(0, 500));
    holdsNoSecret(text);
  });

  /* The ledger lines of a Solana transfer. `long` puts the key where the text is cut. */
  const long = (keyAt) => ({ http }) => http(503, 'x'.repeat(keyAt) + `/v2/${PATH_KEY} has no backend`);
  const lines = async (name, send) => {
    const p = policyEnv(name, { native_budget: { 900: { daily: '1' } } }, solEnv());
    const c = await open(p.env);
    node.send = send;
    const out = [await c.call(solTransfer)];
    node.send = 'ok';
    for (const t of [payments, receiptsCsv, receiptsJsonl]) out.push(await c.call(t));
    await c.close();
    return { out, last: ledgerOf(p.ledger).at(-1) };
  };
  let r = await lines('s-short', ({ http, url }) => http(503, `no backend for ${url}`));
  await check('control: a failed transfer, list_payments and both exports repeat the node\'s words without the key', () => {
    assert.equal(r.last?.outcome, 'unknown', JSON.stringify(r.last));
    for (const t of r.out) { assert.match(t, /no backend for/, t.slice(0, 600)); holdsNoSecret(t); }
  });
  r = await lines('s-refused', ({ http, url }) => http(401, `no access for ${url}`));
  await check('control: the same for a transfer the node refused, whose line is void', () => {
    assert.equal(r.last?.outcome, 'void', JSON.stringify(r.last));
    for (const t of r.out) { assert.match(t, /no access for/, t.slice(0, 600)); holdsNoSecret(t); }
  });
  r = await lines('s-long', long(145)); // "503 Service Unavailable: " is 25 more, and the text was cut at 200
  await check('a key that lies where a long node answer is cut leaves no first half in the error, list_payments or the exports', () => {
    assert.equal(r.last?.outcome, 'unknown', JSON.stringify(r.last));
    for (const t of r.out) { assert.match(t, /503/, t.slice(0, 600)); holdsNoSecret(t); }
  });
}
{
  /* EVM: a node on Base that fails the reads named in `evmFail`. */
  let evmFail = {};
  const evm = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const msg = JSON.parse(raw);
      const one = (m) => {
        const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
        const oracle = m.method === 'eth_call' && String(m.params[0]?.to || '').toLowerCase() === ORACLE;
        const why = evmFail[oracle ? 'oracle' : m.method];
        if (why) return { jsonrpc: '2.0', id: m.id, error: { code: 3, message: `execution reverted: ${why}` } };
        switch (m.method) {
          case 'eth_chainId': return ok('0x2105');
          case 'eth_getTransactionCount': return ok('0x0');
          case 'eth_getCode': return ok(String(m.params[0]).toLowerCase() === ORACLE ? '0x6080' : '0x');
          case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
          case 'eth_estimateGas': return ok('0x5208');
          case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
          case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
          case 'eth_call': return ok(oracle ? '0x' + '0'.repeat(64) : '0x');
          default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
        }
      };
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
    });
  });
  await new Promise((r) => evm.listen(0, '127.0.0.1', r));
  const p = policyEnv('s-evm', { native_budget: { 8453: { daily: '1' } } }, { AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `http://127.0.0.1:${evm.address().port}/v2/${PATH_KEY}?api-key=${QUERY_KEY}` });
  const s = await open(p.env);
  const dry = { name: 'simulate_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id: 8453, value: '0' } };
  const send = { name: 'send_transaction', arguments: { wallet_id: 0, to: PAYEE, chain_id: 8453, value: '1' } };
  const failing = async (fail, ...calls) => { evmFail = fail; const out = []; for (const c of calls) out.push(await s.call(c)); evmFail = {}; return out; };

  let out = await failing({}, dry);
  await check('control: the dry run answers ok on a node that serves every read', () => assert.equal(json(out[0])?.ok, true, out[0].slice(0, 500)));
  out = await failing({ eth_estimateGas: `no app at /v2/${PATH_KEY} or ${QUERY_KEY}, sorry` }, dry);
  await check('control: simulate_transaction gives the node\'s reason without the key', () => {
    assert.match(String(json(out[0])?.refusal), /no app at .* sorry/, out[0].slice(0, 700));
    holdsNoSecret(out[0]);
  });
  out = await failing({ eth_sendRawTransaction: `no app at /v2/${PATH_KEY}, sorry` }, send, payments, receiptsCsv, receiptsJsonl);
  await check('control: a failed EVM broadcast and its ledger line repeat no key', () => {
    assert.equal(ledgerOf(p.ledger).at(-1)?.outcome, 'unknown', out[0].slice(0, 500));
    for (const t of out) holdsNoSecret(t);
  });
  out = await failing({ eth_estimateGas: 'x'.repeat(425) + `/v2/${PATH_KEY} is unknown` }, dry); // the text was cut at 500
  await check('simulate_transaction: a key that lies where a long reason is cut leaves no first half', () => {
    assert.match(String(json(out[0])?.refusal), /reverted/i, out[0].slice(0, 700));
    holdsNoSecret(out[0]);
  });
  out = await failing({ oracle: 'x'.repeat(130) + `/v2/${PATH_KEY} is unknown` }, send, payments, receiptsCsv, receiptsJsonl); // and here at 200
  await check('a fee oracle error cut the same way leaves none in the error, list_payments or the exports', () => {
    assert.equal(ledgerOf(p.ledger).at(-1)?.outcome, 'void', out[0].slice(0, 500));
    for (const t of out) { assert.match(t, /fee oracle could not be read/, t.slice(0, 600)); holdsNoSecret(t); }
  });
  await s.close();
  evm.closeAllConnections(); evm.close();
}

for (const c of solWs.clients) c.terminate();
solWs.close(); solNode.closeAllConnections(); solNode.close(); paywall.closeAllConnections(); paywall.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
