/**
 * 1.14.49 regression tests: what is said and kept after a send whose outcome
 * is not known.
 *
 * S. Local Solana: a transaction the node reports as failed on chain, or as
 *    expired, stays counted, and the error says which of the two it was and
 *    when sending again is no second transfer. A node that cannot answer for
 *    the status does not stop the server after the broadcast.
 * P. pay_x402 after such a send: the hash is still the receipt and nothing
 *    more is paid on an identical call, and every answer names the way to pay
 *    again.
 * H. Hosted: a success answer with nothing usable in it is said to be unknown
 *    on a send and on a sign, never "not sent".
 * A. The automatic payment of the API host's own 402 says the same.
 * M. The marker carries what the node reported.
 *
 * Every mock is on 127.0.0.1; the keys are throwaway ones.
 *
 * Run: node test/audit-11449-live.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair, Transaction } from '@solana/web3.js';
import bs58 from 'bs58';
import { WebSocketServer } from 'ws';
import * as marker from '../build/maybe-live.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11449-live-'));
const json = (t) => { try { return JSON.parse(t); } catch { return null; } };
const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', r));

const PAYEE = '0x3333333333333333333333333333333333333333';
const SELLER = '0x5555555555555555555555555555555555555555';
const WALLET = '0x1111111111111111111111111111111111111111';
const SOL_SELLER = Keypair.generate().publicKey.toBase58();
const SOL_KEY = Keypair.generate();
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const FAILED = { InstructionError: [0, { Custom: 1 }] };

/* A Solana node and the WebSocket web3.js confirms over, on the port after it. `node.mode` says how a transaction ends. */
const node = { mode: 'ok', sent: [], noStatus: false };
const sol = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    if (method === 'getSignatureStatuses' && node.noStatus) { res.statusCode = 500; return res.end('unavailable'); }
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const at = { context: { slot: 1 } };
    switch (method) {
      case 'getGenesisHash': return reply({ result: SOL_GENESIS });
      case 'getAccountInfo': return reply({ result: { ...at, value: null } });
      case 'getBalance': return reply({ result: { ...at, value: 10_000_000_000 } });
      case 'getMinimumBalanceForRentExemption': return reply({ result: 890_880 });
      case 'getLatestBlockhash': return reply({ result: { ...at, value: { blockhash: bs58.encode(Buffer.alloc(32, 1 + node.sent.length)), lastValidBlockHeight: 1000 } } });
      case 'getBlockHeight': return reply({ result: node.mode === 'expired' ? 1001 : 10 });
      case 'getSignatureStatuses': return reply({ result: { ...at, value: [node.mode === 'failed-status' ? { slot: 1, confirmations: 1, err: FAILED, confirmationStatus: 'confirmed' } : null] } });
      case 'sendTransaction': {
        const signature = bs58.encode(Transaction.from(Buffer.from(params[0], 'base64')).signature);
        node.sent.push(signature);
        return reply({ result: signature });
      }
      default: return reply({ error: { code: -32601, message: `mock: ${method} not served` } });
    }
  });
});
let ws = null;
for (let i = 0; !ws && i < 20; i++) {
  await listen(sol);
  ws = await new Promise((r) => { const w = new WebSocketServer({ host: '127.0.0.1', port: sol.address().port + 1 }); w.once('listening', () => r(w)); w.once('error', () => r(null)); });
  if (!ws) await new Promise((r) => sol.close(r));
}
ws.on('connection', (socket) => socket.on('message', (m) => {
  const { id, method } = JSON.parse(String(m));
  socket.send(JSON.stringify({ jsonrpc: '2.0', id, result: method === 'signatureSubscribe' ? 1 : true }));
  if (method === 'signatureSubscribe' && node.odd) setTimeout(() => socket.send(JSON.stringify({ jsonrpc: '2.0', ...node.odd })), 60);
  if (method === 'signatureSubscribe' && (node.mode === 'ok' || node.mode === 'failed')) {
    const err = node.mode === 'failed' ? FAILED : null;
    setTimeout(() => socket.send(JSON.stringify({ jsonrpc: '2.0', method: 'signatureNotification', params: { result: { context: { slot: 2 }, value: { err } }, subscription: 1 } })), 60);
  }
}));

/* The hosted API. `host.answer` is what a send or a sign gets, `host.fee` what the payment of its own 402 gets. */
const host = { answer: null, fee: null, metered: false };
const signer = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const reply = (status, b) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(typeof b === 'string' ? b : JSON.stringify(b)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(req.url.split('?')[0]);
    if (req.method !== 'POST' || !m) return reply(200, { id: 1, address: WALLET, result: '0x' });
    const fee = host.metered && req.headers['x-agw-skip-x402'] === 'true';
    if (host.metered && !fee && !req.headers['x-payment']) return reply(402, { error: 'metered route', x402Version: 1, accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '5000', payTo: SELLER }] });
    signer.push({ op: fee ? 'fee' : m[1], body });
    const said = fee ? host.fee : host.answer;
    if (said) return reply(said[0], said[1]);
    reply(200, { success: true, tx_hash: '0x' + (0xa000 + signer.length).toString(16).padStart(64, '0'), signed_tx: '0x02ab', chain_id: 8453 });
  });
});
await listen(api);

/* A paywall that delivers for a hash that is on chain, and for nothing else. */
const wall = { amount: '8000000' };
const good = new Set();
const shown = [];
const paywall = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    const path = req.url.split('?')[0];
    res.setHeader('content-type', 'application/json');
    const header = req.headers['x-payment'] || req.headers['payment-signature'];
    const hash = header ? json(Buffer.from(String(header), 'base64').toString('utf8'))?.payload?.txHash : null;
    if (hash) shown.push({ path, hash });
    if (hash && good.has(hash)) return res.end(JSON.stringify({ ok: true }));
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: hash ? 'no such payment' : 'payment required', accepts: [{ scheme: 'exact', network: 'solana', maxAmountRequired: wall.amount, payTo: SOL_SELLER, maxTimeoutSeconds: 300 }] }));
  });
});
await listen(paywall);
const pay = (path, extra = {}) => ({ name: 'pay_x402', arguments: { url: `http://127.0.0.1:${paywall.address().port}${path}`, wallet_id: 0, ...extra } });

let runs = 0;
async function open(env, policy) {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  const ledger = join(dir, `ledger-${++runs}.jsonl`);
  const at = join(dir, `policy-${runs}.json`);
  writeFileSync(at, JSON.stringify({ version: 1, ...policy }));
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_AUTOPAY_ASSETS: 'native', AGENTWALLET_POLICY: at, AGENTWALLET_LEDGER: ledger, ...env });
  const child = spawn(process.execPath, ['--import', PRELOAD, INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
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
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); return Promise.race([p, gone]); };
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  return {
    call: async (tool) => { const r = await ask('tools/call', tool); return String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)); },
    outcomes: () => (existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json) : []).filter((l) => l.kind === 'settle' || l.kind === 'void').map((l) => (l.kind === 'void' ? 'void' : l.outcome)),
    close: async () => { child.kill(); await exited; },
  };
}
const solEnv = { AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(SOL_KEY.secretKey)), AGENTWALLET_SOLANA_RPC: `http://127.0.0.1:${sol.address().port}` };
const hosted = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const HOSTED_POLICY = { native_budget: { 8453: { daily: '1' } } };
const transfer = { name: 'transfer', arguments: { wallet_id: 0, chain_id: 900, to: SOL_SELLER, amount: '0.008' } };

try {
  console.log('\nS. Local Solana: what the node reported is what the error says\n');
  const failedText = /the node reports that it failed on chain: \{"InstructionError".*moves none of the transfer.*stays counted.*if it failed there too, sending again is not a second transfer/;
  const expiredText = /the node reports that its blockhash expired before it was seen confirmed.*may have landed.*stays counted.*Check the signature on an explorer before retrying/;
  for (const [mode, name, text] of [
    ['failed', 'failed on chain, by the subscription', failedText],
    ['failed-status', 'failed on chain, by the status it was asked for', failedText],
    ['expired', 'the blockhash expired', expiredText],
  ]) {
    node.mode = mode;
    const s = await open(solEnv, { native_budget: { 900: { daily: '0.02' } } });
    const mark = node.sent.length;
    const first = await s.call(transfer);
    const outcomes = s.outcomes();
    node.mode = 'ok';
    const second = await s.call(transfer);
    const third = await s.call(transfer);
    await s.close();
    await check(`${name}: the error names the signature and says what was reported`, () => {
      assert.ok(first.includes(node.sent[mark]), first.slice(0, 500));
      assert.match(first, text, first.slice(0, 700));
    });
    await check(`control, ${name}: the spend stays counted, so the budget has room for one more and not for two`, () => {
      assert.deepEqual(outcomes, ['unknown']);
      assert.match(second, /"signature"/, second.slice(0, 300));
      assert.match(third, /native_budget/, third.slice(0, 300));
    });
  }

  for (const [mode, name, text] of [['ok', 'the subscription confirms it', /"signature"/], ['expired', 'nothing does', expiredText]]) {
    Object.assign(node, { mode, noStatus: true });
    const s = await open(solEnv, { native_budget: { 900: { daily: '1' } } });
    const mark = node.sent.length;
    const said = await s.call(transfer).catch((e) => e.message);
    const alive = await s.call({ name: 'wallet_mode', arguments: {} }).catch((e) => e.message);
    await s.close();
    Object.assign(node, { mode: 'ok', noStatus: false });
    await check(`the status read is answered with HTTP 500 and ${name}: the call is answered with the signature and the server goes on`, () => {
      assert.match(said, text, said.slice(0, 700));
      assert.ok(said.includes(node.sent[mark]), said.slice(0, 500));
      assert.doesNotMatch(alive, /the server stopped/);
    });
  }

  for (const odd of [{ method: 'signatureNotification' }, { method: 'signatureNotification', params: { result: { context: { slot: 2 }, value: {} }, subscription: 1 } }, { method: 'error', params: null }]) {
    Object.assign(node, { mode: 'expired', odd });
    const s = await open(solEnv, { native_budget: { 900: { daily: '1' } } });
    const mark = node.sent.length;
    const said = await s.call(transfer).catch((e) => e.message);
    await new Promise((r) => setTimeout(r, 300));
    const alive = await s.call({ name: 'wallet_mode', arguments: {} }).catch((e) => e.message);
    await s.close();
    Object.assign(node, { mode: 'ok', odd: null });
    await check(`a message on the subscription that cannot be read (${JSON.stringify(odd).slice(0, 60)}): the call is answered with the signature and the server goes on`, () => {
      assert.match(said, expiredText, said.slice(0, 700));
      assert.ok(said.includes(node.sent[mark]), said.slice(0, 500));
      assert.doesNotMatch(alive, /the server stopped/);
    });
  }

  console.log('\nP. pay_x402 after a Solana transfer the node reported as failed or expired\n');
  for (const [mode, reported] of [['failed', /reported that it failed on chain/], ['expired', /reported that its blockhash expired before it was seen confirmed/]]) {
    node.mode = mode;
    const s = await open(solEnv, { native_budget: { 900: { daily: '1' } } });
    const path = `/${mode}`;
    const mark = node.sent.length;
    const first = await s.call(pay(path));
    node.mode = 'ok';
    const dead = node.sent[mark];
    const again = json(await s.call(pay(path)));
    wall.amount = '8000001';
    const changed = json(await s.call(pay(path)));
    wall.amount = '8000000';
    const sentBefore = node.sent.length - mark;
    const paidP = s.call(pay(path, { fresh_authorization: true }));
    for (let i = 0; i < 2000 && node.sent.length - mark < 2; i++) await new Promise((r) => setTimeout(r, 5));
    good.add(node.sent.at(-1)); // on chain before the node confirms it 60 ms later
    const paid = json(await paidP);
    const after = json(await s.call(pay(path)));
    await s.close();
    await check(`${mode}: the error names the receipt and the way to pay again`, () => {
      assert.ok(first.includes(`keeps ${dead} as the receipt`), first.slice(0, 900));
      assert.match(first, /fresh_authorization=true to pay again only if an explorer shows/, first.slice(0, 1200));
    });
    await check(`${mode}: an identical call says what the node reported about that hash`, () => {
      assert.match(String(again?.payment_note), reported, String(again?.payment_note));
      assert.match(String(again?.payment_note), /still not there a few minutes after it was sent, pass fresh_authorization=true/);
      assert.equal(again?.payment_made, null);
    });
    await check(`${mode}: and so does a call after the endpoint changed what it asks`, () => {
      assert.match(String(changed?.error), reported, String(changed?.error));
      assert.doesNotMatch(String(changed?.error), /is on chain and does not expire/);
      assert.equal(changed?.payment_made, false);
    });
    await check(`control, ${mode}: neither of those calls paid, and the identical one sent the same hash`, () => {
      assert.equal(sentBefore, 1);
      assert.equal(shown.find((x) => x.path === path)?.hash, dead);
      assert.equal(again?.tx_hash, dead);
    });
    await check(`control, ${mode}: fresh_authorization pays once, and the new hash replaces the old one`, () => {
      assert.equal(paid?.payment_made, true, JSON.stringify(paid).slice(0, 500));
      assert.equal(after?.payment_made, true, JSON.stringify(after).slice(0, 500));
      assert.equal(after?.payment_note, undefined);
      assert.equal(after?.tx_hash, node.sent[mark + 1]);
      assert.equal(node.sent.length - mark, 2);
    });
  }
  {
    // The node missed it: the transfer was on chain all along.
    node.mode = 'expired';
    const s = await open(solEnv, { native_budget: { 900: { daily: '1' } } });
    const mark = node.sent.length;
    await s.call(pay('/landed'));
    good.add(node.sent[mark]);
    const again = json(await s.call(pay('/landed')));
    await s.close();
    node.mode = 'ok';
    await check('control: a transfer reported expired that did land is delivered for on the identical call, with nothing more paid', () => {
      assert.equal(again?.payment_made, true, JSON.stringify(again).slice(0, 500));
      assert.equal(again?.payment_note, undefined);
      assert.equal(node.sent.length - mark, 1);
    });
  }

  console.log('\nH. Hosted: a success answer with nothing usable in it\n');
  const send = { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, chain_id: 8453, value: '1000' } };
  const sign = { ...send, name: 'sign_transaction' };
  for (const [name, said] of [['no hash in it', { success: true }], ['null', 'null'], ['not JSON', '<html>ok</html>']]) {
    host.answer = [200, said];
    const s = await open(hosted, HOSTED_POLICY);
    const sent = await s.call(send);
    const signed = await s.call(sign);
    const outcomes = s.outcomes();
    await s.close();
    host.answer = null;
    await check(`${name}: the send is said to be unknown and counted, with the check to make before a retry`, () => {
      assert.doesNotMatch(sent, /not sent/, sent.slice(0, 400));
      assert.match(sent, /stays counted.*Check the wallet's history before retrying/, sent.slice(0, 400));
    });
    await check(`${name}: so is the sign`, () => assert.match(signed, /stays counted.*Check the wallet's history before retrying/, signed.slice(0, 400)));
    await check(`control, ${name}: both stay counted`, () => assert.deepEqual(outcomes, ['unknown', 'unknown']));
  }
  {
    const s = await open(hosted, HOSTED_POLICY);
    host.answer = [400, { error: 'insufficient funds' }];
    const no = await s.call(send);
    host.answer = null;
    const yes = await s.call(send);
    const raw = await s.call(sign);
    const outcomes = s.outcomes();
    await s.close();
    await check('control: a refusal is the host\'s own words and is not counted; an ordinary send and sign go through', () => {
      assert.match(no, /insufficient funds/);
      assert.doesNotMatch(no, /stays counted|history/);
      assert.match(yes, /tx_hash/);
      assert.match(raw, /0x02ab/);
      assert.deepEqual(outcomes, ['void', 'broadcast', 'signed']);
    });
  }

  console.log('\nA. The automatic payment of the API host\'s own 402\n');
  {
    const outcome = async (fee) => {
      Object.assign(host, { metered: true, fee });
      const mark = signer.length;
      const s = await open({ ...hosted, AGENTWALLET_WALLET_ID: '1' }, HOSTED_POLICY);
      const text = await s.call(send);
      await s.close();
      Object.assign(host, { metered: false, fee: null });
      return { text, ops: signer.slice(mark).map((x) => x.op) };
    };
    for (const [name, fee] of [['no hash', [200, { success: true }]], ['a 5xx', [500, { error: 'boom' }]]]) {
      const r = await outcome(fee);
      await check(`${name} for the fee: the error says that the fee may be paid, that the call was not carried out, and what a repeat does`, () => {
        assert.doesNotMatch(r.text, /treating it as not sent/, r.text.slice(0, 500));
        assert.match(r.text, /payment may have gone out.*was not carried out.*repeating the call may pay it again/i, r.text.slice(0, 800));
        assert.deepEqual(r.ops, ['fee'], 'the send itself did not reach the signer');
      });
    }
    const refused = await outcome([400, { error: 'insufficient funds' }]);
    await check('control: a fee the host refused says no such thing', () => {
      assert.match(refused.text, /x402 auto-pay failed: insufficient funds\. Original error: metered route/, refused.text.slice(0, 400));
      assert.doesNotMatch(refused.text, /may have gone out/);
    });
    const ok = await outcome(null);
    await check('control: a fee that was paid carries the send out', () => {
      assert.deepEqual(ok.ops, ['fee', 'send']);
      assert.match(ok.text, /autopay_payment/);
    });
  }

  console.log('\nM. The marker\n');
  await check('what the node reported travels with the marker, and only with it', () => {
    const { carryMaybeLive, isMaybeLive, markMaybeLive, maybeLiveReport, maybeLiveTx } = marker;
    const to = carryMaybeLive(markMaybeLive(new Error('a'), 'sig', 'it failed on chain'), new Error('b'));
    assert.equal(isMaybeLive(to), true);
    assert.equal(maybeLiveTx(to), 'sig');
    assert.equal(maybeLiveReport(to), 'it failed on chain');
    assert.equal(maybeLiveReport(markMaybeLive(new Error('c'), 'sig')), null);
    assert.equal(maybeLiveReport(new Error('d')), null);
  });
} finally {
  for (const c of ws.clients) c.terminate();
  ws.close();
  for (const s of [sol, api, paywall]) { s.closeAllConnections?.(); s.close(); }
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
