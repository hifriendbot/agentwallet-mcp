/**
 * 1.14.38 regression tests. Each section has a control that held before
 * 1.14.38 and checks that 1.14.37 does not pass.
 *
 * C. A cancelled call stops on the hosted paths too: the x402 signing route,
 *    the request that emails the owner for an approval, the retry behind an
 *    automatic 402 payment, and a wallet delete.
 * N. A 5xx on a send answered with the JSON body null keeps the spend counted.
 * H. An IPv6 address that carries an IPv4 one is that IPv4 host to the
 *    policy in every form the connection layer connects to it.
 * P. The signed approval of one NFT is an approval: held to assets.allow,
 *    refused inside a multicall, and refused by the local token cap.
 * D. contracts.deny binds the spender of an approval and the recipient of a
 *    token transfer or payment.
 * B. A Permit2 batch permit that grants an unlimited allowance is refused by
 *    default with no policy set.
 * U. A path the approval record writes another way has no approval.
 * T. Token risk: the imitation marker in its object shape, and a tax on a
 *    trust-listed token.
 * F. A passphrase file or an existing ledger other users can read is warned
 *    about (not on Windows, where the mode bits say nothing).
 * A. An allowance increase is judged again once the send has its nonce.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11438.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeAbiParameters, keccak256, parseTransaction } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const payment = await import('../build/x402-payment.js');
const policy = await import('../build/policy.js');
const guard = await import('../build/ssrf-guard.js');
const risk = await import('../build/token-risk.js');
const keyfile = await import('../build/keyfile.js');
const ledgerModule = await import('../build/ledger.js');
const { approvalRefusal, approvalUrlStorable, authorizationResource, approvalResourceUrl } = payment;
const dir = mkdtempSync(join(tmpdir(), 'agw-11438-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';   // Base USDC
const NPM = '0x03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1';    // Base Uniswap V3 position manager
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const TOKEN = '0x00000000000000000000000000000000000000f1';  // outside the registry
const PAYEE = '0x3333333333333333333333333333333333333333';
const DENIED = '0x000000000000000000000000000000000000dEaD';
const SELLER = '0x5555555555555555555555555555555555555555';
const FEE_TO = '0x6666666666666666666666666666666666666666';
const HOSTED_WALLET = '0x1111111111111111111111111111111111111111';

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

async function open(env, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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
  const text = (r) => String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r));
  const begin = (method, params, waitMs = 45000) => {
    const n = ++id;
    const answer = new Promise((resolve) => {
      pending.set(n, (m) => resolve(text(m)));
      setTimeout(() => { if (pending.has(n)) { pending.delete(n); resolve(null); } }, waitMs); // null: no answer came
    });
    write({ jsonrpc: '2.0', id: n, method, params });
    return { id: n, answer };
  };
  await begin('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }).answer;
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  return {
    begin: (tool, waitMs) => begin('tools/call', tool, waitMs),
    call: (tool) => begin('tools/call', tool).answer,
    cancel: (requestId) => write({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'the test cancelled it' } }),
    close: async () => { child.kill(); await exited; return stderr; },
  };
}
async function session(env, calls, opts) {
  const s = await open(env, opts);
  const out = [];
  for (const c of calls) out.push(await s.call(c));
  const stderr = await s.close();
  return { out, stderr };
}

/* The hosted API. `host` changes how it behaves for one section. */
const host = { walletDelay: 0, meter: false, sendStatus: 200, sendBody: null };
const custodian = [];
const requests = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', async () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    requests.push({ method: req.method, path, body, headers: req.headers, at: Date.now() });
    const reply = (status, obj) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(typeof obj === 'string' ? obj : JSON.stringify(obj)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      if (host.meter && !req.headers['x-payment'] && !req.headers['x-agw-skip-x402']) {
        return reply(402, { error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: FEE_TO }] });
      }
      if (host.sendStatus !== 200) return reply(host.sendStatus, host.sendBody);
      custodian.push({ op: m[1], body, paid: Boolean(req.headers['x-payment']) });
      return reply(200, { success: true, tx_hash: '0x' + custodian.length.toString(16).padStart(64, '0'), signed_tx: '0x02', chain_id: Number(body.chain_id) || 8453 });
    }
    if (req.method === 'POST' && /^\/wallets\/1\/x402\/(authorize|permit2)$/.test(path)) return reply(200, { signature: '0x' + 'ab'.repeat(65) });
    if (req.method === 'POST' && path === '/eth-call') return reply(200, { chain_id: body.chain_id, to: body.to, result: String(body.data || '').startsWith('0x313ce567') ? '0x' + (6n).toString(16).padStart(64, '0') : '0x' });
    if (req.method === 'POST' && path === '/approvals') return reply(200, { success: true, id: 5, expires_at: '2030-01-01 00:00:00' });
    if (req.method === 'DELETE') return reply(200, { success: true });
    if (req.method === 'POST') return reply(200, { success: true, result: '0x', chain_id: 8453 });
    if (host.walletDelay) await sleep(host.walletDelay);
    reply(200, { id: 1, address: HOSTED_WALLET });
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, pol, extra = {}) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, ...pol }));
  return { env: cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`), ...extra }), ledger: join(dir, `${name}-ledger.jsonl`) };
};
const ledgerOf = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(json) : []);
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const send = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', ...(data ? { data } : {}), ...extra } });
const multicall = (...calls) => '0xac9650d8' + encodeAbiParameters([{ type: 'bytes[]' }], [calls]).slice(2);
async function run(env, calls, opts) {
  const before = custodian.length;
  const r = await session(env, calls, opts);
  return { out: r.out, made: custodian.slice(before), stderr: r.stderr };
}
const dump = (x, i) => JSON.stringify({ out: String(x.out[i]).slice(0, 500), made: x.made?.length, stderr: String(x.stderr || '').slice(-200) });

/* A paywall: 402 until the payment header arrives. /slow answers after a wait, /big asks above the cap. */
const wall = { slowMs: 800, payTo: SELLER };
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', async () => {
    const path = req.url.split('?')[0];
    if (path.startsWith('/slow')) await sleep(wall.slowMs);
    res.setHeader('content-type', 'application/json');
    if (req.headers['x-payment'] || req.headers['payment-signature']) { res.statusCode = 200; return res.end(JSON.stringify({ ok: true })); }
    const amount = path.startsWith('/cheap') ? '10000' : '5000000';
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: amount, asset: USDC, payTo: wall.payTo, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const WALL = `http://127.0.0.1:${paywall.address().port}`;
const pay = (p, extra = {}) => ({ name: 'pay_x402', arguments: { url: WALL + p, wallet_id: 1, ...extra } });

/* C. cancellation on the hosted paths */
console.log('\nC. A cancelled call stops on the hosted paths too\n');

{
  // pay_x402, within the cap, under a budget: reading the wallet takes 1.2 s; the client cancels 400 ms in.
  const p = policyEnv('c-pay', { budget: { daily: '10' } }, { AGENTWALLET_MAX_AUTOPAY: '1' });
  const s = await open(p.env, { preload: true });
  host.walletDelay = 1200;
  const mark = requests.length;
  const started = s.begin(pay('/cheap'), 3500);
  await sleep(400);
  s.cancel(started.id);
  await started.answer;
  const since = requests.slice(mark);
  await check('pay_x402: the cancelled call had begun reading the wallet', () => {
    assert.ok(since.some((q) => q.method === 'GET' && q.path === '/wallets/1'), JSON.stringify(since.map((q) => `${q.method} ${q.path}`)));
  });
  await check('pay_x402: nothing reaches the hosted signing route after the cancellation', () => {
    assert.equal(since.filter((q) => /x402\/(authorize|permit2)/.test(q.path)).length, 0, JSON.stringify(since.map((q) => `${q.method} ${q.path}`)));
  });
  await check('pay_x402: nothing was reserved against the budget for the cancelled call', () => {
    assert.equal(ledgerOf(p.ledger).filter((l) => l?.kind === 'spend').length, 0, JSON.stringify(ledgerOf(p.ledger)).slice(0, 400));
  });
  host.walletDelay = 0;
  const mark2 = requests.length;
  const after = json(await s.call(pay('/cheap')));
  await s.close();
  await check('control: the same payment, not cancelled, is signed by the hosted signer and reserved', () => {
    assert.equal(requests.slice(mark2).filter((q) => q.path === '/wallets/1/x402/authorize').length, 1, JSON.stringify(after).slice(0, 400));
    assert.equal(ledgerOf(p.ledger).filter((l) => l?.kind === 'spend').length, 1);
  });
}
{
  // pay_x402, above the cap: the endpoint takes 0.8 s to answer 402; the client cancels 250 ms in.
  const s = await open(cleanEnv({ ...HOSTED, AGENTWALLET_MAX_AUTOPAY: '1' }), { preload: true });
  const mark = requests.length;
  const started = s.begin(pay('/slow/big'), 2500);
  await sleep(250);
  s.cancel(started.id);
  await started.answer;
  await check('pay_x402: a cancelled call above the cap does not email the owner for an approval', () => {
    assert.equal(requests.slice(mark).filter((q) => q.method === 'POST' && q.path === '/approvals').length, 0, JSON.stringify(requests.slice(mark).map((q) => `${q.method} ${q.path}`)));
  });
  const mark2 = requests.length;
  const after = json(await s.call(pay('/slow/big')));
  await s.close();
  await check('control: the same call, not cancelled, asks for the approval once', () => {
    assert.equal(after?.approval_pending, true, JSON.stringify(after).slice(0, 400));
    assert.equal(requests.slice(mark2).filter((q) => q.method === 'POST' && q.path === '/approvals').length, 1);
  });
}
{
  // The API host answers 402 on a metered send; the fee is paid, and the client cancels during the wait before the retry.
  const transfer = { name: 'transfer', arguments: { wallet_id: 1, to: PAYEE, amount: '0.001', chain_id: 8453 } };
  const s = await open(cleanEnv({ ...HOSTED, AGENTWALLET_WALLET_ID: '1' }));
  host.meter = true;
  const mark = requests.length;
  const before = custodian.length;
  const started = s.begin(transfer, 6000);
  await sleep(1200);
  s.cancel(started.id);
  await started.answer;
  await check('auto-pay: the fee had been paid when the call was cancelled', () => {
    assert.equal(custodian.slice(before).filter((c) => !c.paid).length, 1, JSON.stringify(custodian.slice(before)));
  });
  await check('auto-pay: the cancelled transfer is not retried to the signer', () => {
    assert.equal(requests.slice(mark).filter((q) => q.headers['x-payment']).length, 0, JSON.stringify(requests.slice(mark).map((q) => `${q.method} ${q.path} ${q.headers['x-payment'] ? 'paid' : ''}`)));
  });
  const mark2 = requests.length;
  const after = await s.call(transfer);
  host.meter = false;
  await s.close();
  await check('control: the same transfer, not cancelled, is retried with the payment and answers with its hash', () => {
    assert.match(String(after), /tx_hash/, String(after).slice(0, 300));
    assert.equal(requests.slice(mark2).filter((q) => q.headers['x-payment']).length, 1);
  });
}
{
  // delete_wallet reads the wallet first; that read takes 0.9 s and the client cancels 250 ms in.
  const s = await open(cleanEnv(HOSTED));
  host.walletDelay = 900;
  const mark = requests.length;
  const started = s.begin({ name: 'delete_wallet', arguments: { wallet_id: 1 } }, 2500);
  await sleep(250);
  s.cancel(started.id);
  await started.answer;
  await check('delete_wallet: a cancelled call deletes nothing', () => {
    assert.equal(requests.slice(mark).filter((q) => q.method === 'DELETE').length, 0);
  });
  host.walletDelay = 0;
  const mark2 = requests.length;
  await s.call({ name: 'delete_wallet', arguments: { wallet_id: 1 } });
  await s.close();
  await check('control: the same call, not cancelled, sends the delete', () => {
    assert.equal(requests.slice(mark2).filter((q) => q.method === 'DELETE').length, 1);
  });
}

/* N. a 5xx with the body null */
console.log('\nN. A 5xx on a send answered with the body null keeps the spend counted\n');

{
  const outcomeAfter = async (name, status, bodyText) => {
    const p = policyEnv(name, { budget: { daily: '10' }, unpriced_spends: 'allow' });
    host.sendStatus = status; host.sendBody = bodyText;
    const r = await session(p.env, [{ name: 'transfer_token', arguments: { wallet_id: 1, token: USDC, to: PAYEE, amount: '1', chain_id: 8453 } }]);
    host.sendStatus = 200; host.sendBody = null;
    const lines = ledgerOf(p.ledger);
    return { text: r.out[0], last: lines[lines.length - 1], lines };
  };
  const nul = await outcomeAfter('n-null', 500, 'null');
  await check('HTTP 500 with the body null: the reservation is settled as unknown, not voided', () => {
    assert.equal(nul.last?.kind, 'settle', JSON.stringify(nul.lines).slice(0, 500));
    assert.equal(nul.last?.outcome, 'unknown', JSON.stringify(nul.last));
    assert.match(String(nul.text), /stays counted/, String(nul.text).slice(0, 300));
  });
  const num = await outcomeAfter('n-number', 502, '7');
  await check('HTTP 502 with a body that is a bare number: the same', () => {
    assert.equal(num.last?.outcome, 'unknown', JSON.stringify(num.last));
  });
  const obj = await outcomeAfter('n-object', 500, JSON.stringify({ error: 'boom' }));
  await check('control: HTTP 500 with an object body is unknown, as before', () => {
    assert.equal(obj.last?.outcome, 'unknown', JSON.stringify(obj.last));
  });
  const refused = await outcomeAfter('n-400', 400, 'null');
  await check('control: HTTP 400 with the body null is the host\'s refusal, and the reservation is voided', () => {
    assert.equal(refused.last?.kind, 'void', JSON.stringify(refused.last));
  });
}

/* H. IPv6 forms that carry an IPv4 address */
console.log('\nH. An IPv6 address that carries an IPv4 one is that IPv4 host to the policy\n');

{
  const pol = policy.parsePolicy(JSON.stringify({ version: 1, hosts: { deny: ['8.8.8.8'] }, per_host: { '8.8.8.8': { per_payment: '0.10' } } }));
  const forms = ['https://[::ffff:8.8.8.8]/pay', 'https://[::ffff:0:8.8.8.8]/pay', 'https://[::8.8.8.8]/pay', 'https://[0:0:0:0:ffff:0:808:808]/pay'];
  await check('every form the connection layer pins to 8.8.8.8 is the host 8.8.8.8 to the policy', async () => {
    for (const url of forms) {
      const { addresses } = await guard.resolvePublicUrl(url);
      assert.deepEqual(addresses, [{ address: '8.8.8.8', family: 4 }], url);
      assert.equal(policy.hostOf(url), '8.8.8.8', url);
    }
  });
  await check('hosts.deny and per_host written for the IPv4 address bind each of them', () => {
    for (const url of forms) {
      assert.equal(policy.hostAllowed(pol, policy.hostOf(url)).ok, false, url);
      assert.equal(policy.perHostRules(pol, policy.hostOf(url)).length, 1, url);
    }
  });
  await check('each is the same resource and the same approval URL as the IPv4 spelling', () => {
    for (const url of forms) {
      assert.equal(authorizationResource(url), authorizationResource('https://8.8.8.8/pay'), url);
      assert.equal(approvalResourceUrl(url), approvalResourceUrl('https://8.8.8.8/pay'), url);
    }
  });
  await check('a host entry written in one of those forms stops the server and names the spelling to write', () => {
    for (const entry of ['[::ffff:0:808:808]', '[::808:808]']) {
      assert.throws(() => policy.parsePolicy(JSON.stringify({ version: 1, hosts: { deny: [entry] } })), /8\.8\.8\.8/, entry);
    }
  });
  await check('control: an ordinary IPv6 address, the loopback and the unspecified address stay hosts of their own', () => {
    assert.equal(policy.hostOf('https://[2606:4700::1111]/'), '[2606:4700::1111]');
    assert.equal(policy.canonicalHost('[::1]'), '[::1]');
    assert.equal(policy.canonicalHost('[::]'), '[::]');
    assert.equal(policy.hostOf('https://api.example.com./x'), 'api.example.com');
  });
}

/* P. the signed approval of one NFT */
console.log('\nP. The signed approval of one NFT is an approval\n');

const nftPermit = (spender) => '0x7ac2ff7b' + addr(spender) + word(42) + word(9999999999n) + word(27) + word(1) + word(1);
const nftApprove = (spender) => '0x095ea7b3' + addr(spender) + word(42);
{
  const LISTS = { budget: { daily: '10' }, unpriced_spends: 'refuse', assets: { allow: [`8453:${USDC}`] }, contracts: { allow: [`8453:${NPM}`] }, unknown_calls: 'refuse' };
  const p = policyEnv('p-lists', LISTS);
  const a = await run(p.env, [send(NPM, nftPermit(PAYEE)), send(NPM, multicall(nftPermit(PAYEE))), send(NPM, nftApprove(PAYEE))]);
  await check('under assets.allow that does not list the position manager, the permit is refused as approve is', () => {
    assert.match(a.out[0], /assets\.allow/, dump(a, 0));
    assert.match(a.out[2], /assets\.allow/, dump(a, 2));
    assert.doesNotMatch(a.out[0], /tx_hash/, dump(a, 0));
  });
  await check('inside a multicall it is refused as a call the policy counts only on its own', () => {
    assert.match(a.out[1], /only when it is sent on its own/, dump(a, 1));
  });
  await check('none of them reached the signer, and nothing was reserved', () => {
    assert.equal(a.made.length, 0);
    assert.equal(ledgerOf(p.ledger).filter((l) => l?.kind === 'spend').length, 0);
  });
  const dollar = policyEnv('p-dollar', { ...LISTS, assets: { allow: [`8453:${USDC}`, `8453:${NPM}`] } });
  const b = await run(dollar.env, [send(NPM, nftPermit(PAYEE))]);
  await check('with the position manager listed, a dollar budget still refuses it as a spend it cannot price', () => {
    assert.doesNotMatch(b.out[0], /tx_hash/, dump(b, 0));
    assert.equal(b.made.length, 0);
  });
  const allowed = policyEnv('p-allowed', { ...LISTS, unpriced_spends: 'allow', assets: { allow: [`8453:${USDC}`, `8453:${NPM}`] }, recipients: { deny: [DENIED] } });
  const c = await run(allowed.env, [send(NPM, nftPermit(PAYEE)), send(NPM, nftPermit(DENIED))]);
  await check('control: where the operator allows unpriced spends of it, the permit goes out and is written to the ledger as an approval', () => {
    assert.match(c.out[0], /tx_hash/, dump(c, 0));
    const spends = ledgerOf(allowed.ledger).filter((l) => l?.kind === 'spend');
    assert.equal(spends.length, 1, JSON.stringify(spends));
    assert.equal(spends[0].method, 'approval', JSON.stringify(spends[0]));
    assert.equal(String(spends[0].to).toLowerCase(), PAYEE.toLowerCase());
  });
  await check('its spender is still held to the recipient lists', () => {
    assert.match(c.out[1], /recipients\.deny/, dump(c, 1));
    assert.equal(c.made.length, 1);
  });
}

/* A mock node for the local sections. */
const KEY = '0x' + '1'.repeat(64); // throwaway
const CHAIN = 1;
const chain = { mined: 3, pending: 3, allowance: 0n, onEstimate: null, methods: [], broadcasts: [], decimals: null };
const node = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', async () => {
    const rpc = JSON.parse(body);
    chain.methods.push(rpc.method);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x' + (rpc.params[1] === 'pending' ? chain.pending : chain.mined).toString(16) });
    if (rpc.method === 'eth_estimateGas') { if (chain.onEstimate) chain.onEstimate(); return reply({ result: '0x186a0' }); }
    if (rpc.method === 'eth_getBalance') return reply({ result: '0x' + (10n ** 19n).toString(16) });
    if (rpc.method === 'eth_maxPriorityFeePerGas') return reply({ result: '0x3b9aca00' });
    if (rpc.method === 'eth_gasPrice') return reply({ result: '0x3b9aca00' });
    if (rpc.method === 'eth_getBlockByNumber') return reply({ result: { number: '0x1', baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] } });
    if (rpc.method === 'eth_sendRawTransaction') { chain.broadcasts.push(rpc.params[0]); chain.mined++; chain.pending = Math.max(chain.pending, chain.mined); return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const data = String(rpc.params[0]?.data || '');
      if (data.startsWith('0x313ce567')) return chain.decimals === null ? reply({ error: { code: 3, message: 'execution reverted', data: '0x' } }) : reply({ result: '0x' + word(chain.decimals) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: '0x' + word(chain.allowance) });
      return reply({ result: '0x' });
    }
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const LOCAL = { AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/` };
const localSend = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id: CHAIN, value: '0', data } });

{
  chain.decimals = null; // the position manager declines decimals()
  const before = chain.broadcasts.length;
  const r = await session(cleanEnv({ ...LOCAL, AGENTWALLET_MAX_TX_TOKEN: '1' }), [localSend(NPM, nftPermit(PAYEE)), localSend(NPM, nftApprove(PAYEE))]);
  await check('local token cap: the permit is refused as an NFT approval the cap cannot price, as approve is', () => {
    assert.match(r.out[0], /NFT approval/, String(r.out[0]).slice(0, 400));
    assert.match(r.out[1], /ERC-721/, String(r.out[1]).slice(0, 400));
    assert.equal(chain.broadcasts.length - before, 0);
  });
}

/* D. contracts.deny and the other party of a priced call */
console.log('\nD. contracts.deny binds the spender of an approval and the recipient of a transfer\n');

{
  const p = policyEnv('d-deny', { budget: { daily: '10' }, contracts: { deny: [`8453:${DENIED}`] } });
  const calls = [
    ['approve', '0x095ea7b3' + addr(DENIED) + word(1000000)],
    ['approveAndCall', '0xcae9ca51' + addr(DENIED) + word(1000000) + word(96) + word(0)],
    ['transferAndCall', '0x4000aea0' + addr(DENIED) + word(1000000) + word(96) + word(0)],
    ['transfer', '0xa9059cbb' + addr(DENIED) + word(1000000)],
  ];
  const a = await run(p.env, [...calls.map(([, data]) => send(USDC, data)), send(USDC, '0x095ea7b3' + addr(PAYEE) + word(1000000))]);
  for (let i = 0; i < calls.length; i++) {
    await check(`${calls[i][0]} naming a contract in contracts.deny is refused`, () => {
      assert.match(a.out[i], /contracts\.deny/, dump(a, i));
      assert.match(a.out[i], /Nothing was signed/, dump(a, i));
    });
  }
  await check('control: an approval to another spender goes out, and it is the only call that reached the signer', () => {
    assert.match(a.out[calls.length], /tx_hash/, dump(a, calls.length));
    assert.equal(a.made.length, 1);
  });
  const q = policyEnv('d-pay', { budget: { daily: '10' }, contracts: { deny: [`8453:${SELLER}`] } }, { AGENTWALLET_MAX_AUTOPAY: '1' });
  const mark = requests.length;
  const b = await run(q.env, [pay('/cheap'), { name: 'quote_x402', arguments: { url: WALL + '/cheap' } }], { preload: true });
  await check('pay_x402 refuses a token payment whose recipient is in contracts.deny, and signs nothing', () => {
    assert.match(String(b.out[0]), /contracts\.deny/, dump(b, 0));
    assert.equal(requests.slice(mark).filter((x) => /x402\/(authorize|permit2)/.test(x.path)).length, 0);
  });
  await check('quote_x402 says the same', () => {
    assert.match(String(b.out[1]), /contracts\.deny/, dump(b, 1));
    assert.equal(json(b.out[1])?.would_pay, false, dump(b, 1));
  });
}

/* B. a Permit2 batch permit */
console.log('\nB. A Permit2 batch permit that grants an unlimited allowance is refused by default\n');

{
  const BATCH = [
    { type: 'address' },
    { type: 'tuple', components: [{ type: 'tuple[]', components: [{ type: 'address' }, { type: 'uint160' }, { type: 'uint48' }, { type: 'uint48' }] }, { type: 'address' }, { type: 'uint256' }] },
    { type: 'bytes' },
  ];
  const batch = (...amounts) => '0x2a2d80d1' + encodeAbiParameters(BATCH, [HOSTED_WALLET, [amounts.map((a) => [USDC, a, 9999999999, 0]), PAYEE, 9999999999n], '0x' + '11'.repeat(65)]).slice(2);
  const MAX160 = (1n << 160n) - 1n;
  const a = await run(cleanEnv(HOSTED), [
    send(PERMIT2, batch(1000000n, MAX160)),
    send(PERMIT2, batch(1000000n, 2000000n)),
    send(PERMIT2, '0x2a2d80d1' + word(1)),
    send(PERMIT2, '0x87517c45' + addr(USDC) + addr(PAYEE) + word(MAX160) + word(9999999999n)),
  ]);
  await check('with no policy, a batch that holds an unlimited allowance is refused by default', () => {
    assert.match(a.out[0], /unlimited approval/, dump(a, 0));
    assert.match(a.out[0], /Nothing was signed/, dump(a, 0));
  });
  await check('control: a batch of bounded allowances goes to the signer as before', () => {
    assert.match(a.out[1], /tx_hash/, dump(a, 1));
  });
  await check('a batch that cannot be decoded is refused rather than passed unread', () => {
    assert.match(a.out[2], /could not be decoded/, dump(a, 2));
  });
  await check('control: Permit2 approve of the largest amount is refused, as it was', () => {
    assert.match(a.out[3], /unlimited approval/, dump(a, 3));
    assert.equal(a.made.length, 1);
  });
  const b = await run(cleanEnv({ ...HOSTED, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), [send(PERMIT2, batch(MAX160))]);
  await check('control: the operator\'s setting lets it through', () => {
    assert.match(b.out[0], /tx_hash/, dump(b, 0));
  });
}

/* U. an approval and a path the record writes another way */
console.log('\nU. A path the approval record writes another way has no approval\n');

const row = (url) => ({ status: 'approved', used: 0, wallet_id: 1, chain_id: 8453, asset: USDC, pay_to: SELLER, value: '5000000', scheme: 'exact', url });
const want = (url) => ({ walletId: 1, chainId: 8453, asset: USDC, payTo: SELLER, rawAmount: '5000000', scheme: 'exact', url });
await check('a path that holds ";//" or a square bracket cannot be kept as written', () => {
  for (const u of ['https://merchant.example/a;//b', 'https://merchant.example/a;//', 'https://merchant.example/a[1]/b', 'https://merchant.example/a]b', 'https://[2606:4700::1111]/a[1]']) assert.equal(approvalUrlStorable(u), false, u);
});
await check('control: paths the record keeps are still storable, an IPv6 host included', () => {
  for (const u of ['https://merchant.example/pay', 'https://merchant.example/a;/b', 'https://merchant.example/a%5B1%5D/b', 'https://[2606:4700::1111]/pay', 'https://merchant.example/a%3B%2F%2Fb']) assert.equal(approvalUrlStorable(u), true, u);
});
await check('the record of /a;//b reads /a://b, and it does not cover the path that was asked about', () => {
  const r = approvalRefusal('7', row('https://merchant.example/a://b'), want('https://merchant.example/a;//b'), false);
  assert.ok(r, 'covered');
  assert.match(r.error, /does not keep/);
});
await check('a record whose own URL holds an escaped line break does not cover the path left without it', () => {
  const r = approvalRefusal('7', row('https://merchant.example/pa%0Ay'), want('https://merchant.example/pay'), false);
  assert.ok(r, 'covered');
  assert.match(r.error, /requested for another URL/);
});
await check('control: an approval still covers the URL it was requested for', () => {
  assert.equal(approvalRefusal('7', row('https://merchant.example/pay'), want('https://merchant.example/pay'), false), null);
  assert.equal(approvalRefusal('7', row('https://merchant.example/a%7Bb%7D'), want('https://merchant.example/a{b}'), false), null);
  assert.equal(approvalRefusal('7', row('https://merchant.example/user%40x/pay'), want('https://merchant.example/user@x/pay'), false), null);
  assert.equal(approvalRefusal('7', row('https://203.0.113.7/pay'), want('https://[::ffff:203.0.113.7]/pay'), false), null);
});
{
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_MAX_AUTOPAY: '1' });
  const mark = requests.length;
  const r = await run(env, [pay('/a;//b'), { name: 'quote_x402', arguments: { url: WALL + '/a;//b' } }, { name: 'quote_x402', arguments: { url: WALL + '/pay' } }], { preload: true });
  await check('pay_x402 above the cap asks for no approval for such a path', () => {
    assert.match(String(json(r.out[0])?.error), /No approval was requested/, dump(r, 0));
    assert.equal(requests.slice(mark).filter((q) => q.method === 'POST' && q.path === '/approvals').length, 0);
  });
  await check('quote_x402 refuses it too, where it used to name the emailed approval as the way through', () => {
    const q = json(r.out[1]);
    assert.equal(q?.would_pay, false, dump(r, 1));
    assert.match(JSON.stringify(q), /does not keep/, dump(r, 1));
  });
  await check('control: the quote for an ordinary path still names the emailed approval', () => {
    assert.match(String(r.out[2]), /email its owner/, dump(r, 2));
  });
}

/* T. token risk */
console.log('\nT. Token risk: the imitation marker as an object, and a tax on a trust-listed token\n');

{
  const clean = { is_honeypot: '0', is_open_source: '1', is_in_dex: '1', holder_count: '100000' };
  await check('the imitation marker in the object shape fires', () => {
    const r = risk.assessGoPlus({ ...clean, fake_token: { true_token_address: USDC, value: 1 } });
    assert.ok(r.flags.includes('fake_token'), JSON.stringify(r));
    assert.equal(r.level, 'high');
    assert.ok(risk.assessGoPlus({ ...clean, fake_token: { true_token_address: USDC, value: '1' } }).flags.includes('fake_token'));
  });
  await check('control: the bare value still fires, and an object with value 0 or none does not', () => {
    assert.ok(risk.assessGoPlus({ ...clean, fake_token: '1' }).flags.includes('fake_token'));
    assert.ok(!risk.assessGoPlus({ ...clean, fake_token: { true_token_address: '', value: 0 } }).flags.includes('fake_token'));
    assert.ok(!risk.assessGoPlus({ ...clean, fake_token: {} }).flags.includes('fake_token'));
    assert.ok(!risk.assessGoPlus({ ...clean }).flags.includes('fake_token'));
  });
  await check('the trust list does not lower an imitation in the object shape', () => {
    assert.equal(risk.assessGoPlus({ ...clean, trust_list: '1', fake_token: { value: 1 } }).level, 'high');
  });
  await check('a trust-listed record taxed at 100% keeps its score', () => {
    const r = risk.assessGoPlus({ ...clean, trust_list: '1', buy_tax: '1', sell_tax: '1' });
    assert.equal(r.level, 'high', JSON.stringify(r));
    assert.ok(r.score >= 60, JSON.stringify(r));
    assert.notEqual(risk.assessGoPlus({ ...clean, trust_list: '1', sell_tax: '0.5' }).level, 'low');
  });
  await check('control: a trust-listed token with owner powers, or held mostly by one account, still reads low', () => {
    assert.equal(risk.assessGoPlus({ ...clean, trust_list: '1', transfer_pausable: '1', is_blacklisted: '1', is_mintable: '1', is_proxy: '1' }).score, 5);
    assert.equal(risk.assessGoPlus({ ...clean, trust_list: '1', holders: [{ percent: '0.99', is_contract: 0, is_locked: 0 }] }).score, 5);
    assert.equal(risk.assessGoPlus({ ...clean, trust_list: '1', sell_tax: '0.05' }).score, 0);
  });
}

/* F. file modes */
console.log('\nF. A passphrase file or an existing ledger other users can read is warned about\n');

if (process.platform === 'win32') {
  console.log('  SKIP  the mode bits say nothing on Windows; these checks run on POSIX');
  await check('on Windows no warning is printed', () => {
    const seen = [];
    const orig = console.error; console.error = (...a) => { seen.push(a.join(' ')); };
    try {
      const f = join(dir, 'pass-win.txt'); writeFileSync(f, 'hunter2\n');
      assert.equal(keyfile.keyfilePassphrase({ AGENTWALLET_KEYFILE_PASSPHRASE_FILE: f }), 'hunter2');
    } finally { console.error = orig; }
    assert.equal(seen.filter((l) => /readable by other users/.test(l)).length, 0);
  });
} else {
  const captured = (fn) => { const seen = []; const orig = console.error; console.error = (...a) => { seen.push(a.join(' ')); }; try { fn(); } finally { console.error = orig; } return seen.filter((l) => /readable by other users/.test(l)); };
  await check('a passphrase file with mode 644 is warned about, and still read', () => {
    const f = join(dir, 'pass-open.txt'); writeFileSync(f, 'hunter2\n'); chmodSync(f, 0o644);
    let got;
    const lines = captured(() => { got = keyfile.keyfilePassphrase({ AGENTWALLET_KEYFILE_PASSPHRASE_FILE: f }); });
    assert.equal(got, 'hunter2');
    assert.equal(lines.length, 1, JSON.stringify(lines));
    assert.match(lines[0], /AGENTWALLET_KEYFILE_PASSPHRASE_FILE .*mode 644/);
  });
  await check('control: one with mode 600 is not', () => {
    const f = join(dir, 'pass-private.txt'); writeFileSync(f, 'hunter2\n'); chmodSync(f, 0o600);
    assert.equal(captured(() => keyfile.keyfilePassphrase({ AGENTWALLET_KEYFILE_PASSPHRASE_FILE: f })).length, 0);
  });
  await check('an existing ledger with mode 644 is warned about, and its mode is left as it is', () => {
    const f = join(dir, 'ledger-open.jsonl'); writeFileSync(f, ''); chmodSync(f, 0o644);
    const lines = captured(() => { new ledgerModule.Ledger(f); });
    assert.equal(lines.length, 1, JSON.stringify(lines));
    assert.match(lines[0], /spend ledger .*mode 644/);
  });
  await check('control: a ledger this process creates is private and draws no warning', () => {
    const f = join(dir, 'ledger-new.jsonl');
    assert.equal(captured(() => { new ledgerModule.Ledger(f); }).length, 0);
    assert.equal(captured(() => { new ledgerModule.Ledger(f); }).length, 0);
  });
}

/* A. an allowance increase, judged again with its nonce */
console.log('\nA. An allowance increase is judged again once the send has its nonce\n');

{
  const SPENDER = '0x7777777777777777777777777777777777777777';
  const increase = localSend(TOKEN, '0x39509351' + addr(SPENDER) + word(500000)); // increaseAllowance(spender, 0.5) at 6 decimals
  const env = cleanEnv({ ...LOCAL, AGENTWALLET_MAX_TX_TOKEN: '1' });
  chain.decimals = 6;
  const reset = () => { chain.mined = 3; chain.pending = 3; chain.allowance = 0n; chain.onEstimate = null; };

  // A second process broadcasts while this send is between its check and its nonce.
  reset();
  chain.onEstimate = () => { chain.pending = 4; };
  let before = chain.broadcasts.length;
  const a = await session(env, [increase]);
  await check('a transaction this server did not send, arriving after the check, stops the increase', () => {
    assert.match(a.out[0], /did not send/, String(a.out[0]).slice(0, 500));
    assert.match(a.out[0], /Nothing was signed/, String(a.out[0]).slice(0, 500));
    assert.equal(chain.broadcasts.length - before, 0);
  });

  // The other transaction is already mined by then, and it raised the allowance.
  reset();
  chain.onEstimate = () => { chain.mined = 4; chain.pending = 4; chain.allowance = 800000n; };
  before = chain.broadcasts.length;
  const b = await session(env, [increase]);
  await check('an allowance that rose while the send was being checked is counted before it is signed', () => {
    assert.match(b.out[0], /allowance changed while this send was being checked/, String(b.out[0]).slice(0, 500));
    assert.equal(chain.broadcasts.length - before, 0);
  });

  reset();
  before = chain.broadcasts.length;
  const c = await session(env, [increase, increase, increase]);
  await check('control: with nothing else going on the increase is broadcast on the wallet\'s next nonce', () => {
    assert.match(c.out[0], /tx_hash/, String(c.out[0]).slice(0, 500));
    assert.equal(parseTransaction(chain.broadcasts[before]).nonce, 3);
  });
  await check('control: a second increase from the same process fits (its own send is not foreign), and a third is over the cap', () => {
    assert.match(c.out[1], /tx_hash/, String(c.out[1]).slice(0, 500));
    assert.match(c.out[2], /standing allowance/, String(c.out[2]).slice(0, 500));
    assert.equal(chain.broadcasts.length - before, 2);
  });
  reset();
}

node.close();
paywall.close();
api.closeAllConnections?.();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
