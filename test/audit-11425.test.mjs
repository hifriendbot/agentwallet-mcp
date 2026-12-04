/**
 * 1.14.25 regression tests. Each section has a control that held before
 * 1.14.25 and a check that 1.14.24 does not pass.
 *
 * R. A redirect from the API host on a send or a sign is not the host's own
 *    refusal: the request reached something that answered for the host, so
 *    the spend stays counted, as it does for a 5xx. A 4xx is still voided,
 *    and a redirect on any other request is still an ordinary refusal.
 * S. `data` beside a Solana chain id is refused by send_transaction and
 *    sign_transaction. It used to be left out of the request, and the value
 *    went out as a plain transfer.
 * M. simulate_transaction: a node that quotes no fee at all is a refusal, and
 *    a balance that cannot cover the value plus the worst-case fee makes the
 *    verdict false.
 * P. The url stored with an approval request is spelled the way the
 *    authorization guard spells the resource. An empty path segment is still
 *    a resource of its own.
 *
 * R and S drive build/index.js in child processes with an environment that
 * carries no AGENTWALLET_* variable of this process. M and P import build/
 * modules into this process.
 *
 * Every mock is on 127.0.0.1. Run: node test/audit-11425.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11425-'));
const CHAIN = 8453;
const WALLET = '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const PAYEE = '0x7777777777777777777777777777777777777777';
const SOL_TO = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const usdcTransfer = (units) => '0xa9059cbb' + addr(PAYEE) + word(units);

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
const ledgerText = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8') : '');

async function session(env, calls) {
  const child = spawn(process.execPath, [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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
      if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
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
  await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  const out = [];
  for (const c of calls) {
    const r = await call('tools/call', c);
    out.push(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)));
  }
  child.kill();
  await exited;
  return { out, stderr };
}

/* A loopback custodian. Every POST is recorded, and `answers` holds what the next POSTs get: a status and, for a redirect, a Location. */
const posts = [];
const answers = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.method !== 'POST') {
      if (req.url.startsWith('/chains')) { res.statusCode = 302; res.setHeader('location', 'https://example.com/elsewhere'); return res.end('{}'); }
      return res.end(JSON.stringify({ id: 1, address: WALLET }));
    }
    posts.push({ url: req.url, body: JSON.parse(raw || '{}') });
    const next = answers.shift();
    if (next) {
      res.statusCode = next.status;
      if (next.location) res.setHeader('location', next.location);
      return res.end(JSON.stringify(next.body ?? {}));
    }
    res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: CHAIN, signed_tx: '0x02', result: '0x' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });
const sendUsdc = (units) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to: USDC, value: '0', data: usdcTransfer(units) } });
const signUsdc = (units) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to: USDC, value: '0', data: usdcTransfer(units) } });
const budget10 = (name) => withPolicy(name, { version: 1, budget: { daily: '10' } }, hosted());

/* R. a redirect on a send or a sign */

console.log('\nR. A redirect from the API host on a send or a sign keeps the spend counted\n');

// control: the host's own refusal (a 4xx) gives the budget back, so the second 6 USDC goes out
const rControlEnv = budget10('r-control');
answers.length = 0; answers.push({ status: 400, body: { error: 'refused by the host' } });
let before = posts.length;
const rControl = await session(rControlEnv, [sendUsdc(6_000000), sendUsdc(6_000000)]);
const controlPosts = posts.length - before;
await check('control: a 400 from the host is voided and the next send within the budget goes out', () => {
  assert.equal(controlPosts, 2, rControl.out.map((t) => t.slice(0, 200)).join(' | '));
  assert.doesNotMatch(rControl.out[1], /would be exceeded/);
});

for (const [status, tool, make] of [[302, 'send_transaction', sendUsdc], [301, 'send_transaction', sendUsdc], [307, 'sign_transaction', signUsdc], [308, 'send_transaction', sendUsdc]]) {
  const env = budget10(`r-${status}-${tool}`);
  answers.length = 0; answers.push({ status, location: 'https://example.com/tx/0x' + 'cd'.repeat(32), body: { tx_hash: '0x' + 'cd'.repeat(32), chain_id: CHAIN } });
  before = posts.length;
  const r = await session(env, [make(6_000000), make(6_000000)]);
  const reached = posts.length - before;
  await check(`a ${status} on ${tool}: refused, not followed, and the spend stays counted`, () => {
    assert.match(r.out[0], new RegExp(`redirect \\(HTTP ${status}\\)`), r.out[0].slice(0, 300));
    assert.match(r.out[0], /stays counted/, r.out[0].slice(0, 400));
    assert.match(r.out[1], /would be exceeded/, r.out[1].slice(0, 400));
    assert.equal(reached, 1, 'the second request must not reach the custodian');
    assert.match(ledgerText(env), /unknown/, 'the ledger settles the first line as unknown');
  });
}

answers.length = 0;
const rOther = await session(hosted(), [{ name: 'get_chains', arguments: {} }]);
await check('control: a redirect on a request that is not a spend is an ordinary refusal', () => {
  assert.match(rOther.out[0], /redirect \(HTTP 302\)/, rOther.out[0].slice(0, 300));
  assert.doesNotMatch(rOther.out[0], /stays counted/);
});

/* S. calldata beside a Solana chain id */

console.log('\nS. data beside a Solana chain id is refused\n');

answers.length = 0;
before = posts.length;
const solData = usdcTransfer(10_000000);
const rSol = await session(hosted(), [
  { name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 900, to: SOL_TO, value: '5000', data: solData } },
  { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: 900, to: SOL_TO, value: '5000', data: solData } },
  { name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 901, to: SOL_TO, value: '5000', data: '0xdeadbeef' } },
]);
const solRefusedPosts = posts.length - before;
await check('send_transaction with calldata on chain 900 is refused and nothing reaches the custodian', () => {
  assert.match(rSol.out[0], /data is EVM calldata/, rSol.out[0].slice(0, 300));
  assert.match(rSol.out[0], /Nothing was signed/);
});
await check('sign_transaction with calldata on chain 900 is refused', () => {
  assert.match(rSol.out[1], /data is EVM calldata/, rSol.out[1].slice(0, 300));
});
await check('the same on devnet (901), and none of the three reached the custodian', () => {
  assert.match(rSol.out[2], /data is EVM calldata/, rSol.out[2].slice(0, 300));
  assert.equal(solRefusedPosts, 0);
});

before = posts.length;
const rSolOk = await session(hosted(), [
  { name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 900, to: SOL_TO, value: '5000' } },
  { name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 900, to: SOL_TO, value: '5000', data: '0x' } },
  { name: 'send_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to: USDC, value: '0', data: solData } },
]);
const okPosts = posts.slice(before);
await check('control: a Solana send with no calldata (or the empty "0x") still goes out, with no data field', () => {
  assert.equal(okPosts.length, 3, rSolOk.out.map((t) => t.slice(0, 160)).join(' | '));
  assert.ok(!('data' in okPosts[0].body) && !('data' in okPosts[1].body));
});
await check('control: the same calldata on an EVM chain is forwarded as written', () => {
  assert.equal(String(okPosts[2]?.body.data).toLowerCase(), solData.toLowerCase());
});

api.close();
api.closeAllConnections();

/* M. the simulate verdict (local mode, in this process) */

console.log('\nM. simulate_transaction: no fee quote is a refusal, and the balance is part of the verdict\n');

const node = { fees: true, balance: 10n ** 18n, dropFeesAfterCall: false };
const rpcLog = [];
const rpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const r = JSON.parse(raw);
    rpcLog.push(r.method);
    const send = (payload) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: r.id, ...payload })); };
    const noFee = () => send({ error: { code: -32601, message: `mock: ${r.method} is not available` } });
    switch (r.method) {
      case 'eth_chainId': return send({ result: '0x' + CHAIN.toString(16) });
      case 'eth_estimateGas': return send({ result: '0x5208' });
      case 'eth_call': if (node.dropFeesAfterCall) node.fees = false; return send({ result: '0x' }); // simulate asks for the fee after this call
      case 'eth_getTransactionCount': return send({ result: '0x0' });
      case 'eth_getBalance': return send({ result: '0x' + node.balance.toString(16) });
      case 'eth_gasPrice': return node.fees ? send({ result: '0x3b9aca00' }) : noFee();            // 1 gwei
      case 'eth_maxPriorityFeePerGas': return node.fees ? send({ result: '0x3b9aca00' }) : noFee();
      case 'eth_getBlockByNumber': return send({ result: { number: '0x1', hash: '0x' + '11'.repeat(32), baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', transactions: [] } }); // healthy either way: only the fee quotes fail
      default: return noFee();
    }
  });
});
await new Promise((r) => rpc.listen(0, '127.0.0.1', r));
for (const k of Object.keys(process.env)) if (k.startsWith('AGENTWALLET_')) delete process.env[k];
process.env.AGENTWALLET_RPC_8453 = `http://127.0.0.1:${rpc.address().port}`;
process.env.AGENTWALLET_PRIVATE_KEY = '0x' + '59'.repeat(32);
const { localSimulate } = await import('../build/local-wallet.js');
const { approvalResourceUrl, authorizationResource } = await import('../build/x402-payment.js');

try {
  const ONE = 10n ** 18n;
  node.fees = true; node.balance = 10n * ONE;
  const healthy = await localSimulate(CHAIN, PAYEE, ONE / 1000n);
  await check('control: a node that quotes a fee and a wallet that can pay answers ok', () => {
    assert.equal(healthy.ok, true, JSON.stringify(healthy).slice(0, 400));
    assert.equal(healthy.guards.balance, 'ok');
    assert.equal(healthy.balance_covers_value_and_fee, true);
    assert.notEqual(healthy.worst_case_fee, '0');
  });

  // The gas estimate needs a fee quote of its own, so a node with none is refused there.
  node.fees = false; node.balance = 10n * ONE;
  const noQuote = await localSimulate(CHAIN, PAYEE, ONE / 1000n);
  await check('a node that quotes no fee at all is a refusal, not a fee of 0', () => {
    assert.equal(noQuote.ok, false, JSON.stringify(noQuote).slice(0, 400));
    assert.match(String(noQuote.stage), /fee_estimate|estimate_gas/, JSON.stringify(noQuote).slice(0, 400));
    assert.equal(noQuote.worst_case_fee, undefined);
  });

  // The quote fails only after the gas estimate and the call went through: the step that used to read it as 0.
  node.fees = true; node.dropFeesAfterCall = true; node.balance = 10n * ONE;
  const lateFail = await localSimulate(CHAIN, PAYEE, ONE / 1000n);
  node.dropFeesAfterCall = false;
  await check('a fee quote that fails after the gas estimate is a refusal at fee_estimate', () => {
    assert.equal(lateFail.ok, false, JSON.stringify(lateFail).slice(0, 400));
    assert.match(String(lateFail.stage), /^fee_estimate/, JSON.stringify(lateFail).slice(0, 400));
    assert.equal(lateFail.worst_case_fee, undefined);
  });

  node.fees = true; node.balance = ONE;
  const exact = await localSimulate(CHAIN, PAYEE, ONE);
  await check('a balance equal to the value, with nothing left for the fee, makes the verdict false', () => {
    assert.equal(exact.ok, false, JSON.stringify(exact).slice(0, 400));
    assert.equal(exact.balance_covers_value_and_fee, false);
    assert.match(String(exact.guards.balance), /would fail/);
    assert.equal(exact.guards.fee_cap, 'ok');
  });

  /* P. the url stored with an approval */

  console.log('\nP. The approval url is spelled as the authorization guard spells the resource\n');

  await check('a percent-escaped unreserved character is that character in both', () => {
    assert.equal(approvalResourceUrl('https://pay.example/it%65m?x=1'), 'https://pay.example/item');
    assert.equal(authorizationResource('https://pay.example/it%65m?x=1'), 'https://pay.example/item?x=1');
  });
  await check('control: an empty path segment is a resource of its own, as it is to the URL standard', () => {
    assert.notEqual(authorizationResource('https://pay.example//item'), authorizationResource('https://pay.example/item'));
  });
} finally {
  rpc.close();
  rpc.closeAllConnections();
}

console.log(`\naudit-11425: ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
