/**
 * 1.14.32 regression tests. Each section has a control that held before
 * 1.14.32 and a check that 1.14.31 does not pass.
 *
 * T. A tools.allow or tools.deny entry that names no tool stops the server.
 * A. Forty hex digits with no "0x" in recipients, contracts or assets stop
 *    the server, where an entry with no zero digit loaded as a Solana
 *    address and matched nothing.
 * K. An approval row with no scheme covers no payment that names one.
 * Q. quote_x402 refuses an "exact" requirement in a token with no EIP-3009,
 *    as pay_x402 does.
 * H. The caller's headers are part of the reuse key: a second call that
 *    differs only in a header signs its own authorization.
 * V. After the payment was handed over, a refusal reads payment_made null,
 *    and an answer too large or too deep to show still returns the outcome.
 * P. When the paid retry of an automatic payment fails, the error carries
 *    the payment.
 * F. An allowance increase is refused while the wallet has a transaction
 *    waiting to be mined that this process did not send.
 *
 * T, Q, H, V and P drive build/index.js in child processes that carry none
 * of this process's AGENTWALLET_* variables. A and K import build modules
 * that read no environment. F imports build/local-wallet.js into this
 * process and sets local-mode variables: keep it last.
 *
 * Every mock is on 127.0.0.1; the keys are throwaways and what they sign goes
 * to the loopback mocks only.
 *
 * Run: node test/audit-11432.test.mjs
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

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11432-'));
const CHAIN = 8453;
const KEY = '0x' + '1'.repeat(64); // throwaway
const WALLET = privateKeyToAccount(KEY).address;
const SELLER = '0x000000000000000000000000000000000000dEaD';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const USDT_ETH = '0xdAC17F958D2ee523a2206206994597C13D831ec7';
const USDC_ETH = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const BARE = 'aabbccddeeffaabbccddeeffaabbccddeeffaabb'; // forty hex digits, none of them a zero
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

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

/** Start the server and say whether it came up: { started, code, stderr }. */
async function boot(env) {
  const child = spawn(process.execPath, [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  let buf = '';
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((r) => child.on('exit', (code) => r({ started: false, code })));
  const answered = new Promise((r) => child.stdout.on('data', (d) => { buf += d; if (buf.includes('"id":1')) r({ started: true, code: null }); }));
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } }) + '\n');
  const timeout = new Promise((r) => setTimeout(() => r({ started: false, code: 'timeout' }), 20000));
  const first = await Promise.race([exited, answered, timeout]);
  child.kill();
  await exited;
  return { ...first, stderr };
}

/** One server process; the calls are made one after another. */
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
  const out = [];
  for (const c of calls) out.push(text(await call('tools/call', c)));
  child.kill();
  await exited;
  return { out, stderr };
}

/* A loopback custodian for the hosted sections. */
const api = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: CHAIN, result: '0x' } : { id: 1, address: WALLET }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });

/* A loopback node for the local-mode children: it never mines. */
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
        case 'eth_getCode': return ok('0x');
        case 'eth_call': return ok('0x');
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const local = (extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });

/* One paywall for Q, H and V. It records what each paid request carried. */
const paidHits = [];
const DEEP = '['.repeat(40) + ']'.repeat(40);
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const path = req.url.split('?')[0];
    const header = req.headers['x-payment'];
    const require = (network, asset) => {
      res.statusCode = 402;
      res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network, maxAmountRequired: '10000', asset, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }] }));
    };
    if (path === '/quote/usdt') return require('ethereum', USDT_ETH);
    if (path === '/quote/usdc') return require('ethereum', USDC_ETH);
    if (!header) return require('base', USDC);
    let nonce = null;
    try { nonce = JSON.parse(Buffer.from(String(header), 'base64').toString('utf8')).payload.authorization.nonce; } catch { /* recorded as null */ }
    paidHits.push({ path, account: req.headers['x-account'] ?? null, nonce });
    if (path === '/v/refused') { res.statusCode = 402; return res.end(JSON.stringify({ x402Version: 1, error: 'declined by the facilitator', accepts: [] })); }
    if (path === '/v/failed') { res.statusCode = 500; return res.end(JSON.stringify({ error: 'upstream failed' })); }
    if (path === '/v/deep') return res.end(DEEP);
    if (path === '/v/big') return res.end(JSON.stringify({ filler: 'x'.repeat(5 * 1024 * 1024) }));
    res.end(JSON.stringify({ delivered_to: req.headers['x-account'] ?? null }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const at = (path) => `http://127.0.0.1:${paywall.address().port}${path}`;
const pay = (url, extra = {}) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1, ...extra } });
const quote = (url) => ({ name: 'quote_x402', arguments: { url } });

/* T. a tools entry that names no tool */

console.log('\nT. A tools entry that names no tool stops the server\n');

const tTypo = await boot(withPolicy('t-typo', { version: 1, tools: { deny: ['send_transactoin'] } }, hosted()));
await check('tools.deny with a misspelled name stops the server and names the entry', () => {
  assert.equal(tTypo.started, false, 'the server started with a deny entry that hides nothing; stderr: ' + tTypo.stderr.slice(-300));
  assert.equal(tTypo.code, 1);
  assert.match(tTypo.stderr, /tools\.deny: "send_transactoin" is not a tool this server has/);
});
const tAllowTypo = await boot(withPolicy('t-allow-typo', { version: 1, tools: { allow: ['pay_x402', 'qoute_x402'] } }, hosted()));
await check('tools.allow with a misspelled name stops the server too', () => {
  assert.equal(tAllowTypo.started, false, tAllowTypo.stderr.slice(-300));
  assert.match(tAllowTypo.stderr, /tools\.allow: "qoute_x402" is not a tool this server has/);
});
const tGood = await session(withPolicy('t-good', { version: 1, tools: { deny: ['send_transaction', 'wallet_mode'] } }, hosted()), [{ name: 'spend_policy', arguments: {} }]);
await check('control: the right spelling loads and hides the tool; a tool that is always registered may be named', () => {
  const r = json(tGood.out[0]);
  assert.ok(r, tGood.out[0] + tGood.stderr);
  assert.ok(JSON.stringify(r).includes('send_transaction'), tGood.out[0]);
  assert.ok(Array.isArray(r.tools_hidden_by_policy) && r.tools_hidden_by_policy.includes('send_transaction'), tGood.out[0]);
});

/* A. forty hex digits with no 0x */

console.log('\nA. An EVM address written without its 0x stops the server\n');

const { parsePolicy, recipientAllowed, contractDenied, unknownToolEntry } = await import('../build/policy.js');
const refused = (policy) => { try { parsePolicy(JSON.stringify({ version: 1, ...policy })); return null; } catch (e) { return String(e.message); } };
await check('recipients.deny and recipients.allow refuse the bare form', () => {
  assert.match(refused({ recipients: { deny: [BARE] } }) ?? 'loaded', /recipients\.deny\.0: .*0x/);
  assert.match(refused({ recipients: { allow: [BARE] } }) ?? 'loaded', /recipients\.allow\.0: .*0x/);
});
await check('contracts.deny refuses it bare and chain-scoped, and assets.allow refuses it', () => {
  assert.match(refused({ contracts: { deny: [BARE] } }) ?? 'loaded', /contracts\.deny\.0: .*0x/);
  assert.match(refused({ contracts: { deny: [`8453:${BARE}`] } }) ?? 'loaded', /contracts\.deny\.0: .*0x/);
  assert.match(refused({ contracts: { allow: [`8453:${BARE}`] } }) ?? 'loaded', /contracts\.allow\.0: .*0x/);
  assert.match(refused({ assets: { allow: [BARE] } }) ?? 'loaded', /assets\.allow\.0: .*0x/);
});
await check('control: the 0x form loads and denies, and a Solana address still loads', () => {
  const p = parsePolicy(JSON.stringify({ version: 1, recipients: { deny: ['0x' + BARE, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'] }, contracts: { deny: [`8453:0x${BARE}`] } }));
  assert.equal(recipientAllowed(p, '0x' + BARE.toUpperCase()).ok, false);
  assert.equal(contractDenied(p, '0x' + BARE, 8453), true);
  assert.equal(contractDenied(p, '0x' + BARE, 1), false);
});
await check('control: a bare entry with a zero in it was refused before and still is', () => {
  assert.notEqual(refused({ recipients: { deny: ['a0bbccddeeffaabbccddeeffaabbccddeeffaabb'] } }), null);
});
const aBoot = await boot(withPolicy('a-bare', { version: 1, recipients: { deny: [BARE] } }, hosted()));
await check('the server does not start on such a policy', () => {
  assert.equal(aBoot.started, false, aBoot.stderr.slice(-300));
  assert.match(aBoot.stderr, /recipients\.deny\.0/);
});
await check('unknownToolEntry names the first stray entry and passes a clean list', () => {
  assert.equal(typeof unknownToolEntry, 'function', 'policy.js has no unknownToolEntry');
  const p = parsePolicy(JSON.stringify({ version: 1, tools: { deny: ['pay_x402', 'nope'] } }));
  assert.deepEqual(unknownToolEntry(p, ['pay_x402', 'quote_x402']), { list: 'deny', name: 'nope' });
  assert.equal(unknownToolEntry(parsePolicy(JSON.stringify({ version: 1, tools: { allow: ['pay_x402'] } })), ['pay_x402']), null);
  assert.equal(unknownToolEntry(parsePolicy(JSON.stringify({ version: 1 })), ['pay_x402']), null);
});

/* K. an approval row with no scheme */

console.log('\nK. An approval with no scheme covers no payment that names one\n');

const { approvalRefusal } = await import('../build/x402-payment.js');
const wantK = { walletId: 14, chainId: 8453, asset: USDC, payTo: SELLER, rawAmount: '5000000', scheme: 'exact' };
const rowK = { status: 'approved', used: '0', wallet_id: '14', chain_id: '8453', asset: USDC.toLowerCase(), pay_to: SELLER.toLowerCase(), value: '5000000' };
await check('control: a row for "exact" covers an "exact" payment and not an "upto" one', () => {
  assert.equal(approvalRefusal('7', { ...rowK, scheme: 'exact' }, wantK, false), null);
  assert.match(approvalRefusal('7', { ...rowK, scheme: 'exact' }, { ...wantK, scheme: 'upto' }, false).error, /does not cover/);
});
await check('a row with no scheme does not cover a payment that names one', () => {
  const r = approvalRefusal('7', rowK, wantK, false);
  assert.ok(r, 'a row with no scheme was accepted for an "exact" payment');
  assert.match(r.error, /does not cover/);
  assert.ok(approvalRefusal('7', { ...rowK, scheme: '' }, { ...wantK, scheme: 'upto' }, false));
});
await check('a row that names a scheme does not cover a request that names none', () => {
  const { scheme: _none, ...bare } = wantK;
  assert.ok(approvalRefusal('7', { ...rowK, scheme: 'exact' }, bare, false));
});

/* Q. quote_x402 and a token with no EIP-3009 */

console.log('\nQ. quote_x402 refuses an "exact" requirement in a token with no EIP-3009\n');

const qRun = await session(hosted(), [quote(at('/quote/usdt')), quote(at('/quote/usdc')), pay(at('/quote/usdt'))], { preload: true });
await check('an "exact" USDT requirement is not quoted as payable', () => {
  const r = json(qRun.out[0]);
  assert.ok(r, qRun.out[0] + qRun.stderr);
  assert.equal(r.would_pay, false, qRun.out[0]);
  assert.ok(r.refusals.some((x) => /EIP-3009/.test(x)), qRun.out[0]);
});
await check('control: the same requirement in USDC quotes as payable, and pay_x402 refuses the USDT one as before', () => {
  const usdc = json(qRun.out[1]);
  assert.ok(usdc, qRun.out[1]);
  assert.equal(usdc.would_pay, true, qRun.out[1]);
  const paid = json(qRun.out[2]);
  assert.ok(paid, qRun.out[2]);
  assert.equal(paid.payment_made, false);
  assert.match(String(paid.error), /EIP-3009/);
});

/* H. the caller's headers and the reuse key */

console.log('\nH. A call that differs only in a header signs its own authorization\n');

const account = (name, key = 'X-Account') => ({ headers: JSON.stringify({ [key]: name }) });
const hRun = await session(local(), [
  pay(at('/h/credit'), account('alice')),
  pay(at('/h/credit'), account('bob')),
  pay(at('/h/credit'), account('bob')),
  pay(at('/h/credit'), account('bob', 'x-account')),
  pay(at('/h/plain')),
  pay(at('/h/plain')),
], { preload: true });
const hOut = hRun.out.map(json);
const hHits = paidHits.filter((h) => h.path === '/h/credit');
await check('the second account is paid for with its own authorization', () => {
  assert.ok(hOut[0] && hOut[1], hRun.out.join('\n') + hRun.stderr);
  assert.equal(hOut[0].payment_made, true, hRun.out[0]);
  assert.equal(hOut[1].payment_made, true, hRun.out[1]);
  assert.equal(hOut[1].authorization_reused, false, 'the first account\'s authorization was re-sent for the second: ' + hRun.out[1].slice(0, 300));
  assert.ok(hHits[0].nonce && hHits[1].nonce && hHits[0].nonce !== hHits[1].nonce, JSON.stringify(hHits));
  assert.deepEqual([hHits[0].account, hHits[1].account], ['alice', 'bob']);
});
await check('control: the same header again re-sends that authorization, whatever the case of its name', () => {
  assert.equal(hOut[2].authorization_reused, true, hRun.out[2]);
  assert.equal(hOut[3].authorization_reused, true, hRun.out[3]);
  assert.equal(hHits[2].nonce, hHits[1].nonce);
  assert.equal(hHits[3].nonce, hHits[1].nonce);
});
await check('control: with no headers a repeat still re-sends', () => {
  assert.equal(hOut[4].authorization_reused, false, hRun.out[4]);
  assert.equal(hOut[5].authorization_reused, true, hRun.out[5]);
});

/* V. what is reported once the payment was handed over */

console.log('\nV. A refusal after the handover is not reported as "not paid"\n');

const { settlementVerdict } = await import('../build/x402-eip3009.js');
await check('the verdict is null after a handover and false without one', () => {
  assert.deepEqual(settlementVerdict(402, null, false, true), { payment_made: null, outcome: 'refused' });
  assert.deepEqual(settlementVerdict(500, { success: true }, false, true), { payment_made: null, outcome: 'refused' });
  assert.deepEqual(settlementVerdict(200, { success: false }, false, true), { payment_made: null, outcome: 'server_reports_failure' });
  assert.deepEqual(settlementVerdict(402, null, false), { payment_made: false, outcome: 'refused' });
  assert.deepEqual(settlementVerdict(200, null, false, true), { payment_made: true, outcome: 'paid' });
  assert.deepEqual(settlementVerdict(200, null, true, true), { payment_made: null, outcome: 'unknown' });
});
const vRun = await session(local(), [pay(at('/v/refused')), pay(at('/v/failed')), pay(at('/v/deep')), pay(at('/v/big')), pay(at('/v/fine'))], { preload: true });
const vOut = vRun.out.map(json);
await check('a 402 after the authorization was sent reads payment_made null, with the authorization and a note', () => {
  const r = vOut[0];
  assert.ok(r, vRun.out[0] + vRun.stderr);
  assert.equal(r.payment_made, null, vRun.out[0].slice(0, 400));
  assert.equal(r.payment_outcome, 'refused');
  assert.match(String(r.payment_note), /can settle it until it expires/);
  assert.ok(r.authorization?.nonce, vRun.out[0].slice(0, 400));
  assert.equal(paidHits.some((h) => h.path === '/v/refused' && h.nonce === r.authorization.nonce), true);
});
await check('a 500 after the authorization was sent reads the same way', () => {
  const r = vOut[1];
  assert.ok(r, vRun.out[1]);
  assert.equal(r.payment_made, null, vRun.out[1].slice(0, 400));
  assert.equal(r.payment_outcome, 'refused');
});
await check('an answer nested past the depth limit still returns the outcome', () => {
  const r = vOut[2];
  assert.ok(r, 'no result, only: ' + vRun.out[2].slice(0, 300));
  assert.equal(r.payment_made, true);
  assert.ok(r.authorization?.nonce);
  assert.equal(r.response, null);
  assert.match(String(r.response_error), /could not be shown/);
});
await check('an answer over the size limit still returns the outcome', () => {
  const r = vOut[3];
  assert.ok(r, 'no result, only: ' + vRun.out[3].slice(0, 300));
  assert.equal(r.payment_made, true);
  assert.ok(r.authorization?.nonce);
  assert.match(String(r.response_error), /could not be read/);
});
await check('control: an ordinary paid answer is unchanged', () => {
  const r = vOut[4];
  assert.ok(r, vRun.out[4]);
  assert.equal(r.payment_made, true);
  assert.equal(r.payment_outcome, 'paid');
  assert.equal(r.payment_note, undefined);
  assert.equal(r.response_error, undefined);
  assert.deepEqual(r.response, { delivered_to: null });
});

/* P. the automatic payment when its paid retry fails */

console.log('\nP. A failed retry after an automatic payment says the fee was paid\n');

const FEE_TX = '0x' + 'fe'.repeat(32);
const metered = { fees: 0, retries: 0, failRetry: true };
const apiP = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.method === 'POST' && /^\/wallets\/1\/(send|sign)$/.test(req.url)) {
      if (req.headers['x-agw-skip-x402'] === 'true') { metered.fees++; return res.end(JSON.stringify({ success: true, tx_hash: FEE_TX, chain_id: CHAIN })); }
      if (!req.headers['x-payment']) { res.statusCode = 402; return res.end(JSON.stringify({ error: 'metered route', x402Version: 1, accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '5000', asset: USDC, payTo: SELLER }] })); }
      metered.retries++;
      if (metered.failRetry) { res.statusCode = 500; return res.end(JSON.stringify({ error: 'backend unavailable' })); }
      return res.end(JSON.stringify({ success: true, signed_tx: '0xdead', chain_id: CHAIN }));
    }
    res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
  });
});
await new Promise((r) => apiP.listen(0, '127.0.0.1', r));
const envP = cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${apiP.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1' });
const signCall = { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to: SELLER, value: '0', data: '' } };
const pFail = await session(envP, [signCall]);
await check('the error of a failed paid retry names the fee that was already paid', () => {
  assert.equal(metered.fees, 1, 'the fee was not paid; ' + pFail.out[0] + pFail.stderr.slice(-300));
  assert.equal(metered.retries, 1);
  assert.match(pFail.out[0], /backend unavailable/);
  assert.match(pFail.out[0], /had already been paid/);
  assert.ok(pFail.out[0].includes(FEE_TX), pFail.out[0]);
  assert.match(pFail.out[0], /0\.005 USDC/);
});
metered.failRetry = false;
const pOk = await session(envP, [signCall]);
await check('control: a retry that succeeds carries the payment in the result, as before', () => {
  const r = json(pOk.out[0]);
  assert.ok(r, pOk.out[0]);
  assert.equal(r.autopay_payment?.tx_hash, FEE_TX);
});
for (const s of [api, apiP, paywall, node]) { s.closeAllConnections?.(); s.close(); }

/* F. a transaction waiting to be mined that this process did not send. Sets local-mode variables: keep last. */

console.log('\nF. An allowance increase waits for a pending transaction this process did not send\n');

const ERC20 = parseAbi(['function increaseAllowance(address,uint256) returns (bool)', 'function approve(address,uint256) returns (bool)']);
const hex64 = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const chain = { mined: 5, pending: 6, pendingFails: false, broadcasts: [] }; // five mined, and nonce 5 waiting: sent by something else
const nodeF = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') {
      if (rpc.params[1] === 'latest') return reply({ result: '0x' + chain.mined.toString(16) });
      return chain.pendingFails ? reply({ error: { code: -32000, message: 'mock: the pending count is not available' } }) : reply({ result: '0x' + chain.pending.toString(16) });
    }
    if (rpc.method === 'eth_estimateGas') return reply({ result: '0x186a0' });
    if (rpc.method === 'eth_sendRawTransaction') { chain.broadcasts.push(parseTransaction(rpc.params[0])); chain.pending++; return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return reply({ result: hex64(6) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: hex64(0) });
      return reply({ result: '0x' });
    }
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => nodeF.listen(0, '127.0.0.1', r));
process.env.AGENTWALLET_PRIVATE_KEY = KEY;
process.env.AGENTWALLET_MAX_TX_TOKEN = '1'; // 1,000,000 base units at 6 decimals
process.env[`AGENTWALLET_RPC_${CHAIN}`] = `http://127.0.0.1:${nodeF.address().port}/`;
delete process.env.AGENTWALLET_POLICY;
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
const { localSend } = await import('../build/local-wallet.js');

const CAP = 1000000n;
const FEES = { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' };
let tokenNo = 0;
const nextToken = () => '0x' + (0xf0 + ++tokenNo).toString(16).padStart(40, '0'); // outside the registry; the mock answers 6 decimals
const inc = (n) => encodeFunctionData({ abi: ERC20, functionName: 'increaseAllowance', args: [SELLER, n] });
const approve = (n) => encodeFunctionData({ abi: ERC20, functionName: 'approve', args: [SELLER, n] });
const outcome = async (p) => { try { const r = await p; return { sent: true, message: JSON.stringify(r) }; } catch (e) { return { sent: false, message: String(e.message) }; } };

await check('an increase is refused while a nonce this process did not send is waiting', async () => {
  const before = chain.broadcasts.length;
  const r = await outcome(localSend(CHAIN, nextToken(), 0n, inc(CAP), FEES));
  assert.equal(r.sent, false, 'a cap-sized increase was signed behind a pending transaction this process knows nothing about');
  assert.match(r.message, /waiting to be mined \(nonce 5\) that this server did not send/);
  assert.equal(chain.broadcasts.length, before);
});
await check('control: an approve with an absolute amount still goes out', async () => {
  const r = await outcome(localSend(CHAIN, nextToken(), 0n, approve(CAP), FEES));
  assert.equal(r.sent, true, r.message);
});
await check('once the other transaction is mined, this process\'s own pending send does not block an increase', async () => {
  chain.mined = 6; // nonce 5 is mined; the approve above waits at nonce 6
  const r = await outcome(localSend(CHAIN, nextToken(), 0n, inc(CAP), FEES));
  assert.equal(r.sent, true, r.message);
});
await check('a pending count the node will not give refuses the increase', async () => {
  chain.pendingFails = true;
  const before = chain.broadcasts.length;
  const r = await outcome(localSend(CHAIN, nextToken(), 0n, inc(CAP), FEES));
  chain.pendingFails = false;
  assert.equal(r.sent, false, r.message);
  assert.match(r.message, /could not read the wallet's transaction counts/);
  assert.equal(chain.broadcasts.length, before);
});
await check('control: with nothing waiting an increase goes out', async () => {
  chain.mined = chain.pending;
  const r = await outcome(localSend(CHAIN, nextToken(), 0n, inc(CAP), FEES));
  assert.equal(r.sent, true, r.message);
});
nodeF.closeAllConnections?.();
nodeF.close();

/* SUMMARY */

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
