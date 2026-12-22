/**
 * 1.14.30 regression tests. Each section has a control that held before
 * 1.14.30 and a check that 1.14.29 does not pass.
 *
 * A. An approval is held to the URL it was requested for when the path
 *    holds an "@": the request sends the path with the "@" escaped, so the
 *    server keeps the URL, and a row that stored no URL covers no payment.
 * B. A dollar budget or a per_host entry with no figure in it stops the
 *    server, as an empty native_budget entry already did.
 * C. An address in recipients.deny is found in calldata at any byte
 *    position: at an offset that is not a multiple of 32, and packed with
 *    no padding inside a bytes argument.
 * T. Text from outside is printable wherever it comes out: the payments
 *    list and the JSONL export, a Bazaar listing, a token's name and symbol,
 *    and the refusal simulate_transaction returns.
 * P. The automatic x402 payment a hosted wallet makes for the API host
 *    asks the human above the policy's approval.above, as pay_x402 does.
 *
 * A, B, C and the first part of T import the build into this process.
 * The rest drives build/index.js in child processes against an API host on
 * 127.0.0.1; nothing leaves the machine.
 *
 * Run: node test/audit-11430.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeAbiParameters, encodeAbiParameters } from 'viem';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const { approvalRefusal, approvalResourceUrl, authorizationResource } = await import('../build/x402-payment.js');
const { parsePolicy, deniedCalldataWord } = await import('../build/policy.js');
const { Ledger } = await import('../build/ledger.js');
const { summarize } = await import('../build/discovery.js');
const { printableLabel, printableJson } = await import('../build/text.js');

const dir = mkdtempSync(join(tmpdir(), 'agw-11430-'));
const INDEX = new URL('../build/index.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEAD = '0x000000000000000000000000000000000000dEaD';

/* The characters under test, built from their numbers so this file holds none of them. */
const ESC = String.fromCharCode(0x1b);
const CSI8 = String.fromCharCode(0x9b);  // the one-byte form of ESC [
const RLO = String.fromCharCode(0x202e); // right-to-left override
const LSEP = String.fromCharCode(0x2028);
const BOM = String.fromCharCode(0xfeff);
const hasUnprintable = (s) => {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x09 || c === 0x0a || c === 0x0d) continue;
    if (c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c === 0xfeff) return true;
  }
  return false;
};
/** Neither the character nor a JSON spelling of one (backslash, u, four hex digits). */
const BS = String.fromCharCode(92);
const clean = (text) => !hasUnprintable(text) && !['u001b', 'u009b', 'u202e', 'u2028', 'ufeff'].some((e) => text.toLowerCase().includes(BS + e));

/* A. approvals and a path that holds an "@" */

console.log('\nA. An approval for a path that holds an "@" is held to its URL\n');

const row = (url) => ({ status: 'approved', used: '0', wallet_id: '1', chain_id: '8453', asset: USDC_BASE.toLowerCase(), pay_to: DEAD.toLowerCase(), value: '2000000', scheme: 'exact', url });
const want = (url) => ({ walletId: 1, chainId: 8453, asset: USDC_BASE, payTo: DEAD, rawAmount: '2000000', scheme: 'exact', url });
const AT = 'https://shop.example/@alice/item';

await check('the URL sent with an approval request holds no "@", so the server keeps it', () => {
  assert.equal(approvalResourceUrl(AT), 'https://shop.example/%40alice/item');
  assert.equal(approvalResourceUrl('https://shop.example/files/report@2x.png?v=1'), 'https://shop.example/files/report%402x.png');
  assert.equal(approvalResourceUrl('https://user@shop.example/a'), 'https://shop.example/a');
});
await check('control: a path with no "@" is spelled as before, and the resource key of a payment is unchanged', () => {
  assert.equal(approvalResourceUrl('https://shop.example/unlock/item-a?x=1'), 'https://shop.example/unlock/item-a');
  assert.equal(authorizationResource(AT + '?id=1'), AT + '?id=1');
});
await check('the stored copy covers its own URL, written with "@" or with "%40"', () => {
  const stored = approvalResourceUrl(AT);
  assert.equal(approvalRefusal('7', row(stored), want(AT), false), null);
  assert.equal(approvalRefusal('7', row(stored), want('https://shop.example/%40alice/item'), false), null);
  assert.equal(approvalRefusal('7', row(stored), want(AT + '?q=2'), false), null);
});
await check('and no other: another path or another host is refused', () => {
  const stored = approvalResourceUrl(AT);
  for (const u of ['https://shop.example/@bob/item', 'https://shop.example/@alice/other', 'https://other.example/@alice/item', 'https://shop.example/alice/item']) {
    const r = approvalRefusal('7', row(stored), want(u), false);
    assert.ok(r, `accepted: ${u}`);
    assert.match(r.error, /requested for another URL/);
  }
});
await check('a row that stored no URL covers no payment, at the URL it was asked for or any other', () => {
  for (const stored of ['', '   ', null, undefined]) {
    for (const u of [AT, 'https://other.example/pay']) {
      const r = approvalRefusal('7', row(stored), want(u), false);
      assert.ok(r, `accepted: stored ${JSON.stringify(stored)} at ${u}`);
      assert.match(r.error, /not tied to a URL/);
    }
  }
});
await check('control: the other fields are still checked first, and a stored URL still covers its own', () => {
  assert.match(approvalRefusal('7', { ...row(''), used: '1' }, want(AT), false).error, /already used/);
  assert.match(approvalRefusal('7', { ...row(''), value: '1' }, want(AT), false).error, /does not cover/);
  assert.equal(approvalRefusal('7', row('https://shop.example/unlock/item-a'), want('https://shop.example/unlock/item-a'), false), null);
});

/* B. empty budgets */

console.log('\nB. A budget with no figure in it stops the server\n');

const parses = (p) => { try { parsePolicy(JSON.stringify(p)); return null; } catch (e) { return String(e.message); } };
await check('an empty budget is refused, by name', () => {
  assert.match(parses({ version: 1, budget: {} }), /policy field budget: set daily, monthly or total/);
});
await check('an empty per_host entry is refused, by name, beside a filled one', () => {
  assert.match(parses({ version: 1, per_host: { 'api.example.com': {} } }), /policy field per_host\.api\.example\.com: set daily, monthly or per_payment/);
  assert.match(parses({ version: 1, per_host: { 'a.example.com': { daily: '1' }, '*.example.org': {} } }), /per_host\.\*\.example\.org/);
});
await check('control: a budget or an entry with any one figure loads, and so does a policy with neither', () => {
  for (const p of [
    { version: 1, budget: { daily: '1' } }, { version: 1, budget: { monthly: '5' } }, { version: 1, budget: { total: '100' } },
    { version: 1, per_host: { 'api.example.com': { per_payment: '0.10' } } }, { version: 1, per_host: { 'api.example.com': { daily: '1' } } }, { version: 1, per_host: { 'api.example.com': { monthly: '9' } } },
    { version: 1 }, { version: 1, per_host: {} },
  ]) assert.equal(parses(p), null, JSON.stringify(p));
});
await check('control: an empty native_budget entry is refused as before', () => {
  assert.match(parses({ version: 1, native_budget: { 8453: {} } }), /native_budget\.8453: set daily, monthly or total/);
});
const startup = await new Promise((resolve) => {
  const f = join(dir, 'empty-budget.json');
  writeFileSync(f, JSON.stringify({ version: 1, budget: {} }));
  const child = spawn(process.execPath, [INDEX], { env: { ...process.env, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_POLICY: f }, stdio: ['pipe', 'pipe', 'pipe'] });
  let err = '';
  child.stderr.on('data', (d) => { err += d; });
  const t = setTimeout(() => child.kill(), 15000);
  child.on('exit', (code) => { clearTimeout(t); resolve({ code, err }); });
});
await check('the server itself does not start on an empty budget', () => {
  assert.notEqual(startup.code, 0, startup.err);
  assert.match(startup.err, /policy field budget/);
});

/* C. the denied address at any byte */

console.log('\nC. A denied address is found wherever it sits in the calldata\n');

const DENIED = '0xdead00000000000000000000000000000000beef';
const OTHER = '0x1111111111111111111111111111111111111111';
const denyPolicy = { version: 1, recipients: { deny: [DENIED] } };
const word = (h) => h.padStart(64, '0');
const addrWord = word(DENIED.slice(2));

await check('control: an aligned argument word is matched, and a call that carries other addresses is not', () => {
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + word('20') + word('1') + addrWord), DENIED);
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678' + word('20') + word('1') + word(OTHER.slice(2))), null);
  assert.equal(deniedCalldataWord(denyPolicy, '0x12345678'), null);
  assert.equal(deniedCalldataWord({ version: 1 }, '0x12345678' + addrWord), null);
});
await check('an address[] whose offset is 0x21 decodes to the denied address, and is matched', () => {
  const shifted = '0x12345678' + word('21') + '00' + word('1') + addrWord + '00'.repeat(31);
  const decoded = decodeAbiParameters([{ type: 'address[]' }], '0x' + shifted.slice(10));
  assert.equal(decoded[0][0].toLowerCase(), DENIED, 'the test calldata does not decode to the denied address');
  assert.equal(deniedCalldataWord(denyPolicy, shifted), DENIED);
});
await check('every shift from 1 to 31 bytes is matched', () => {
  for (let n = 1; n < 32; n++) {
    const data = '0x12345678' + word((32 + n).toString(16)) + '00'.repeat(n) + word('1') + addrWord + '00'.repeat(32 - n);
    assert.equal(deniedCalldataWord(denyPolicy, data), DENIED, `shift ${n}`);
  }
});
await check('an address packed with no padding inside a bytes argument (a swap path) is matched', () => {
  const path = OTHER.slice(2) + '000bb8' + DENIED.slice(2) + '0001f4' + OTHER.slice(2);
  const data = '0xc04b8d59' + encodeAbiParameters([{ type: 'bytes' }, { type: 'uint256' }], ['0x' + path, 5n]).slice(2);
  assert.equal(deniedCalldataWord(denyPolicy, data), DENIED);
  const without = '0xc04b8d59' + encodeAbiParameters([{ type: 'bytes' }, { type: 'uint256' }], ['0x' + OTHER.slice(2) + '000bb8' + OTHER.slice(2), 5n]).slice(2);
  assert.equal(deniedCalldataWord(denyPolicy, without), null);
});
await check('a long call is read in well under a second with a full deny list', () => {
  const many = { version: 1, recipients: { deny: [...Array.from({ length: 999 }, (_, i) => '0x' + (i + 1).toString(16).padStart(40, '0')), DENIED] } };
  const data = '0x12345678' + 'ab'.repeat(120000) + DENIED.slice(2);
  const t0 = Date.now();
  assert.equal(deniedCalldataWord(many, data), DENIED);
  assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`);
});

/* T. printable text */

console.log('\nT. Text from outside is printable wherever it comes out\n');

await check('printableLabel removes what it finds and puts nothing in its place', () => {
  assert.equal(printableLabel(`US${RLO}DC${ESC}[2J${CSI8}${LSEP}${BOM}`), 'USDC[2J');
  assert.equal(printableLabel('Plain Token'), 'Plain Token');
});
await check('printableJson cleans every string and every key, and leaves other values alone', () => {
  const text = JSON.stringify({ a: `x${CSI8}y`, [`k${RLO}`]: [`z${ESC}`, 3, null, true], n: { deep: `q${LSEP}r\ts\nt` } }, printableJson);
  assert.equal(clean(text), true, text);
  assert.deepEqual(JSON.parse(text), { a: 'xy', 'k ': ['z', 3, null, true], n: { deep: 'qr\ts\nt' } });
});

const ledgerPath = join(dir, 'text-ledger.jsonl');
const L = new Ledger(ledgerPath);
const spend = (host) => L.reserve({ tool: 'pay_x402', mode: 'local', wallet: '0x2222222222222222222222222222222222222222', chainId: 8453, asset: USDC_BASE, assetLabel: 'USDC', decimals: 6, raw: '1000000', usd: '1', to: DEAD, host, resource: `https://${host}/api`, method: 'GET' }, {});
const dirty = `refused ${ESC}[2J${CSI8}2J${RLO}evil${LSEP}`;
const s1 = spend('seller.example');
L.settle(s1, 'failed', dirty);
/* A line as an earlier version wrote it: the detail goes into the file as it came. */
const s2 = spend('old.example');
L.follow({ kind: 'settle', ref: s2, outcome: 'failed', detail: dirty });
await check('a new ledger line is written without the control characters', () => {
  const fresh = new Ledger(ledgerPath);
  const p = fresh.payments({ limit: 10 }).find((x) => x.seq === s1);
  assert.equal(p.outcome_detail, 'refused [2J2Jevil');
});
await check('a line an earlier version wrote is cleaned in list_payments, the JSONL export and the CSV export', () => {
  const fresh = new Ledger(ledgerPath);
  for (const [name, text] of [['payments', JSON.stringify(fresh.payments({ limit: 10 }))], ['jsonl', fresh.jsonl()], ['csv', fresh.csv()]]) {
    assert.match(text, /old\.example/, name);
    assert.equal(clean(text), true, `${name}: ${text.slice(0, 400)}`);
    assert.match(text, /refused \[2J2Jevil/, name);
  }
});
await check('control: the export still holds every field of every spend, and the file still verifies', () => {
  const fresh = new Ledger(ledgerPath);
  const lines = fresh.jsonl().trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.deepEqual(lines.map((l) => [l.host, l.amount, l.outcome, l.to]), [['seller.example', '1', 'failed', DEAD], ['old.example', '1', 'failed', DEAD]]);
  assert.equal(fresh.size(), 4);
});

await check('a Bazaar listing is summarised as printable lines', () => {
  const d = summarize({
    resource: 'https://seller.example/api', serviceName: `Safe${ESC}[2J${CSI8}2J Service`, description: `Desc${RLO}fake${LSEP}next`, tags: [`tag${CSI8}31m`, 'plain'], lastUpdated: `2026${BOM}`,
    accepts: [{ scheme: `exact${RLO}`, network: `base${CSI8}`, asset: `${RLO}0xabc`, maxAmountRequired: '1' }],
    extensions: { bazaar: { info: { input: { method: `get${ESC}` } } } },
  });
  assert.equal(clean(JSON.stringify(d)), true, JSON.stringify(d));
  assert.match(d.service, /Safe.*Service/);
  assert.equal(d.tags[1], 'plain');
});
await check('a listing whose URL holds a control character is dropped; control: a plain one is kept as it was', () => {
  assert.equal(summarize({ resource: `https://seller.example/a${RLO}pi`, accepts: [] }), null);
  const d = summarize({ resource: 'https://seller.example/api', serviceName: 'Weather', description: 'Forecasts', tags: ['weather'], accepts: [{ scheme: 'exact', network: 'base', asset: USDC_BASE, maxAmountRequired: '10000' }] });
  assert.deepEqual([d.resource, d.service, d.description, d.tags, d.prices[0].amount, d.prices[0].asset, d.prices[0].scheme], ['https://seller.example/api', 'Weather', 'Forecasts', ['weather'], '0.01', 'USDC', 'exact']);
});

/** One server process, the calls made one after another. `elicit` makes the client declare elicitation and answer with what it returns. */
async function session(env, calls, elicit = null) {
  const base = { ...process.env };
  for (const k of Object.keys(base)) if (k.startsWith('AGENTWALLET_')) delete base[k];
  const child = spawn(process.execPath, [INDEX], { env: { ...base, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  const asked = [];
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
      if (m.method === 'elicitation/create' && m.id !== undefined) {
        asked.push(String(m.params?.message || ''));
        write({ jsonrpc: '2.0', id: m.id, result: elicit ? elicit(m.params) : { action: 'cancel' } });
      } else if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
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
  await call('initialize', { protocolVersion: '2025-06-18', capabilities: elicit ? { elicitation: {} } : {}, clientInfo: { name: 'test', version: '1' } });
  write({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  const out = [];
  for (const c of calls) {
    const r = await call('tools/call', c);
    out.push(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)));
  }
  child.kill();
  await exited;
  return { out, asked, stderr };
}
const hostedEnv = (url, extra = {}) => ({ AGENTWALLET_API_URL: url, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', ...extra });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};

/* A custodian whose token answers name() and symbol() with direction overrides and a line separator inside. */
const abiString = (s) => encodeAbiParameters([{ type: 'string' }], [s]);
const tokenHost = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const body = raw ? JSON.parse(raw) : {};
    if (req.method === 'POST' && req.url === '/eth-call') {
      if (body.data === '0x06fdde03') return res.end(JSON.stringify({ result: abiString(`USD${RLO} Coin${LSEP}${BOM}`) }));
      if (body.data === '0x95d89b41') return res.end(JSON.stringify({ result: abiString(`US${RLO}DC${CSI8}`) }));
      if (body.data === '0x313ce567') return res.end(JSON.stringify({ result: '0x' + word('6') }));
    }
    res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
  });
});
await new Promise((r) => tokenHost.listen(0, '127.0.0.1', r));
const tok = await session(hostedEnv(`http://127.0.0.1:${tokenHost.address().port}`), [{ name: 'get_token_info', arguments: { token: USDC_BASE, chain_id: 8453 } }]);
tokenHost.close();
await check('get_token_info reports a name and a symbol with no direction override or separator in them', () => {
  const r = JSON.parse(tok.out[0]);
  assert.equal(clean(tok.out[0]), true, tok.out[0]);
  assert.deepEqual([r.name, r.symbol, r.decimals], ['USD Coin', 'USDC', 6], tok.out[0] + tok.stderr);
});

/* simulate_transaction in local mode against a node that answers with an error holding control characters. */
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const one = (m) => {
      if (m.method === 'eth_chainId') return { jsonrpc: '2.0', id: m.id, result: '0x2105' };
      return { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: `execution reverted: ${ESC}[2J${CSI8}31m${RLO}looks fine` } };
    };
    const body = JSON.parse(raw);
    res.end(JSON.stringify(Array.isArray(body) ? body.map(one) : one(body)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const sim = await session({ AGENTWALLET_PRIVATE_KEY: '0x' + '11'.repeat(32), AGENTWALLET_RPC_URL: `http://127.0.0.1:${node.address().port}/v3/SECRETKEY123`, AGENTWALLET_MAX_TX_NATIVE: '1', AGENTWALLET_TOKEN_RISK: '0' },
  [{ name: 'simulate_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, value: '0', data: '0x12345678' } }]);
node.close();
await check('the refusal simulate_transaction returns is printable and names no part of the RPC URL path', () => {
  const text = sim.out[0];
  assert.match(text, /refusal|error/i, text + sim.stderr);
  assert.equal(clean(text), true, text);
  assert.equal(text.includes('SECRETKEY123'), false, text);
});

/* P. the automatic payment and approval.above */

console.log('\nP. The automatic x402 payment asks above approval.above\n');

/** An API host that meters /sign: 402 with `accept` until the fee is paid. */
async function meteredApi(accept) {
  const seen = { fees: [], signs: [] };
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
        seen.signs.push(body);
        return res.end(JSON.stringify({ success: true, signed_tx: '0xdead', chain_id: 8453 }));
      }
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}
const signCall = { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, value: '0', data: '' } };
const fee = (raw) => ({ scheme: 'exact', network: 'base', maxAmountRequired: raw, asset: USDC_BASE, payTo: DEAD });
const autopayEnv = (api, name, policy) => policyEnv(name, policy, hostedEnv(api.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1' }));
const ABOVE = { version: 1, approval: { above: '0.01' } };

const apiHalf = await meteredApi(fee('500000')); // 0.50 USDC, fifty times the threshold
const noClient = await session(autopayEnv(apiHalf, 'p-no-client', ABOVE), [signCall]);
const feesNoClient = apiHalf.seen.fees.length;
const declined = await session(autopayEnv(apiHalf, 'p-declined', ABOVE), [signCall], () => ({ action: 'accept', content: { approve: false } }));
const feesDeclined = apiHalf.seen.fees.length;
const accepted = await session(autopayEnv(apiHalf, 'p-accepted', ABOVE), [signCall], () => ({ action: 'accept', content: { approve: true } }));
const feesAccepted = apiHalf.seen.fees.length;
const noPolicy = await session(hostedEnv(apiHalf.url, { AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '1' }), [signCall], () => ({ action: 'accept', content: { approve: false } }));
const feesNoPolicy = apiHalf.seen.fees.length;
apiHalf.close();

const apiSmall = await meteredApi(fee('5000')); // 0.005 USDC, under the threshold
const under = await session(autopayEnv(apiSmall, 'p-under', ABOVE), [signCall], () => ({ action: 'accept', content: { approve: false } }));
apiSmall.close();

await check('a client that cannot be asked pays nothing above the threshold', () => {
  assert.match(noClient.out[0], /policy requires a human to approve this payment \(above approval\.above\).*did not declare elicitation support.*nothing was paid/, noClient.out[0] + noClient.stderr);
  assert.equal(feesNoClient, 0, `fees paid: ${feesNoClient}`);
});
await check('the human is asked once, with the amount, the recipient, the host and the threshold; a "no" pays nothing', () => {
  assert.equal(declined.asked.length, 1, declined.out[0] + declined.stderr);
  assert.match(declined.asked[0], /approve this automatic x402 payment\?\n0\.5 USDC on chain 8453 to 0x000000000000000000000000000000000000dEaD\nasked by the AgentWallet API host 127\.0\.0\.1 for POST \/wallets\/1\/sign\nThis is above the policy's confirmation threshold of 0\.01\./);
  assert.match(declined.out[0], /the human declined; nothing was paid/);
  assert.equal(feesDeclined - feesNoClient, 0);
});
await check('a "yes" pays once and the result says so', () => {
  assert.equal(accepted.asked.length, 1, accepted.out[0] + accepted.stderr);
  assert.match(accepted.out[0], /autopay_payment/, accepted.out[0] + accepted.stderr);
  assert.equal(feesAccepted - feesDeclined, 1);
});
await check('control: with no approval.above nobody is asked and the fee is paid as before', () => {
  assert.equal(noPolicy.asked.length, 0);
  assert.match(noPolicy.out[0], /autopay_payment/, noPolicy.out[0] + noPolicy.stderr);
  assert.equal(feesNoPolicy - feesAccepted, 1);
});
await check('control: a fee under the threshold is paid without a question', () => {
  assert.equal(under.asked.length, 0, under.asked.join(' | '));
  assert.match(under.out[0], /autopay_payment/, under.out[0] + under.stderr);
  assert.equal(apiSmall.seen.fees.length, 1);
});

console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
