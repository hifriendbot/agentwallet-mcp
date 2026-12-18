/**
 * 1.14.28 regression tests. Each section has a control that held before
 * 1.14.28 and a check that 1.14.27 does not pass.
 *
 * I. The SSRF guard reads an ISATAP address (RFC 5214: the interface
 *    identifier 0000:5efe or 0200:5efe, then an IPv4 address, under any
 *    prefix) by the IPv4 address it carries. One that carries a loopback,
 *    link-local, private or carrier-NAT address is private; one that carries
 *    a public address is left alone and keeps its own spelling.
 * A. An approval covers the URL it was requested for: host and path, not
 *    the query. approvalRefusal() refuses another host or another path
 *    (and, since 1.14.30, a row that stored no URL).
 * E. The same, end to end: pay_x402 on a hosted wallet with an approval
 *    requested for /item-a signs nothing for /item-b and pays /item-a.
 *
 * I and A import build/ssrf-guard.js and build/x402-payment.js into this
 * process; an IP literal is never resolved, so I makes no request. E drives
 * build/index.js in child processes against a custodian and a paywall on
 * 127.0.0.1, preloaded with test/helpers/open-fetch-preload.mjs (see the
 * note in that file).
 *
 * Run: node test/audit-11428.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const { isPrivateAddress, resolvePublicUrl } = await import('../build/ssrf-guard.js');
const { approvalRefusal } = await import('../build/x402-payment.js');

/* I. ISATAP */

console.log('\nI. An ISATAP address is judged by the IPv4 address it carries\n');

await check('control: the embeddings known before 1.14.28 are private', () => {
  for (const a of ['::ffff:127.0.0.1', '::ffff:0:169.254.169.254', '::127.0.0.1', '64:ff9b::a9fe:a9fe', '2002:7f00:1::1', '2001::1', '127.0.0.1', '169.254.169.254']) {
    assert.equal(isPrivateAddress(a), true, a);
  }
});
await check('ISATAP addresses that carry loopback, link-local, RFC 1918, carrier-NAT, unspecified and broadcast addresses are private', () => {
  for (const a of [
    '2600::5efe:7f00:1',          // 127.0.0.1
    '2600::5efe:a9fe:a9fe',       // 169.254.169.254
    '2600::5efe:0a00:1',          // 10.0.0.1
    '2600::5efe:6440:1',          // 100.64.0.1
    '2600::5efe:c0a8:101',        // 192.168.1.1
    '2600::5efe:ac10:1',          // 172.16.0.1
    '2600::5efe:0:0',             // 0.0.0.0
    '2600::5efe:ffff:ffff',       // 255.255.255.255
    '2001:4860::5efe:7f00:1',     // another prefix
    '2600:1:2:3:0:5efe:7f00:1',   // a full prefix
    '2600::200:5efe:7f00:1',      // the "globally unique" bit set
    '2600::5efe:127.0.0.1',       // dotted tail
    '[2600::5EFE:7F00:1]',        // brackets and upper case
    '2600:0:0:0:0:5efe:7f00:1',   // not compressed
  ]) {
    assert.equal(isPrivateAddress(a), true, a);
  }
});
await check('an ISATAP address that carries a public IPv4 address stays public', () => {
  for (const a of ['2600::5efe:808:808', '2600::200:5efe:808:808', '2001:4860::5efe:102:304']) assert.equal(isPrivateAddress(a), false, a);
});
await check('control: an address that only resembles the pattern stays public', () => {
  for (const a of ['2600::1:5efe:7f00:1', '2600::5eff:7f00:1', '2600::5efe:7f00:1:0', '2606:4700:4700::1111']) assert.equal(isPrivateAddress(a), false, a);
});
await check('a URL on an ISATAP literal that carries a private address is refused before anything is contacted', async () => {
  for (const u of ['https://[2600::5efe:a9fe:a9fe]/latest/meta-data/', 'https://[2600::5efe:7f00:1]:8443/x', 'https://[2001:4860::200:5efe:a00:1]/']) {
    await assert.rejects(() => resolvePublicUrl(u), /private\/internal address/, u);
  }
});
await check('a URL on an ISATAP literal that carries a public address resolves to that literal, unchanged', async () => {
  const r = await resolvePublicUrl('https://[2600::5efe:808:808]/x');
  assert.deepEqual(r.addresses, [{ address: '2600::5efe:808:808', family: 6 }]);
});

/* A. approval and URL */

console.log('\nA. An approval covers the URL it was requested for\n');

const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEAD = '0x000000000000000000000000000000000000dEaD';
const PAYER = '0x1111111111111111111111111111111111111111';
const SIG = '0x' + 'a1'.repeat(65);
const row = (url) => ({ status: 'approved', used: '0', wallet_id: '1', chain_id: '8453', scheme: 'exact', asset: USDC_BASE.toLowerCase(), pay_to: DEAD.toLowerCase(), value: '2000000', ...(url === undefined ? {} : { url }) });
const want = (url) => ({ walletId: 1, chainId: 8453, asset: USDC_BASE, payTo: DEAD, rawAmount: '2000000', scheme: 'exact', ...(url === undefined ? {} : { url }) });
const A = 'https://shop.example/unlock/item-a';

await check('control: the URL the approval was requested for is covered, with any query', () => {
  for (const u of [A, A + '?x=2', A + '#frag', 'https://SHOP.example/unlock/item-a', 'https://shop.example./unlock/item-a', 'https://shop.example:443/unlock/item-a', 'https://shop.example/unlock/it%65m-a']) {
    assert.equal(approvalRefusal('7', row(A), want(u), false), null, u);
  }
});
await check('another path on the same host is refused', () => {
  for (const u of ['https://shop.example/unlock/item-b', 'https://shop.example/unlock/item-a/', 'https://shop.example/unlock/Item-a', 'https://shop.example/', 'https://shop.example/unlock/item-a%2Fb']) {
    const r = approvalRefusal('7', row(A), want(u), false);
    assert.ok(r, `accepted: ${u}`);
    assert.match(r.error, /requested for another URL/);
  }
});
await check('another host, port or scheme with the same path is refused', () => {
  for (const u of ['https://other.example/unlock/item-a', 'https://shop.example.evil.test/unlock/item-a', 'https://shop.example:8443/unlock/item-a', 'http://shop.example/unlock/item-a']) {
    const r = approvalRefusal('7', row(A), want(u), false);
    assert.ok(r, `accepted: ${u}`);
    assert.match(r.error, /requested for another URL/);
  }
});
await check('the refusal names the approval and quotes neither URL', () => {
  const r = approvalRefusal('7', row(A), want('https://other.example/secret-path'), false);
  assert.match(r.error, /Approval 7 /);
  assert.ok(!/shop\.example|other\.example|secret-path|item-a/.test(r.error), r.error);
});
await check('a stored URL that is not a URL is refused', () => {
  assert.match(approvalRefusal('7', row('not a url'), want(A), false).error, /requested for another URL/);
});
await check('a path the record cannot keep as written has no approval (since 1.14.37; until then it matched the cleaned copy, and so did /ab itself)', () => {
  assert.match(approvalRefusal('7', row('https://shop.example/ab'), want('https://shop.example/a%0Ab'), false).error, /does not keep/);
  assert.match(approvalRefusal('7', row('https://shop.example/ab'), want('https://shop.example/a%0d%0ab'), false).error, /does not keep/);
  assert.equal(approvalRefusal('7', row('https://shop.example/a%5Eb'), want('https://shop.example/a%5Eb'), false), null);
  assert.equal(approvalRefusal('7', row('https://shop.example/a%7Bb%7D'), want('https://shop.example/a{b}'), false), null);
});
await check('a row that stored no URL covers no payment (since 1.14.30; until then it bound only the other fields)', () => {
  for (const u of ['', null, undefined]) assert.match(approvalRefusal('7', row(u), want('https://anywhere.example/x'), false).error, /not tied to a URL/, String(u));
  assert.match(approvalRefusal('7', { ...row(''), pay_to: '0x' + '22'.repeat(20) }, want(A), false).error, /does not cover/);
});
await check('control: the fields bound before 1.14.28 are still checked first', () => {
  assert.match(approvalRefusal('7', { ...row(A), value: '1999999' }, want(A), false).error, /does not cover/);
  assert.match(approvalRefusal('7', { ...row(A), used: '1' }, want(A), false).error, /already used/);
  assert.match(approvalRefusal('7', row(A), want(A), true).error, /local mode/);
});

/* E. end to end */

console.log('\nE. pay_x402 on a hosted wallet signs nothing under an approval requested for another URL\n');

const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, ...extra };
};
function session(calls, env, { waitMs = 40000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', PRELOAD, 'build/index.js'], { env: cleanEnv(env), stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    let sent = 0;
    const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
    const sendCall = () => { send({ jsonrpc: '2.0', id: 100 + sent, method: 'tools/call', params: calls[sent] }); sent++; };
    const answeredCount = () => out.split('\n').filter((l) => /"id":1\d\d/.test(l)).length;
    child.stdin.on('error', () => {});
    child.stdout.on('data', (d) => {
      out += d.toString();
      if (sent < calls.length && answeredCount() >= sent) sendCall();
      if (answeredCount() >= calls.length) child.kill();
    });
    child.stderr.on('data', (d) => { err += d.toString(); });
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    sendCall();
    const timer = setTimeout(() => { child.kill(); }, waitMs);
    child.on('exit', () => {
      clearTimeout(timer);
      resolve({ responses: out.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean), stderr: err });
    });
    child.on('error', reject);
  });
}
const byId = (r, id) => r.responses.find((x) => x.id === id);
const rawText = (resp) => resp?.result?.content?.[0]?.text ?? JSON.stringify(resp?.error ?? resp ?? null);
const textOf = (resp) => { try { return JSON.parse(resp?.result?.content?.[0]?.text); } catch { return null; } };

/* A paywall that asks 2 USDC ("exact") on every path and answers a paid request with 200. */
const wallSeen = { paid: [] };
const wall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const pay = req.headers['x-payment'] || req.headers['payment-signature'];
    if (pay) { wallSeen.paid.push(req.url); return res.end(JSON.stringify({ ok: true, data: 'the paid answer' })); }
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '2000000', asset: USDC_BASE, payTo: DEAD, maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' } }] }));
  });
});
await new Promise((r) => wall.listen(0, '127.0.0.1', r));
const WALL = `http://127.0.0.1:${wall.address().port}`;

/* A custodian whose approvals 7 and 8 were both requested for /item-a; each is consumed by one signature. */
const custSeen = { authorize: [], used: new Set() };
const cust = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const body = raw ? JSON.parse(raw) : {};
    if (req.method === 'GET' && req.url === '/wallets/1') return res.end(JSON.stringify({ id: 1, address: PAYER }));
    const m = req.method === 'GET' && /^\/approvals\/(7|8)$/.exec(req.url);
    if (m) return res.end(JSON.stringify({ id: m[1], ...row(`${WALL}/item-a`), used: custSeen.used.has(m[1]) ? '1' : '0' }));
    if (req.method === 'POST' && req.url === '/eth-get-code') return res.end(JSON.stringify({ code: '0x' }));
    if (req.method === 'POST' && req.url === '/eth-call') return res.end(JSON.stringify({ result: '0x' }));
    if (req.method === 'POST' && req.url === '/wallets/1/x402/authorize') {
      custSeen.authorize.push(body);
      if (body.approval_id) custSeen.used.add(String(body.approval_id));
      return res.end(JSON.stringify({ signature: SIG }));
    }
    res.end(JSON.stringify({ ok: true }));
  });
});
await new Promise((r) => cust.listen(0, '127.0.0.1', r));
const envE = { AGENTWALLET_API_URL: `http://127.0.0.1:${cust.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_MAX_AUTOPAY: '1' };

const other = await session([{ name: 'pay_x402', arguments: { url: `${WALL}/item-b`, wallet_id: 1, approval_id: '7' } }], envE);
const signedForOther = custSeen.authorize.length;
const paidForOther = wallSeen.paid.length;
const same = await session([{ name: 'pay_x402', arguments: { url: `${WALL}/item-a?x=2`, wallet_id: 1, approval_id: '8' } }], envE);
wall.close(); cust.close();

await check('an approval requested for /item-a does not lift the cap on /item-b: nothing is signed and nothing is sent', () => {
  const r = textOf(byId(other, 100));
  assert.ok(r, rawText(byId(other, 100)) + other.stderr);
  assert.equal(r.payment_made, false, JSON.stringify(r));
  assert.match(String(r.error), /requested for another URL/);
  assert.equal(signedForOther, 0, `signatures asked of the custodian: ${signedForOther}`);
  assert.equal(paidForOther, 0, `payment headers the endpoint received: ${paidForOther}`);
});
await check('control: the URL it was requested for is paid under it, signed once with the approval id', () => {
  const r = textOf(byId(same, 100));
  assert.ok(r, rawText(byId(same, 100)) + same.stderr);
  assert.equal(r.payment_made, true, JSON.stringify(r));
  assert.equal(custSeen.authorize.length - signedForOther, 1);
  assert.equal(String(custSeen.authorize.at(-1).approval_id), '8');
  assert.deepEqual(wallSeen.paid, ['/item-a?x=2']);
});

console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
