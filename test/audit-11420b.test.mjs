/**
 * 1.14.20 regression tests, second file: four reports received against
 * 1.14.19 on 2026-12-01 (reported privately), and three ledger and policy
 * robustness points checked the same day.
 *
 * T. The SSRF guard classified every IPv6 form that embeds an IPv4 address
 *    except Teredo (2001::/32).
 * H. The hourly auto-pay count was read without the ledger's lock and the
 *    line written later, so two processes sharing a ledger could both take
 *    the last payment of the hour.
 * B. A send the API host had answered, whose body then failed (too large,
 *    nested too deep, not JSON on a 5xx), was voided although the custodian
 *    may have broadcast.
 * F. The reuse key of an "upto" authorization left out the facilitator, which
 *    is part of what is signed.
 * R. Robustness: a ledger line that is JSON but not an object, a last line
 *    with no newline met under the lock, and a policy amount with more than
 *    18 decimal places.
 * S. The local Solana balance reads did not check which cluster the RPC
 *    serves, as the transfers do, so a read came back labelled with the
 *    chain id that was asked for whatever the RPC was.
 * E. The local EVM token cap cached a token's decimals from a node before
 *    the chain check, so an answer given while the node served another
 *    chain was still used after it served the right one.
 *
 * Run: node test/audit-11420b.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { isPrivateAddress } = await import('../build/ssrf-guard.js');
const { Ledger } = await import('../build/ledger.js');
const { parsePolicy } = await import('../build/policy.js');

let passed = 0;
let failed = 0;
const check = (name, fn) => { try { fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };

const dir = mkdtempSync(join(tmpdir(), 'agw-11420b-'));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const ODD_TOKEN = '0x9999999999999999999999999999999999999999'; // not in the registry: its decimals are asked of the host
const DEAD = '0x000000000000000000000000000000000000dEaD';
const PAYER = '0x1111111111111111111111111111111111111111';
const FAC1 = '0x00000000000000000000000000000000000000FA';
const FAC2 = '0x00000000000000000000000000000000000000FB';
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
const textOf = (resp) => { try { return JSON.parse(resp?.result?.content?.[0]?.text); } catch { return null; } };
const hostedEnv = (url, extra = {}) => ({ AGENTWALLET_API_URL: url, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', AGENTWALLET_TOKEN_RISK: '0', ...extra });
const policyEnv = (name, policy, base) => {
  const f = join(dir, `${name}.json`);
  writeFileSync(f, JSON.stringify(policy));
  return { ...base, AGENTWALLET_POLICY: f, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};
const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const word = (n) => BigInt(n).toString(16).padStart(64, '0');

/* T. Teredo */

console.log('\nT. The SSRF guard treats Teredo (2001::/32) as private\n');

check('Teredo addresses that carry loopback, link-local and RFC 1918 IPv4 addresses are private', () => {
  for (const a of ['2001:0:4136:e378:8000:63bf:80ff:fffe', '2001:0::5601:5601', '2001:0:4136:e378:8000:63bf:c0a8:0101', '2001::1', '[2001:0000:0:0:0:0:0:1]']) {
    assert.equal(isPrivateAddress(a), true, a);
  }
});
check('controls: neighbouring public prefixes stay public, the forms already covered stay private', () => {
  for (const a of ['2001:4860:4860::8888', '2001:200::1', '2606:4700:4700::1111', '8.8.8.8', '::ffff:8.8.8.8']) assert.equal(isPrivateAddress(a), false, a);
  for (const a of ['2001:db8::1', '2002:7f00:1::', '64:ff9b::7f00:1', '::ffff:127.0.0.1', '127.0.0.1', '169.254.169.254']) assert.equal(isPrivateAddress(a), true, a);
});

/* R. ledger and policy robustness (units on the built modules) */

console.log('\nR. Ledger and policy robustness\n');

const spendInput = (method, usd = '0.1') => ({ tool: 'test', mode: 'hosted', wallet: '1', chainId: 8453, asset: USDC_BASE, assetLabel: 'USDC', raw: String(Math.round(Number(usd) * 1e6)), decimals: 6, usd, to: DEAD, host: null, resource: null, method });
const openLimits = { unpriced: 'allow' };

check('a ledger line that is JSON but not an object is an integrity failure, not a crash', () => {
  const f = join(dir, 'r-null.jsonl');
  writeFileSync(f, 'null\n');
  let led;
  assert.doesNotThrow(() => { led = new Ledger(f); });
  assert.match(String(led.integrity), /line 1 is not a ledger entry/);
  assert.throws(() => led.reserve(spendInput('transfer'), openLimits), /not intact/);
  for (const text of ['42\n', '[]\n', '"x"\n']) { writeFileSync(f, text); assert.match(String(new Ledger(f).integrity), /not a ledger entry/, text); }
});
check('a last line with no newline, met under the lock, refuses the spend instead of joining the new entry to it', () => {
  const f = join(dir, 'r-torn.jsonl');
  const led = new Ledger(f);
  led.reserve(spendInput('transfer'), openLimits);
  const before = readFileSync(f, 'utf8');
  appendFileSync(f, '{"seq":2,"ts":"2026-12-01T00:00:00.000Z","kind":"spe'); // a writer that stopped mid-line
  assert.throws(() => led.reserve(spendInput('transfer'), openLimits), /last line is incomplete/);
  assert.equal(readFileSync(f, 'utf8'), before + '{"seq":2,"ts":"2026-12-01T00:00:00.000Z","kind":"spe', 'nothing may be appended after the torn line');
  writeFileSync(f, before); // the operator removes the torn line
  assert.doesNotThrow(() => led.reserve(spendInput('transfer'), openLimits));
  assert.equal(new Ledger(f).integrity, null);
});
check('a policy amount with more than 18 decimal places stops the load; 18 places still load', () => {
  assert.throws(() => parsePolicy(JSON.stringify({ version: 1, budget: { daily: '1.0000000000000000001' } })), /budget\.daily/);
  assert.throws(() => parsePolicy(JSON.stringify({ version: 1, per_host: { 'api.example.com': { per_payment: '0.0000000000000000001' } } })), /per_payment/);
  assert.doesNotThrow(() => parsePolicy(JSON.stringify({ version: 1, budget: { daily: '1.000000000000000001', monthly: '5', total: '0.25' } })));
});

/* H. the hourly auto-pay count, across processes */

console.log('\nH. The hourly auto-pay count is taken under the ledger lock, with the write\n');

check('two ledger handles on one file (two processes): both pass the unlocked check, only one reservation is written', () => {
  const f = join(dir, 'h-unit.jsonl');
  const a = new Ledger(f);
  const b = new Ledger(f);
  const limits = { unpriced: 'allow', perHour: { method: 'autopay', max: 1, name: 'AGENTWALLET_MAX_AUTOPAY_PER_HOUR' } };
  assert.equal(a.check(spendInput('autopay'), limits).ok, true);
  assert.equal(b.check(spendInput('autopay'), limits).ok, true); // the window: both have read a count of 0
  assert.doesNotThrow(() => a.reserve(spendInput('autopay'), limits));
  assert.throws(() => b.reserve(spendInput('autopay'), limits), /1 automatic payments were already made in the last hour \(AGENTWALLET_MAX_AUTOPAY_PER_HOUR=1\)/);
  assert.equal(new Ledger(f).countSince('autopay', Date.now() - 3_600_000), 1);
});
check('controls: another method is not counted against it, a voided payment gives its place back, and no ceiling means no count', () => {
  const f = join(dir, 'h-unit2.jsonl');
  const a = new Ledger(f);
  const limits = { unpriced: 'allow', perHour: { method: 'autopay', max: 1, name: 'AGENTWALLET_MAX_AUTOPAY_PER_HOUR' } };
  a.reserve(spendInput('transfer'), limits);
  const seq = a.reserve(spendInput('autopay'), limits);
  assert.throws(() => a.reserve(spendInput('autopay'), limits), /already made in the last hour/);
  a.void(seq, 'never left the process');
  assert.doesNotThrow(() => a.reserve(spendInput('autopay'), limits));
  assert.doesNotThrow(() => a.reserve(spendInput('autopay'), openLimits));
});

/** A metered API host whose decimals answer for ODD_TOKEN is held until `barrier` processes have asked, so their check-to-reserve windows overlap. */
async function racingApi(barrier) {
  const seen = { fees: [], signs: [] };
  const waiting = [];
  const accept = { scheme: 'exact', network: 'base', maxAmountRequired: '1000000', asset: ODD_TOKEN, payTo: DEAD, maxTimeoutSeconds: 60 };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      if (req.method === 'POST' && req.url === '/eth-call' && String(body.data || '').toLowerCase() === '0x313ce567') {
        waiting.push(res);
        if (waiting.length >= barrier) for (const w of waiting.splice(0)) w.end(JSON.stringify({ result: '0x' + word(6) }));
        return;
      }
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
const race = await racingApi(2);
const raceEnv = hostedEnv(race.url, {
  AGENTWALLET_WALLET_ID: '1', AGENTWALLET_MAX_AUTOPAY: '2', AGENTWALLET_MAX_AUTOPAY_PER_HOUR: '1',
  AGENTWALLET_AUTOPAY_ASSETS: '8453:' + ODD_TOKEN, AGENTWALLET_LEDGER: join(dir, 'h-race-ledger.jsonl'),
});
const signCall = { name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: DEAD, value: '1000', data: '' } };
const [raceA, raceB] = await Promise.all([session([signCall], raceEnv), session([signCall], raceEnv)]);
race.close();

check('two processes sharing a ledger, answered 402 at the same moment under a limit of 1 an hour, make one automatic payment between them', () => {
  const texts = [rawText(byId(raceA)), rawText(byId(raceB))];
  assert.equal(race.seen.fees.length, 1, `fee payments sent: ${race.seen.fees.length}\n${texts.join('\n---\n')}`);
  assert.equal(texts.filter((t) => /already made in the last hour/.test(t)).length, 1, texts.join('\n---\n'));
  assert.equal(new Ledger(raceEnv.AGENTWALLET_LEDGER).countSince('autopay', Date.now() - 3_600_000), 1);
});

/* B. a send whose answer arrived but whose body failed */

console.log('\nB. A send the host answered stays counted when its body cannot be read\n');

/** A custodian that answers /send in a chosen way: 'ok', 'oversize' (200, a declared 9 MB body), 'deep' (200, JSON nested 40 levels), 'html502', 'html403'. */
async function brokenBodyApi() {
  const state = { mode: 'ok', sends: 0 };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      if (req.method === 'POST' && /^\/wallets\/1\/send$/.test(req.url)) {
        state.sends++;
        if (state.mode === 'oversize') { res.writeHead(200, { 'content-type': 'application/json', 'content-length': '9437204' }); res.write('{"success":true'); return setTimeout(() => res.destroy(), 200); }
        if (state.mode === 'deep') { res.setHeader('content-type', 'application/json'); return res.end('['.repeat(40) + ']'.repeat(40)); }
        if (state.mode === 'html502') { res.statusCode = 502; res.setHeader('content-type', 'text/html'); return res.end('<html><body>502 Bad Gateway</body></html>'); }
        if (state.mode === 'html403') { res.statusCode = 403; res.setHeader('content-type', 'text/html'); return res.end('<html><body>403 Forbidden</body></html>'); }
        res.setHeader('content-type', 'application/json');
        return res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: 8453 }));
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { state, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}
const broken = await brokenBodyApi();
const usdcSend = (units) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: 8453, to: USDC_BASE, value: '0', data: '0xa9059cbb' + pad32(DEAD) + word(units) } });
const outcomes = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).map((e) => (e.kind === 'spend' ? 'spend' : e.outcome)) : []);
const bodyCases = {};
for (const mode of ['oversize', 'deep', 'html502']) {
  const env = policyEnv('b-' + mode, { version: 1, budget: { daily: '1' } }, hostedEnv(broken.url));
  broken.state.mode = mode;
  const first = await session([usdcSend(600000)], env);   // 0.60 of a 1.00 budget; the host answers, then the body fails
  broken.state.mode = 'ok';
  const second = await session([usdcSend(600000)], env);  // 1.20 in all: must not fit
  bodyCases[mode] = { first, second, outcomes: outcomes(env) };
}
const env403 = policyEnv('b-html403', { version: 1, budget: { daily: '1' } }, hostedEnv(broken.url));
broken.state.mode = 'html403';
const refused403 = await session([usdcSend(600000)], env403);
broken.state.mode = 'ok';
const after403 = await session([usdcSend(600000)], env403);
const outcomes403 = outcomes(env403);
broken.close();

for (const [mode, label] of [['oversize', 'a 200 that declares a body over the size limit'], ['deep', 'a 200 whose JSON is nested too deep'], ['html502', 'a 502 that is not JSON (a proxy error page)']]) {
  check(`${label}: the spend stays counted, and a second send that would exceed the budget is refused`, () => {
    const c = bodyCases[mode];
    assert.match(rawText(byId(c.first)), /may be live|stays counted/, rawText(byId(c.first)));
    assert.match(rawText(byId(c.second)), /daily budget of 1 would be exceeded/, rawText(byId(c.second)));
    assert.deepEqual(c.outcomes, ['spend', 'unknown'], JSON.stringify(c.outcomes));
  });
}
check('control: a 403 that is not JSON is still the host\'s refusal, voided, and the next send goes out', () => {
  assert.doesNotMatch(rawText(byId(refused403)), /tx_hash/);
  assert.match(rawText(byId(after403)), /tx_hash/, rawText(byId(after403)));
  assert.deepEqual(outcomes403, ['spend', 'void', 'spend', 'broadcast'], JSON.stringify(outcomes403));
});

/* F. the facilitator in the reuse key of an "upto" authorization */

console.log('\nF. An "upto" authorization is not re-sent after the endpoint changes its facilitator\n');

async function custodian() {
  const seen = { permit2: [] };
  const srv = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const body = raw ? JSON.parse(raw) : {};
      if (req.method === 'GET' && req.url === '/wallets/1') return res.end(JSON.stringify({ id: 1, address: PAYER }));
      if (req.method === 'POST' && req.url === '/eth-get-code') return res.end(JSON.stringify({ code: '0x' }));
      if (req.method === 'POST' && req.url === '/eth-call') {
        const isAllowance = String(body.data || '').toLowerCase().startsWith('0xdd62ed3e');
        return res.end(JSON.stringify({ result: isAllowance ? '0x' + word(10n ** 12n) : '0x' }));
      }
      if (req.method === 'POST' && req.url === '/wallets/1/x402/permit2') { seen.permit2.push(body); return res.end(JSON.stringify({ signature: SIG })); }
      res.end(JSON.stringify({ ok: true, id: 1, address: '0x9999999999999999999999999999999999999998' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() };
}
/** A paywall that names `facilitators[0]` on its first 402 and the next one on each later 402; `rejectFirst` answers the first payment with another 402, the way an endpoint that has moved on does. */
async function rotatingPaywall(facilitators) {
  const seen = { asked: 0, paid: [] };
  const srv = createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      const pay = req.headers['x-payment'] || req.headers['payment-signature'];
      if (pay) { seen.paid.push(String(pay)); return res.end(JSON.stringify({ ok: true, data: 'the paid answer' })); }
      const fac = facilitators[Math.min(seen.asked, facilitators.length - 1)];
      seen.asked++;
      res.statusCode = 402;
      res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'upto', network: 'base', maxAmountRequired: '600000', asset: USDC_BASE, payTo: DEAD, maxTimeoutSeconds: 60, extra: { facilitatorAddress: fac } }] }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, url: `http://127.0.0.1:${srv.address().port}/paid`, close: () => srv.close() };
}
const cF = await custodian();
const envF = hostedEnv(cF.url, { AGENTWALLET_MAX_AUTOPAY: '1' });
const wallRot = await rotatingPaywall([FAC1, FAC2]);
const payRot = { name: 'pay_x402', arguments: { url: wallRot.url, wallet_id: 1 } };
const rot = await session([payRot, payRot], envF, { open: true, sequential: true, waitMs: 40000 });
const signedRot = cF.seen.permit2.length;
const wallSame = await rotatingPaywall([FAC1]);
const paySame = { name: 'pay_x402', arguments: { url: wallSame.url, wallet_id: 1 } };
const same = await session([paySame, paySame], envF, { open: true, sequential: true, waitMs: 40000 });
const signedSame = cF.seen.permit2.length - signedRot;
wallRot.close(); wallSame.close(); cF.close();

check('after the endpoint names another facilitator, the authorization signed for the first one is not sent again and nothing new is signed', () => {
  const first = textOf(byId(rot, 100));
  const second = textOf(byId(rot, 101));
  assert.ok(first && second, rawText(byId(rot, 100)) + '\n' + rawText(byId(rot, 101)) + rot.stderr);
  assert.equal(first.payment_made, true, JSON.stringify(first));
  assert.equal(second.payment_made, false, JSON.stringify(second));
  assert.match(String(second.error), /live authorization/);
  assert.match(String(second.error), /facilitator/);
  assert.equal(wallRot.seen.paid.length, 1, `payment headers the endpoint received: ${wallRot.seen.paid.length}`);
  assert.equal(signedRot, 1);
});
check('control: with the facilitator unchanged the same authorization is re-sent, signed once', () => {
  const first = textOf(byId(same, 100));
  const second = textOf(byId(same, 101));
  assert.ok(first && second, rawText(byId(same, 100)) + '\n' + rawText(byId(same, 101)) + same.stderr);
  assert.equal(first.payment_made, true, JSON.stringify(first));
  assert.equal(wallSame.seen.paid.length, 2);
  assert.equal(wallSame.seen.paid[0], wallSame.seen.paid[1]);
  assert.equal(signedSame, 1);
});

/* S. Solana balance reads check the cluster. Last in the file: it puts a
   throwaway Solana key in this process's environment, which every server
   started above must not inherit. */

console.log('\nS. Local Solana balance reads check which cluster the RPC serves\n');

const { Keypair } = await import('@solana/web3.js');
const { default: bs58 } = await import('bs58');
const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
const solCalls = [];
const solStub = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    let msg; try { msg = JSON.parse(raw); } catch { msg = {}; }
    solCalls.push(msg.method);
    const result = msg.method === 'getGenesisHash' ? DEVNET_GENESIS
      : msg.method === 'getBalance' ? { context: { slot: 1 }, value: 123456789 }
      : msg.method === 'getAccountInfo' ? { context: { slot: 1 }, value: null }
      : null;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? 1, result }));
  });
});
await new Promise((r) => solStub.listen(0, '127.0.0.1', r));
const solUrl = `http://127.0.0.1:${solStub.address().port}`;
process.env.AGENTWALLET_SOLANA_KEY = bs58.encode(Keypair.generate().secretKey); // throwaway; nothing is signed
process.env.AGENTWALLET_SOLANA_RPC_900 = solUrl;       // asked for mainnet, the stub serves devnet
process.env.AGENTWALLET_SOLANA_RPC_901 = solUrl + '/'; // the same stub under a second URL, asked for devnet
const { localSolBalance, localSplBalance } = await import('../build/local-solana.js');
const attempt = async (fn) => { try { return { value: await fn() }; } catch (e) { return { error: String(e.message) }; } };
const sWrongSol = await attempt(() => localSolBalance(900));
const sWrongSpl = await attempt(() => localSplBalance('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 900));
const sCallsWrong = [...solCalls];
const sRightSol = await attempt(() => localSolBalance(901));
solStub.close();
solStub.closeAllConnections?.();

check('a SOL balance read on an RPC that serves another cluster is refused, not labelled with the chain that was asked for', () => {
  assert.match(String(sWrongSol.error), /serves 901 .*not chain 900/, JSON.stringify(sWrongSol));
  assert.equal(sCallsWrong.includes('getBalance'), false, sCallsWrong.join(','));
});
check('an SPL balance read is refused the same way', () => {
  assert.match(String(sWrongSpl.error), /serves 901 .*not chain 900/, JSON.stringify(sWrongSpl));
  assert.equal(sCallsWrong.includes('getAccountInfo'), false, sCallsWrong.join(','));
});
check('control: asked for the cluster the RPC does serve, the balance is returned', () => {
  assert.equal(sRightSol.value?.chain_id, 901, JSON.stringify(sRightSol));
  assert.equal(sRightSol.value?.balance_lamports, '123456789');
});

/* E. EVM decimals are kept only from a node known to serve the chain. Also
   after every spawned server: it puts a throwaway EVM key in this process. */

console.log('\nE. The local token cap does not keep decimals a node gave while it served another chain\n');

const { generatePrivateKey } = await import('viem/accounts');
const evm = { chainId: '0x1', decimals: 18, flipAfterAsks: null, calls: [] };
const evmStub = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    let msg; try { msg = JSON.parse(raw); } catch { msg = {}; }
    const m = msg.method;
    evm.calls.push(m);
    let result = '0x0';
    if (m === 'eth_chainId') {
      // flipAfterAsks: answer the old chain that many more times, then change chain and decimals
      if (evm.flipAfterAsks) {
        if (evm.flipAfterAsks.asks > 0) evm.flipAfterAsks.asks--;
        else { evm.chainId = evm.flipAfterAsks.chainId; evm.decimals = evm.flipAfterAsks.decimals; evm.flipAfterAsks = null; }
      }
      result = evm.chainId;
    } else if (m === 'eth_call') result = '0x' + word(evm.decimals);
    else if (m === 'eth_getTransactionCount') result = '0x0';
    else if (m === 'eth_sendRawTransaction') result = '0x' + '00'.repeat(32);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? 1, result }));
  });
});
await new Promise((r) => evmStub.listen(0, '127.0.0.1', r));
const evmUrl = `http://127.0.0.1:${evmStub.address().port}`;
process.env.AGENTWALLET_PRIVATE_KEY = generatePrivateKey(); // throwaway; the only node it reaches is the stub
process.env.AGENTWALLET_RPC_8453 = evmUrl;
process.env.AGENTWALLET_RPC_10 = evmUrl + '/second'; // the same stub under a second URL
process.env.AGENTWALLET_MAX_TX_TOKEN = '1';
delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
delete process.env.AGENTWALLET_POLICY;
const { localSend } = await import('../build/local-wallet.js');
const TOKEN_A = '0x1111111111111111111111111111111111111111';
const TOKEN_B = '0x3333333333333333333333333333333333333333';
const RECIPIENT = '0x2222222222222222222222222222222222222222';
const erc20Transfer = (units) => '0xa9059cbb' + pad32(RECIPIENT) + word(units);
const fees = { gas: '60000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' };
const evmSend = async (chain, token, units) => {
  evm.calls.length = 0;
  try { await localSend(chain, token, 0n, erc20Transfer(units), fees); return { message: 'sent', calls: [...evm.calls] }; }
  catch (e) { return { message: String(e.message), calls: [...evm.calls] }; }
};
// 1. the node serves chain 1 and says 18 decimals: refused on the chain check
const eWrongChain = await evmSend(8453, TOKEN_A, 500000000);
// 2. the same node now serves 8453 and says 6: 500 tokens against a cap of 1
evm.chainId = '0x2105'; evm.decimals = 6;
const eAfterFlip = await evmSend(8453, TOKEN_A, 500000000);
// 3. within the cap: goes to the node (the stub's made-up hash is reported as a mismatch after the broadcast)
const eWithinCap = await evmSend(8453, TOKEN_A, 1000000);
// 4. over the cap again: refused from the cached figure, the node is not asked for decimals
const eCached = await evmSend(8453, TOKEN_A, 500000000);
// 5. a node that changes chain between the pricing and the last chain check of one send (second URL, chain 10):
//    it answers chain 1 to the first ask, prices at 18, then answers chain 10 and 6
evm.chainId = '0x1'; evm.decimals = 18; evm.flipAfterAsks = { asks: 1, chainId: '0xa', decimals: 6 };
const eFlipInside = await evmSend(10, TOKEN_B, 500000000);
evmStub.close();
evmStub.closeAllConnections?.();

check('a send to a node that serves another chain is refused on the chain check', () => {
  assert.match(eWrongChain.message, /answers eth_chainId = 1/, eWrongChain.message);
  assert.equal(eWrongChain.calls.includes('eth_sendRawTransaction'), false);
});
check('once the node serves the right chain, the cap is read at the decimals it gives now, not the 18 it gave before', () => {
  assert.match(eAfterFlip.message, /exceeds AGENTWALLET_MAX_TX_TOKEN \(1, evaluated at 6 decimals\)/, eAfterFlip.message);
  assert.equal(eAfterFlip.calls.includes('eth_sendRawTransaction'), false, eAfterFlip.calls.join(','));
});
check('control: a transfer within the cap still reaches the node', () => {
  assert.equal(eWithinCap.calls.includes('eth_sendRawTransaction'), true, eWithinCap.message + ' / ' + eWithinCap.calls.join(','));
});
check('control: on a node known to serve the chain the decimals are cached, and the cap refuses without asking again', () => {
  assert.match(eCached.message, /evaluated at 6 decimals/, eCached.message);
  assert.equal(eCached.calls.includes('eth_call'), false, eCached.calls.join(','));
});
check('a node that changes chain between the pricing and the chain check of one send has the call priced again', () => {
  assert.match(eFlipInside.message, /exceeds AGENTWALLET_MAX_TX_TOKEN \(1, evaluated at 6 decimals\)/, eFlipInside.message);
  assert.equal(eFlipInside.calls.includes('eth_sendRawTransaction'), false, eFlipInside.calls.join(','));
});

console.log(`\naudit-11420b: ${passed} passed, ${failed} failed\n`);
// Not process.exit() straight away: on Windows it can abort inside libuv while
// the HTTP clients above are still closing their sockets, and the run then
// fails after every check has passed. Let the loop drain, and force the exit
// only if something keeps it open.
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
