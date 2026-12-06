/**
 * 1.14.27 regression tests. Each section has a control that held before
 * 1.14.27 and a check that 1.14.26 does not pass.
 *
 * R. An RPC setting that is not a URL (the scheme forgotten, a bracket left
 *    open) is named in the error and never quoted: the value may hold a
 *    provider key, and the error is a tool result. wallet_mode reports the
 *    setting as not usable.
 * C. A URL with credentials in it is refused with fixed text before anything
 *    is resolved or contacted, in pay_x402 and quote_x402, and
 *    AGENTWALLET_WEBHOOK_URL with credentials stops the server at startup.
 *    The user and password of any URL are removed from every tool error.
 * D. AGENTWALLET_DASHBOARD_URL is held to the rule AGENTWALLET_API_URL is
 *    held to: a URL, https (http on localhost), no credentials.
 *
 * R, C and D drive build/index.js in child processes with an environment
 * that carries no AGENTWALLET_* variable of this process. Part of C imports
 * build/ssrf-guard.js into this process. No request leaves this machine: a
 * URL with credentials is refused before a socket is opened, by this
 * package since 1.14.27 and by fetch itself before that.
 *
 * Run: node test/audit-11427.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Keypair } from '@solana/web3.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const CHAIN = 8453;
const PAYEE = '0x7777777777777777777777777777777777777777';
const KEY = '0x' + '1'.repeat(64); // throwaway

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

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

/** Starts the server and reports whether it stopped by itself within 4 s, with its stderr. */
async function startup(env) {
  const child = spawn(process.execPath, [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdin.on('error', () => {});
  const code = await new Promise((resolve) => {
    const t = setTimeout(() => { child.kill(); resolve('running'); }, 4000);
    child.on('exit', (c) => { clearTimeout(t); resolve(c); });
  });
  if (code === 'running') await new Promise((r) => { if (child.exitCode !== null || child.signalCode !== null) r(); else child.on('exit', r); });
  return { code, stderr };
}

/* R. an RPC setting that is not a URL */

console.log('\nR. An RPC setting that is not a URL is named, never quoted\n');

const PROVIDER_KEY = 'FAKEKEY_d1_0123456789abcdef';
const NO_SCHEME = `eth-mainnet.g.alchemy.com/v2/${PROVIDER_KEY}`;
const OPEN_BRACKET = `http://[::1:18045/v3/${PROVIDER_KEY}`;
const NO_COLON = `https//rpc.example/v2/${PROVIDER_KEY}`;
const balance = { name: 'get_balance', arguments: { wallet_id: 1, chain_id: CHAIN } };
const simulate = { name: 'simulate_transaction', arguments: { wallet_id: 1, to: PAYEE, value: '0', chain_id: CHAIN } };
const send = { name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, value: '1000', chain_id: CHAIN } };
const mode = { name: 'wallet_mode', arguments: {} };

for (const [label, value, variable] of [
  ['the scheme forgotten, in AGENTWALLET_RPC_URL', NO_SCHEME, 'AGENTWALLET_RPC_URL'],
  ['an IPv6 bracket left open, in AGENTWALLET_RPC_8453', OPEN_BRACKET, 'AGENTWALLET_RPC_8453'],
  ['"https//" with no colon, in AGENTWALLET_RPC_URL', NO_COLON, 'AGENTWALLET_RPC_URL'],
]) {
  const run = await session(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [variable]: value }), [balance, simulate, send, mode]);
  const all = run.out.join('\n') + '\n' + run.stderr;
  await check(`${label}: no tool result and no stderr line holds the key`, async () => {
    assert.ok(!all.includes(PROVIDER_KEY), all.slice(0, 1500));
    assert.ok(!all.includes(value), 'the whole value is in the output');
  });
  await check(`${label}: the errors name the setting`, async () => {
    for (const text of run.out.slice(0, 3)) assert.match(text, new RegExp(`${variable} is not a URL`), text.slice(0, 400));
  });
  await check(`${label}: wallet_mode says the node setting is not usable`, async () => {
    const report = JSON.parse(run.out[3]);
    assert.match(report.evm.rpc_endpoint, /^not usable: .* is not a URL/, JSON.stringify(report.evm));
  });
}

const solanaKey = JSON.stringify(Array.from(Keypair.generate().secretKey));
{
  const run = await session(cleanEnv({ AGENTWALLET_SOLANA_KEY: solanaKey, AGENTWALLET_SOLANA_RPC: OPEN_BRACKET }), [{ name: 'get_balance', arguments: { wallet_id: 1, chain_id: 900 } }, mode]);
  const all = run.out.join('\n') + '\n' + run.stderr;
  await check('Solana, a bracket left open in AGENTWALLET_SOLANA_RPC: the key is in no output', async () => {
    assert.ok(!all.includes(PROVIDER_KEY), all.slice(0, 1500));
    assert.match(run.out[0], /AGENTWALLET_SOLANA_RPC is not a URL/, run.out[0].slice(0, 400));
  });
  await check('Solana: wallet_mode says the node setting is not usable', async () => {
    const report = JSON.parse(run.out[1]);
    assert.match(report.solana.rpc_endpoint, /^not usable: .* is not a URL/, JSON.stringify(report.solana));
  });
}
{
  // Control: a URL that parses was already reduced to its origin, and still is.
  const run = await session(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_URL: `http://127.0.0.1:9/v3/${PROVIDER_KEY}` }), [balance, mode]);
  await check('control: a well-formed URL is shown as its origin and its key is in no output', async () => {
    assert.ok(!(run.out.join('\n') + run.stderr).includes(PROVIDER_KEY), run.out.join('\n').slice(0, 800));
    assert.equal(JSON.parse(run.out[1]).evm.rpc_endpoint, 'http://127.0.0.1:9/…');
  });
}

/* C. credentials in a URL */

console.log('\nC. A URL with credentials in it is refused with fixed text and never quoted\n');

const { stripUrlUserinfo, resolvePublicUrl } = await import('../build/ssrf-guard.js').catch(() => ({}));

await check('stripUrlUserinfo removes the user and password of every URL in a text', async () => {
  assert.equal(typeof stripUrlUserinfo, 'function', 'build/ssrf-guard.js does not export stripUrlUserinfo');
  const refusal = 'Request cannot be constructed from a URL that includes credentials: https://alice:s3cret@host.example/x?k=abc123';
  const clean = stripUrlUserinfo(refusal);
  assert.ok(!clean.includes('alice') && !clean.includes('s3cret'), clean);
  assert.ok(clean.includes('://…@host.example/x?k=abc123'), clean);
  assert.equal(stripUrlUserinfo('two: https://a:b@one.example/ and wss://c@two.example/p'), 'two: https://…@one.example/ and wss://…@two.example/p');
  assert.equal(stripUrlUserinfo('https://p%40ss@x@host.example/'), 'https://…@host.example/', 'an "@" inside the password');
  assert.equal(stripUrlUserinfo('https://host.example/path?mail=a@b.example'), 'https://host.example/path?mail=a@b.example', 'an "@" after the host is not userinfo');
  assert.equal(stripUrlUserinfo('nothing to do here: a@b, 12:30, c://'), 'nothing to do here: a@b, 12:30, c://');
});

await check('stripUrlUserinfo is linear: 4 MB of text in well under a second', async () => {
  assert.equal(typeof stripUrlUserinfo, 'function');
  for (const text of ['a'.repeat(4_000_000), '://'.repeat(1_300_000), '://a'.repeat(1_000_000), 'x:'.repeat(2_000_000), ('://' + 'b'.repeat(1000)).repeat(4000)]) {
    const t = Date.now();
    stripUrlUserinfo(text);
    assert.ok(Date.now() - t < 1500, `${Date.now() - t} ms on text starting ${text.slice(0, 12)}`);
  }
});

await check('resolvePublicUrl refuses credentials with fixed text, before any lookup', async () => {
  assert.equal(typeof resolvePublicUrl, 'function');
  for (const url of ['https://alice:s3cret@8.8.8.8/x', 'https://alice@8.8.8.8/x', 'https://alice:s3cret@name-that-does-not-resolve.invalid/x']) {
    await assert.rejects(() => resolvePublicUrl(url), (e) => {
      assert.equal(e.message, 'A URL with credentials in it (user:password@host) is not supported. Nothing was sent to it.');
      return true;
    });
  }
  const ok = await resolvePublicUrl('https://8.8.8.8/x'); // control: an IP literal is never resolved, nothing is contacted
  assert.equal(ok.addresses[0].address, '8.8.8.8');
});

{
  // 8.8.8.8 is a public IP literal: it passes the address check with no lookup, and
  // the request was refused by fetch before a socket opened (until 1.14.27), so
  // nothing is contacted on either build.
  const url = 'https://alice:s3cret@8.8.8.8/x?k=abc123';
  const run = await session(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY }), [
    { name: 'pay_x402', arguments: { url, wallet_id: 1 } },
    { name: 'quote_x402', arguments: { url } },
  ]);
  for (const [i, tool] of [[0, 'pay_x402'], [1, 'quote_x402']]) {
    await check(`${tool} with credentials in the URL: refused, and the answer holds neither the user nor the password`, async () => {
      assert.ok(!run.out[i].includes('alice') && !run.out[i].includes('s3cret'), run.out[i].slice(0, 600));
      assert.match(run.out[i], /A URL with credentials in it \(user:password@host\) is not supported/, run.out[i].slice(0, 600));
    });
  }
  await check('nothing about that URL reached stderr', async () => {
    assert.ok(!run.stderr.includes('s3cret'), run.stderr.slice(-600));
  });
}

{
  const stopped = await startup(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_WEBHOOK_URL: 'https://hookuser:hookpass@hooks.example/hook' }));
  await check('AGENTWALLET_WEBHOOK_URL with credentials stops the server at startup, and the message does not repeat them', async () => {
    assert.equal(stopped.code, 1, `exit ${stopped.code}; stderr: ${stopped.stderr.slice(-300)}`);
    assert.match(stopped.stderr, /AGENTWALLET_WEBHOOK_URL must not carry credentials/);
    assert.ok(!stopped.stderr.includes('hookpass') && !stopped.stderr.includes('hookuser'), stopped.stderr);
  });
  const runs = await startup(cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_WEBHOOK_URL: 'https://hooks.example/hook' }));
  await check('control: a webhook URL without credentials starts as before', async () => {
    assert.equal(runs.code, 'running', runs.stderr.slice(-300));
  });
}

/* D. the dashboard URL */

console.log('\nD. AGENTWALLET_DASHBOARD_URL is validated at startup like AGENTWALLET_API_URL\n');

for (const [label, value, expected] of [
  ['plain http to a public host', 'http://phish.example/login', /AGENTWALLET_DASHBOARD_URL must be https/],
  ['a look-alike host in the userinfo', 'https://hifriendbot.com@evil.example/wallet/', /AGENTWALLET_DASHBOARD_URL must not carry credentials/],
  ['a user and password', 'https://dashuser:dashpass@hifriendbot.com/wallet/', /AGENTWALLET_DASHBOARD_URL must not carry credentials/],
  ['text that is not a URL', 'hifriendbot.com/wallet/', /AGENTWALLET_DASHBOARD_URL is not a URL/],
  ['another scheme', 'javascript:alert(1)', /AGENTWALLET_DASHBOARD_URL must be https/],
]) {
  const stopped = await startup(cleanEnv({ AGENTWALLET_DASHBOARD_URL: value }));
  await check(`${label}: the server does not start`, async () => {
    assert.notEqual(stopped.code, 'running', 'the server started');
    assert.notEqual(stopped.code, 0);
    assert.match(stopped.stderr, expected, stopped.stderr.slice(0, 400));
    assert.ok(!stopped.stderr.includes('dashpass'), 'the password is in the startup error');
  });
}

const exportKey = { name: 'export_wallet_key', arguments: { wallet_id: 1 } };
for (const [label, env, shown] of [
  ['unset: the default dashboard', {}, 'Sign in at https://hifriendbot.com/wallet/ and use Export key'],
  ['an https dashboard of the operator\'s own', { AGENTWALLET_DASHBOARD_URL: 'https://wallet.example/dash/' }, 'Sign in at https://wallet.example/dash/ and use Export key'],
  ['http on localhost', { AGENTWALLET_DASHBOARD_URL: ' http://localhost:8080/wallet/ ' }, 'Sign in at http://localhost:8080/wallet/ and use Export key'],
]) {
  const run = await session(cleanEnv(env), [exportKey]);
  await check(`control, ${label}: export_wallet_key names it`, async () => {
    assert.ok(run.out[0].includes(shown), run.out[0].slice(0, 500) + ' | stderr: ' + run.stderr.slice(-300));
  });
}

console.log(`\naudit-11427: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
