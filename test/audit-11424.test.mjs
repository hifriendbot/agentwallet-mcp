/**
 * 1.14.24 regression tests. Each section has a control that held before
 * 1.14.24 and a check that 1.14.23 does not pass.
 *
 * V. Under a policy, a grant taken away (setApprovalForAll(x, false), EIP-6909
 *    setOperator(x, false), a DAI permit with allowed false) is a call the policy cannot price, like
 *    every other call it cannot price: refused at a contract the operator did
 *    not list, and compared with recipients.deny. At a listed contract it
 *    still goes out and reserves nothing. Without a policy nothing changes.
 * N. sanitizeRequired bounds both spellings of the amount at 78 digits, so
 *    the one a payment is built from can never be longer than the one that
 *    was checked.
 * K. A ledger writer that lost its lock while it was still reading (the read
 *    outlasted the stale window and another process took the lock) does not
 *    append on what it read: it starts over, so the budget holds across both
 *    processes and the chain stays whole. Covers reserve, void and settle.
 *
 * V drives build/index.js in child processes with an environment that carries
 * no AGENTWALLET_* variable of this process. N and K import build/ modules
 * into this process; K wraps fs.readFileSync for the length of its section
 * and restores it in a finally block.
 *
 * Every mock is on 127.0.0.1. Run: node test/audit-11424.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import fs, { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11424-'));
const CHAIN = 8453;
const WALLET = '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A';
const LISTED = '0x5555555555555555555555555555555555555555';
const UNLISTED = '0x9999999999999999999999999999999999999999';
const DENIED = '0x000000000000000000000000000000000000bEEF';
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');
/* A different operator for every call, so a call is recognised at the custodian by its calldata alone. */
let opNo = 0;
const operator = () => '0x' + (0xc0de0000 + ++opNo).toString(16).padStart(40, '0');
const revoke721 = (op) => '0xa22cb465' + addr(op) + word(0);
const revoke6909 = (op) => '0x558a7297' + addr(op) + word(0);
const unknownCall = (a) => '0xdeadbeef' + addr(a);
const revokeDai = (spender) => '0x8fcbaf0c' + addr(WALLET) + addr(spender) + word(1) + word(4102444800n) + word(0) + word(27) + '11'.repeat(32) + '22'.repeat(32); // DAI permit, allowed = false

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
const ledgerLines = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean) : []);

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

/* A loopback custodian: every POST is recorded. */
const posts = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST') posts.push({ url: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: CHAIN, result: '0x' } : { id: 1, address: WALLET }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });
const reachedCustodian = (data) => posts.some((p) => String(p.body.data || '').toLowerCase() === data.toLowerCase());
const sendTx = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data } });
const signTx = (to, data) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data } });

/* V. a grant taken away, under a policy */

console.log('\nV. Under a policy, a grant taken away is a call the policy cannot price, at any contract\n');

const strict = withPolicy('v-strict', { version: 1, budget: { daily: '10' }, recipients: { deny: [DENIED] }, contracts: { allow: [`${CHAIN}:${LISTED}`] } }, hosted());
const open = withPolicy('v-open', { version: 1, budget: { daily: '10' }, recipients: { deny: [DENIED] }, unknown_calls: 'allow' }, hosted());

const vControl = unknownCall(operator());
const vUnlisted721 = revoke721(operator());
const vUnlisted6909 = revoke6909(operator());
const vUnlistedSign = revoke721(operator());
const vListed721 = revoke721(operator());
const vListed6909 = revoke6909(operator());
const vListedDenied721 = revoke721(DENIED);
const vListedDenied6909 = revoke6909(DENIED);
const vUnlistedDai = revokeDai(operator());
const vListedDai = revokeDai(operator());
const rStrict = await session(strict, [
  sendTx(UNLISTED, vControl), sendTx(UNLISTED, vUnlisted721), sendTx(UNLISTED, vUnlisted6909), signTx(UNLISTED, vUnlistedSign),
  sendTx(LISTED, vListed721), sendTx(LISTED, vListed6909), sendTx(LISTED, vListedDenied721), sendTx(LISTED, vListedDenied6909),
  sendTx(UNLISTED, vUnlistedDai), sendTx(LISTED, vListedDai),
]);

const oControl = unknownCall(DENIED);
const oDenied721 = '0xa22cb465' + addr(DENIED) + word(0);
const oDenied6909 = '0x558a7297' + addr(DENIED) + word(0);
const oPlain = revoke721(operator());
const postsBeforeOpen = posts.length;
const rOpen = await session(open, [sendTx(UNLISTED, oControl), sendTx(UNLISTED, oDenied721), sendTx(UNLISTED, oDenied6909), sendTx(UNLISTED, oPlain)]);
const postsAfterOpen = posts.length;

const nPlain = revoke721(operator());
const rNone = await session(hosted(), [sendTx(UNLISTED, nPlain)]);

const NOT_PRICED = /is not a shape the policy can price/;
await check('control: an unknown selector at a contract the policy does not list is refused', () => {
  assert.match(rStrict.out[0], NOT_PRICED, rStrict.out[0]);
  assert.ok(!reachedCustodian(vControl));
});
await check('setApprovalForAll(x, false) at a contract the policy does not list is refused the same way', () => {
  assert.match(rStrict.out[1], NOT_PRICED, rStrict.out[1].slice(0, 300));
  assert.ok(!reachedCustodian(vUnlisted721), 'it reached the custodian');
});
await check('EIP-6909 setOperator(x, false) at a contract the policy does not list is refused the same way', () => {
  assert.match(rStrict.out[2], NOT_PRICED, rStrict.out[2].slice(0, 300));
  assert.ok(!reachedCustodian(vUnlisted6909), 'it reached the custodian');
});
await check('sign_transaction refuses it too', () => {
  assert.match(rStrict.out[3], NOT_PRICED, rStrict.out[3].slice(0, 300));
  assert.ok(!reachedCustodian(vUnlistedSign), 'it reached the custodian');
});
await check('at a listed contract both still go out', () => {
  assert.ok(reachedCustodian(vListed721), rStrict.out[4].slice(0, 300));
  assert.ok(reachedCustodian(vListed6909), rStrict.out[5].slice(0, 300));
});
await check('at a listed contract one that carries an address in recipients.deny is refused', () => {
  for (const [i, data] of [[6, vListedDenied721], [7, vListedDenied6909]]) {
    assert.match(rStrict.out[i], /and the policy denies that address \(recipients\.deny\)/, rStrict.out[i].slice(0, 300));
    assert.ok(!reachedCustodian(data), 'it reached the custodian');
  }
});
await check('a DAI permit with allowed false follows the same rule: refused at an unlisted contract, out at a listed one', () => {
  assert.match(rStrict.out[8], NOT_PRICED, rStrict.out[8].slice(0, 300));
  assert.ok(!reachedCustodian(vUnlistedDai), 'it reached the custodian');
  assert.ok(reachedCustodian(vListedDai), rStrict.out[9].slice(0, 300));
});
await check('none of this reserved anything: the ledger has no line', () => {
  assert.deepEqual(ledgerLines(strict), []);
});
await check('control: with unknown_calls "allow", an unknown selector carrying a denied address is refused', () => {
  assert.match(rOpen.out[0], /recipients\.deny/, rOpen.out[0].slice(0, 300));
});
await check('with unknown_calls "allow", a grant taken away that carries a denied address is refused as well', () => {
  assert.match(rOpen.out[1], /recipients\.deny/, rOpen.out[1].slice(0, 300));
  assert.match(rOpen.out[2], /recipients\.deny/, rOpen.out[2].slice(0, 300));
});
await check('with unknown_calls "allow", one that carries no denied address goes out, and it is the only call of the four that does', () => {
  assert.ok(reachedCustodian(oPlain), rOpen.out[3].slice(0, 300));
  assert.equal(postsAfterOpen - postsBeforeOpen, 1, JSON.stringify(posts.slice(postsBeforeOpen)));
});
await check('control: without a policy a grant taken away goes out as before', () => {
  assert.ok(reachedCustodian(nPlain), rNone.out[0].slice(0, 300));
});
api.closeAllConnections?.();
api.close();

/* N. the amount bound */

console.log('\nN. Both spellings of the x402 amount are bounded at 78 digits\n');

const { sanitizeRequired, requiredAmount } = await import('../build/x402-eip3009.js');
const entry = (extra) => ({ scheme: 'exact', network: 'base', payTo: '0x000000000000000000000000000000000000dEaD', ...extra });
const kept = (extra) => sanitizeRequired({ accepts: [entry(extra)] }).accepts;

await check('control: a long maxAmountRequired drops the entry', () => {
  assert.equal(kept({ maxAmountRequired: '9'.repeat(79) }).length, 0);
});
await check('a long amount beside a valid maxAmountRequired drops the entry', () => {
  assert.equal(kept({ maxAmountRequired: '10000', amount: '9'.repeat(79) }).length, 0);
  assert.equal(kept({ maxAmountRequired: '10000', amount: '9'.repeat(1_000_000) }).length, 0);
});
await check('an amount that is not digits beside a valid maxAmountRequired drops the entry', () => {
  assert.equal(kept({ maxAmountRequired: '10000', amount: '1e9' }).length, 0);
});
await check('control: 78 digits in either spelling, or in both, is kept, and the amount paid is one that was checked', () => {
  const max = '9'.repeat(78);
  assert.equal(kept({ maxAmountRequired: max }).length, 1);
  assert.equal(kept({ amount: max }).length, 1);
  const both = kept({ maxAmountRequired: '10000', amount: '10000' });
  assert.equal(both.length, 1);
  assert.equal(requiredAmount(both[0]), '10000');
});

/* K. a writer that lost its lock */

console.log('\nK. A ledger writer that lost its lock while reading starts over instead of appending\n');

const { Ledger } = await import('../build/ledger.js');
const spend = (usd) => ({ tool: 'transfer_token', mode: 'local', wallet: WALLET, chainId: CHAIN, asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', assetLabel: 'USDC', raw: String(Math.round(Number(usd) * 1e6)), decimals: 6, usd, to: DENIED, host: null, resource: null, method: 'transfer' });
const LIMITS = { usd: { daily: '1' }, unpriced: 'refuse' };
const realRead = fs.readFileSync;
/**
 * While `holder` reads the ledger file under its lock, stand in for 31 seconds
 * passing and a second process doing `other`: the lock file is made as old as
 * a stale one, `other` runs to completion (taking the lock over, as a waiter
 * does), and only then does the holder get the text it had started to read.
 */
function duringHoldersRead(file, other) {
  let armed = true;
  fs.readFileSync = (p, ...rest) => {
    if (!armed || p !== file) return realRead(p, ...rest);
    armed = false;
    const text = realRead(p, ...rest);
    const old = new Date(Date.now() - 40_000);
    fs.utimesSync(file + '.lock', old, old);
    other();
    return text;
  };
  syncBuiltinESMExports();
}
const restoreRead = () => { fs.readFileSync = realRead; syncBuiltinESMExports(); };
const fresh = (file) => new Ledger(file);
const linesOf = (file) => readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));

try {
  // reserve: two spends of 0.60 against a daily budget of 1
  const f1 = join(dir, 'k-reserve.jsonl');
  const a1 = new Ledger(f1);
  const b1 = new Ledger(f1);
  let otherSeq = null;
  let holderError = null;
  duringHoldersRead(f1, () => { otherSeq = b1.reserve(spend('0.60'), LIMITS); });
  try { a1.reserve(spend('0.60'), LIMITS); } catch (e) { holderError = e; }
  restoreRead();
  await check('reserve: the process that took the lock over recorded its spend', () => {
    assert.equal(otherSeq, 1);
  });
  await check('reserve: the holder that lost the lock is refused by the budget, counted from both processes', () => {
    assert.ok(holderError, 'the holder recorded a second 0.60 against a budget of 1');
    assert.match(String(holderError.message), /daily budget of 1 would be exceeded/);
  });
  await check('reserve: the file holds one spend and the chain is whole', () => {
    assert.equal(fresh(f1).integrity, null);
    assert.deepEqual(linesOf(f1).map((e) => [e.seq, e.kind]), [[1, 'spend']]);
  });
  await check('reserve: no lock is left behind', () => {
    assert.ok(!existsSync(f1 + '.lock') && !existsSync(f1 + '.lock.reclaim'));
  });

  // void and settle: the follow-up line is written after the other process's line, on the chain
  for (const [what, act, kind] of [['void', (l, seq) => l.void(seq, 'never sent'), 'void'], ['settle', (l, seq) => l.settle(seq, 'broadcast', '0x' + 'ab'.repeat(32)), 'settle']]) {
    const f = join(dir, `k-${what}.jsonl`);
    const a = new Ledger(f);
    const b = new Ledger(f);
    const first = a.reserve(spend('0.10'), LIMITS);
    duringHoldersRead(f, () => { b.reserve(spend('0.10'), LIMITS); });
    act(a, first);
    restoreRead();
    await check(`${what}: the line lands after the other process's spend and the chain is whole`, () => {
      assert.equal(fresh(f).integrity, null);
      assert.deepEqual(linesOf(f).map((e) => [e.seq, e.kind, e.ref ?? null]), [[1, 'spend', null], [2, 'spend', null], [3, kind, first]]);
    });
  }

  // control: with nobody taking the lock over, nothing changes
  const f3 = join(dir, 'k-control.jsonl');
  const a3 = new Ledger(f3);
  const b3 = new Ledger(f3);
  await check('control: two processes taking turns record both spends and refuse the third', () => {
    assert.equal(a3.reserve(spend('0.40'), LIMITS), 1);
    assert.equal(b3.reserve(spend('0.40'), LIMITS), 2);
    assert.throws(() => a3.reserve(spend('0.40'), LIMITS), /daily budget of 1 would be exceeded/);
    assert.equal(fresh(f3).integrity, null);
  });
} finally {
  restoreRead();
}

/* SUMMARY. New sections go above this line. */

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
