/**
 * 1.14.46 regression tests. Each section has controls that held before.
 *
 * S. A call to the wallet's own address is refused inside a batch as it is alone.
 * D. A multiSend entry that is a delegatecall is not read as a call.
 * N. A nonce whose transaction the node does not have is not this process's.
 * L. A relative AGENTWALLET_LEDGER names one file wherever the server starts.
 * B. Long inputs are refused by their length.
 * F. The network fee of a Solana send is held to AGENTWALLET_MAX_FEE_NATIVE.
 * R. The token risk verdict and the trust list.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11446.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair } from '@solana/web3.js';
import bs58 from 'bs58';
import { encodeFunctionData, keccak256, parseAbi } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const { aggregatedCalls } = await import('../build/aggregate.js');
const { normalizeRawAmount } = await import('../build/x402-payment.js');
const { loadPolicy } = await import('../build/policy.js');
const { assessGoPlus } = await import('../build/token-risk.js');
const dir = mkdtempSync(join(tmpdir(), 'agw-11446-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAccount(KEY).address;
const TOKEN = '0x9999999999999999999999999999999999999999';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const MULTISEND = '0x40A2aCCbd92BCA938b02010E17A5b8929b49130D';
const CHAIN = 59144; // no L1 fee oracle, no coin contract

const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const enc = (signature, ...args) => encodeFunctionData({ abi: parseAbi([`function ${signature}`]), args });
const aggregate3 = (list) => enc('aggregate3((address,bool,bytes)[])', list.map(([to, data]) => [to, true, data]));
const entry = (op, to, value, data) => op.toString(16).padStart(2, '0') + to.slice(2) + word(value) + word((data.length - 2) / 2) + data.slice(2);
const multiSend = (...entries) => enc('multiSend(bytes)', '0x' + entries.join(''));

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** One server; `use` makes its calls and its stderr is returned with what `use` returns. */
async function serve(env, use, { cwd, preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  let gone = false;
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
  const exited = new Promise((r) => child.on('exit', () => { gone = true; for (const f of pending.values()) f({ error: `the server exited; stderr: ${stderr.slice(-600)}` }); pending.clear(); r(); }));
  const ask = (method, params) => new Promise((resolve) => {
    if (gone) return resolve(`the server exited; stderr: ${stderr.slice(-600)}`);
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 20000).unref();
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
  });
  const hello = await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  if (!gone) child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  const value = await use((name, args) => ask('tools/call', { name, arguments: args }), hello);
  child.kill();
  await exited;
  return { value, stderr };
}

/* An EVM node: /<name>/. `refuse` makes it turn a broadcast away. */
const nodes = new Map();
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const node = nodes.get(req.url.split('/')[1]);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const no = (code, message) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
      node.asked.push(m.method);
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + CHAIN.toString(16));
        case 'eth_getTransactionCount': return ok('0x' + (m.params[1] === 'pending' ? node.pending : node.mined).toString(16));
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x5208');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_getCode': return ok('0x');
        case 'eth_getTransactionByHash': return node.known === 'fail' ? no(-32603, 'busy') : ok(node.known.has(m.params[0]) ? { hash: m.params[0], nonce: '0x' + node.mined.toString(16), blockNumber: null } : null);
        case 'eth_sendRawTransaction': {
          const hash = keccak256(m.params[0]);
          node.tried.push(hash);
          if (node.refuse) return no(-32000, 'insufficient funds for gas * price + value');
          node.sent.push(hash);
          return ok(hash);
        }
        case 'eth_call': {
          const data = String(m.params[0]?.data || '');
          if (data.startsWith('0x313ce567')) return String(m.params[0].to).toLowerCase() === TOKEN ? ok('0x' + word(0)) : { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } };
          if (data.startsWith('0xdd62ed3e')) return ok('0x' + word(0));
          return ok('0x');
        }
        default: return no(-32601, `mock: ${m.method} not served`);
      }
    };
    const msg = JSON.parse(raw);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));
const newNode = (name) => { const n = { mined: 3, pending: 3, asked: [], tried: [], sent: [], known: new Set(), refuse: false }; nodes.set(name, n); return n; };
const localEnv = (name, extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${evm.address().port}/${name}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });
const policyEnv = (name, policy) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, ...policy }));
  return { AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`) };
};
const tx = (to, data, value = '0') => ({ wallet_id: 1, to, chain_id: CHAIN, value, ...(data ? { data } : {}) });
const went = (t) => assert.match(String(json(t)?.tx_hash), /^0x[0-9a-f]{64}$/, String(t).slice(0, 400));
const refused = (t, why) => { assert.equal(json(t)?.tx_hash, undefined, String(t).slice(0, 400)); assert.match(t, why, String(t).slice(0, 500)); };

const execute = enc('execute(address,uint256,bytes)', PAYEE, 5n, '0x');
const read = enc('balanceOf(address)', OWN);
const inBatch = aggregate3([[TOKEN, read], [OWN, execute]]);
const inInner = aggregate3([[MULTICALL3, inBatch]]);
const harmless = aggregate3([[TOKEN, read], [SPENDER, execute]]);
const OWN_BATCH = /own address \(0x[0-9a-fA-F]{40}\), wrapped in a batch/;

console.log("\nS. A call to the wallet's own address, inside a batch\n");
{
  const listed = policyEnv('s', { contracts: { allow: [`${CHAIN}:${MULTICALL3}`, `${CHAIN}:${MULTISEND}`] } });
  await Promise.all([['no policy', {}], ['a native cap', { AGENTWALLET_MAX_TX_NATIVE: '1' }], ['a policy that lists the batch contract', listed]].map(async ([label, env], i) => {
    const node = newNode(`s${i}`);
    const { value: out } = await serve(localEnv(`s${i}`, env), async (call) => [
      await call('send_transaction', tx(MULTICALL3, inBatch)),
      await call('simulate_transaction', tx(MULTICALL3, inBatch)),
      await call('send_transaction', tx(MULTISEND, multiSend(entry(0, OWN, 0, execute)))),
      await call('send_transaction', tx(OWN, execute)),
      await call('send_transaction', tx(MULTICALL3, harmless)),
    ]);
    await check(`local, ${label}: refused on send, on simulate and in a multiSend, as it is alone`, () => {
      refused(out[0], OWN_BATCH);
      assert.equal(json(out[1])?.ok, false, out[1].slice(0, 400));
      assert.match(out[1], OWN_BATCH, out[1].slice(0, 400));
      refused(out[2], OWN_BATCH);
      refused(out[3], label.startsWith('a policy') ? /not list the contract/ : /own address/);
    });
    await check(`local, ${label}: control: the same batch to another contract goes out`, () => { went(out[4]); assert.equal(node.tried.length, 1); });
  }));
  newNode('deep');
  const deep = await serve(localEnv('deep'), async (call) => call('send_transaction', tx(MULTICALL3, inInner)));
  await check('local: a batch in a batch is read too', () => refused(deep.value, OWN_BATCH));
  const open = newNode('open');
  const free = await serve(localEnv('open', { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), async (call) => call('send_transaction', tx(MULTICALL3, inBatch)));
  await check('control: with no guard left to pass it goes out, as the call alone does', () => { went(free.value); assert.equal(open.tried.length, 1); });

  const made = [];
  const api = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST' && /send$/.test(req.url)) made.push(json(raw)?.to);
      res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: CHAIN, result: '0x' } : { id: 1, address: OWN }));
    });
  });
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  const hosted = await serve(cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }), async (call) => [
    await call('send_transaction', tx(MULTICALL3, inBatch)),
    await call('simulate_transaction', tx(MULTICALL3, inBatch)),
    await call('send_transaction', tx(MULTICALL3, harmless)),
  ]);
  await check('hosted: refused on send and on simulate', () => { refused(hosted.value[0], OWN_BATCH); assert.match(hosted.value[1], OWN_BATCH, hosted.value[1].slice(0, 400)); });
  await check('hosted: control: the same batch to another contract reaches the signer, and only that one', () => { went(hosted.value[2]); assert.equal(made.length, 1); });
  api.close();
}

console.log('\nD. A multiSend entry that is a delegatecall\n');
{
  const good = multiSend(entry(0, TOKEN, 0, read), entry(0, PAYEE, 7, '0x'));
  const bad = multiSend(entry(0, TOKEN, 0, read), entry(1, SPENDER, 0, execute));
  await check('it is named and refused, wherever it sits in the batch', () => assert.throws(() => aggregatedCalls(bad), /not a plain call \(operation 1\)/));
  await check('control: plain entries are read as before', () => assert.deepEqual(aggregatedCalls(good).map((c) => [c.to.toLowerCase(), c.value]), [[TOKEN, 0n], [PAYEE, 7n]]));
  for (const [label, env] of [['no policy', {}], ['a policy with a recipient list', policyEnv('d', { recipients: { allow: [MULTISEND, PAYEE] }, contracts: { allow: [`${CHAIN}:${MULTISEND}`] } })]]) {
    const node = newNode('d');
    const { value: out } = await serve(localEnv('d', env), async (call) => [await call('send_transaction', tx(MULTISEND, bad, '7')), await call('send_transaction', tx(MULTISEND, good, '7'))]);
    await check(`${label}: the send is refused by name, and the plain one goes out`, () => { refused(out[0], /not a plain call \(operation 1\)/); went(out[1]); assert.equal(node.tried.length, 1); });
  }
}

console.log('\nN. Whose transaction is waiting at a nonce\n');
{
  const more = (n) => enc('increaseAllowance(address,uint256)', SPENDER, BigInt(n));
  const cap = { AGENTWALLET_MAX_TX_TOKEN: '100' };
  // The first send is turned away; then something waits at the nonce it had.
  const scene = async (name, between) => {
    const node = newNode(name);
    node.refuse = true;
    const { value: out } = await serve(localEnv(name, cap), async (call) => {
      const first = await call('send_transaction', tx(PAYEE, null, '1000'));
      node.refuse = false;
      between(node);
      return [first, await call('send_transaction', tx(TOKEN, more(100)))];
    });
    return { node, out };
  };
  const [poisoned, unread, ours, empty] = await Promise.all([
    scene('poisoned', (n) => { n.pending = 4; }),
    scene('unread', (n) => { n.pending = 4; n.known = 'fail'; }),
    scene('ours', (n) => { n.pending = 4; n.known.add(n.tried[0]); }),
    scene('empty', () => {}),
  ]);
  let r = poisoned;
  await check('after a refused broadcast, a transaction the node does not know as ours refuses the increase', () => { assert.match(r.out[0], /Broadcast of transaction 0x[0-9a-f]{64} \(nonce 3\) failed/); refused(r.out[1], /nonce 3\) that this server did not send/); assert.equal(r.node.tried.length, 1); });
  r = unread;
  await check('and so does a node that will not say', () => refused(r.out[1], /could not read the wallet's transaction counts/));
  r = ours;
  await check('control: when the node took it after all, the increase goes out behind it', () => went(r.out[1]));
  r = empty;
  await check('control: with nothing waiting the increase goes out', () => went(r.out[1]));
  const node = newNode('usual');
  const { value: out } = await serve(localEnv('usual', cap), async (call) => {
    const first = await call('send_transaction', tx(PAYEE, null, '1000'));
    node.pending = 4;
    return [first, await call('send_transaction', tx(TOKEN, more(100)))];
  });
  await check('control: behind a transaction the node accepted it goes out, with no question asked about it', () => { went(out[0]); went(out[1]); assert.equal(node.asked.includes('eth_getTransactionByHash'), false); });
}

console.log('\nL. A relative AGENTWALLET_LEDGER\n');
{
  const home = join(dir, 'home'); const a = join(dir, 'a'); const b = join(dir, 'b'); const old = join(dir, 'old');
  for (const d of [home, a, b, old]) mkdirSync(d);
  const file = join(home, 'policy.json');
  writeFileSync(file, JSON.stringify({ version: 1, native_budget: { [CHAIN]: { daily: '1' } } }));
  const env = (more = {}) => localEnv('l', { AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: 'rel.jsonl', ...more });
  newNode('l');
  const spend = async (call) => [await call('send_transaction', tx(PAYEE, null, '900000000000000000')), json(await call('spend_policy', {}))?.ledger?.path];
  const start = async (_call, hello) => hello;
  // A ledger with a real entry in the directory of the start, where a relative path was read until 1.14.46.
  await serve(env({ AGENTWALLET_LEDGER: join(old, 'rel.jsonl') }), spend, { cwd: old });
  const stopped = await serve(env(), start, { cwd: old });
  writeFileSync(join(home, 'rel.jsonl'), '');
  const stoppedAgain = await serve(env(), start, { cwd: old });
  await check('a ledger kept the old way, with none beside the policy yet, stops the server and names both', () => { assert.match(stopped.stderr, /relative path "rel\.jsonl"/); assert.ok(stopped.stderr.includes(join(home, 'rel.jsonl')) && stopped.stderr.includes(join(old, 'rel.jsonl')), stopped.stderr); });
  await check('an empty file beside the policy, which any earlier start leaves, does not stand in for it', () => assert.match(stoppedAgain.stderr, /missing or empty/));
  await check('the server says where to move it, to the letter', () => assert.ok(stopped.stderr.includes(`move that file to ${join(home, 'rel.jsonl')}.`), stopped.stderr));
  const one = await serve(env(), spend, { cwd: a });
  const two = await serve(env(), spend, { cwd: b });
  await check('two directories, one budget: the second spend is refused', () => { went(one.value[0]); refused(two.value[0], /daily budget of 1 would be exceeded/); });
  await check('the file is reported in full, the same from both, and named at startup', () => { assert.equal(one.value[1], join(home, 'rel.jsonl')); assert.equal(two.value[1], one.value[1]); assert.match(one.stderr, /the ledger in use is/); });
  const later = await serve(env(), start, { cwd: old });
  await check('control: once there is one beside the policy, a leftover file elsewhere stops nothing, and is named', () => { assert.match(later.value, /protocolVersion/); assert.ok(later.stderr.includes(`the spends in ${join(old, 'rel.jsonl')} are not counted`), later.stderr); });
  const fresh = join(dir, 'fresh'); mkdirSync(fresh); mkdirSync(join(fresh, 'dir.jsonl')); writeFileSync(join(fresh, 'empty.jsonl'), '');
  const unspent = await Promise.all(['empty.jsonl', 'dir.jsonl'].map((f) => serve(env({ AGENTWALLET_LEDGER: f }), start, { cwd: fresh })));
  await check('control: an old ledger with no entry, or a folder of that name, stops nothing', () => { for (const u of unspent) assert.match(u.value, /protocolVersion/, u.stderr); });
  const nowhere = await serve(env({ AGENTWALLET_LEDGER: 'no-such-dir/l.jsonl' }), start, { cwd: a });
  await check('a ledger that cannot be opened is explained: the setting and the full path are named', () => { assert.match(nowhere.stderr, /AGENTWALLET_LEDGER is a relative path/); assert.ok(nowhere.stderr.includes(join(home, 'no-such-dir', 'l.jsonl')), nowhere.stderr); });
  const abs = loadPolicy({ AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(a, 'x.jsonl') });
  await check('control: an absolute path is used as written', () => assert.equal(abs.ledgerPath, join(a, 'x.jsonl')));
  const none = await serve(localEnv('l', { AGENTWALLET_LEDGER: 'n.jsonl' }), async (call) => json(await call('spend_policy', {}))?.ledger?.path, { cwd: a });
  await check('with no policy it stays in the directory of the start, reported in full, with a warning', () => { assert.equal(none.value, join(a, 'n.jsonl')); assert.match(none.stderr, /each directory has its own/); });
}

console.log('\nB. Long inputs\n');
const quick = (t0, ms = 3000) => assert.ok(Date.now() - t0 < ms, `took ${Date.now() - t0} ms`);
{
  await check('an amount of more than 78 digits is refused before it is made a number', () => { const t0 = Date.now(); assert.throws(() => normalizeRawAmount('9'.repeat(4_000_000)), /invalid amount/); quick(t0, 500); });
  await check('control: an amount of 78 digits, and one with leading zeros', () => { assert.equal(normalizeRawAmount('9'.repeat(78)), '9'.repeat(78)); assert.equal(normalizeRawAmount('0010000'), '10000'); });
  newNode('b');
  const env = localEnv('b', policyEnv('b', { recipients: { deny: [PAYEE] }, contracts: { allow: [`${CHAIN}:${SPENDER}`], deny: [`${CHAIN}:${TOKEN}`] } }));
  const long = '0x12345678' + '00'.repeat(8 * 1024 * 1024);
  const { value: out } = await serve(env, async (call) => {
    const timed = async (name, args) => { const t0 = Date.now(); const text = await call(name, args); return { text, ms: Date.now() - t0 }; };
    return {
      long: [await timed('send_transaction', tx(SPENDER, long)), await timed('sign_transaction', tx(SPENDER, long)), await timed('simulate_transaction', tx(SPENDER, long)), await timed('call_contract', { chain_id: CHAIN, to: SPENDER, data: long }),
        await timed('get_token_balance', { wallet_id: 1, chain_id: 900, token: '2'.repeat(300_000) })],
      most: await timed('send_transaction', tx(SPENDER, '0x12345678' + '00'.repeat(512 * 1024 - 4))),
      short: await timed('send_transaction', tx(SPENDER, '0x12345678' + '00'.repeat(1000))),
    };
  });
  await check('calldata over 512 kB and a token of 300,000 characters are refused by length, at once', () => { for (const r of out.long) { assert.match(r.text, /at most (512 kB|100 characters)/, r.text.slice(0, 300)); assert.ok(r.ms < 3000, `took ${r.ms} ms`); } });
  await check('control: calldata of 512 kB is read under two deny lists and goes out', () => { went(out.most.text); assert.ok(out.most.ms < 10_000, `took ${out.most.ms} ms`); });
  await check('control: ordinary calldata goes out', () => went(out.short.text));
}

/* Batches whose entries all point at the same bytes: small, and many times that size once read. */
const padded = (data) => word((data.length - 2) / 2) + data.slice(2).padEnd(Math.ceil((data.length - 2) / 64) * 64, '0');
const shared = (data, n) => '0x252dba42' + word(32) + word(n) + word(n * 32).repeat(n) + word(BigInt(SPENDER)) + word(64) + padded(data);
const sharedMulticall = (data, n) => '0xac9650d8' + word(32) + word(n) + word(n * 32).repeat(n) + padded(data);
{
  const leaf = (bytes) => '0x12345678' + '00'.repeat(bytes);
  const deep = shared(shared(shared(leaf(20_000), 30), 30), 30);
  const wide = shared(shared(leaf(150_000), 30), 30);
  const list = sharedMulticall(sharedMulticall(leaf(60_000), 30), 30);
  await check('control: one entry of that shape, and 500 equal calls with bytes of their own, are read', () => {
    assert.deepEqual(aggregatedCalls(shared(leaf(100), 1)).map((c) => [c.to, c.data]), [[SPENDER, leaf(100)]]);
    assert.equal(aggregatedCalls(aggregate3(Array.from({ length: 500 }, () => [TOKEN, read]))).length, 500);
  });
  for (const [label, extra] of [['the defaults', {}], ['a token cap', { AGENTWALLET_MAX_TX_TOKEN: '100' }], ['a native cap alone', { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1', AGENTWALLET_MAX_TX_NATIVE: '1' }]]) {
    const node = newNode('w');
    const { value: got } = await serve(localEnv('w', extra), async (call) => {
      const all = [];
      for (const data of [deep, wide, list]) { const t0 = Date.now(); const text = await call('send_transaction', tx(SPENDER, data)); all.push({ text, ms: Date.now() - t0 }); }
      return all;
    });
    await check(`a batch whose entries share their bytes is refused, and soon, under ${label}`, () => { for (const g of got) { refused(g.text, /could not be decoded into the calls it wraps/); assert.ok(g.ms < 5000, `took ${g.ms} ms`); } assert.equal(node.tried.length, 0); });
  }
  newNode('free');
  const free = await serve(localEnv('free', { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), async (call) => { const t0 = Date.now(); const text = await call('send_transaction', tx(SPENDER, deep)); return { text, ms: Date.now() - t0 }; });
  await check('control: with no guard set it is not read and goes out', () => { went(free.value.text); assert.ok(free.value.ms < 3000, `took ${free.value.ms} ms`); });
  const { value: inputs } = await serve(cleanEnv({ AGENTWALLET_API_URL: 'http://127.0.0.1:9', AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }), async (call) => {
    const host = 'http://' + Array.from({ length: 80_000 }, (_, i) => String.fromCodePoint(0x4e00 + (i % 20_000))).join('') + '/';
    const all = [];
    for (const [name, args] of [['quote_x402', { url: host }], ['pay_x402', { url: host, wallet_id: 1 }], ['quote_x402', { url: 'http://127.0.0.1:9/', headers: ' '.repeat(4_000_000) }]]) { const t0 = Date.now(); const text = await call(name, args); all.push({ text, ms: Date.now() - t0 }); }
    return { all, ordinary: await call('quote_x402', { url: 'http://127.0.0.1:9/?q=' + 'a'.repeat(9000) }) };
  });
  await check('a URL over 16384 characters and headers over 65536 are refused by length; a query of 9000 is not', () => {
    for (const g of inputs.all) { assert.match(g.text, /at most (16384|65536) characters/, g.text.slice(0, 300)); assert.ok(g.ms < 2000, `took ${g.ms} ms`); }
    assert.doesNotMatch(inputs.ordinary, /at most/, inputs.ordinary.slice(0, 300));
  });
}

/* A Solana node that counts what reaches it and takes nothing. */
const GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const SOL_KEY = Keypair.fromSeed(Buffer.alloc(32, 7)); // a throwaway test key
const SOL_PAYEE = Keypair.fromSeed(Buffer.alloc(32, 9)).publicKey.toBase58();
let solTried = 0;
const sol = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    if (method === 'getGenesisHash') return reply({ result: GENESIS });
    if (method === 'getAccountInfo') return reply({ result: { context: { slot: 1 }, value: null } });
    if (method === 'getLatestBlockhash') return reply({ result: { context: { slot: 1 }, value: { blockhash: bs58.encode(Buffer.alloc(32, 3)), lastValidBlockHeight: 1000 } } });
    if (method === 'sendTransaction') { solTried++; return reply({ error: { code: -32002, message: 'Transaction simulation failed: no account', data: { err: 'AccountNotFound', logs: [] } } }); }
    reply({ error: { code: -32601, message: `mock: ${method} not served` } });
  });
});
await new Promise((r) => sol.listen(0, '127.0.0.1', r));
const solEnv = (extra = {}) => cleanEnv({ AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(SOL_KEY.secretKey)), AGENTWALLET_SOLANA_RPC: `http://127.0.0.1:${sol.address().port}/`, ...extra });
const LONG = '2'.repeat(300_000);
const wall = createServer((req, res) => {
  const want = { '/mint': { asset: LONG }, '/payee': { payTo: LONG }, '/digits': { maxAmountRequired: '9'.repeat(1_000_000) } }[req.url] ?? {};
  res.statusCode = 402;
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'solana', maxAmountRequired: '10000', asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', payTo: SOL_PAYEE, maxTimeoutSeconds: 300, ...want }] }));
});
await new Promise((r) => wall.listen(0, '127.0.0.1', r));
{
  const { value: out } = await serve(solEnv({ AGENTWALLET_AUTOPAY_ASSETS: SOL_PAYEE }), async (call) => {
    const got = [];
    for (const tool of ['quote_x402', 'pay_x402']) for (const path of ['/mint', '/payee', '/digits']) { const t0 = Date.now(); const text = await call(tool, { url: `http://127.0.0.1:${wall.address().port}${path}`, ...(tool === 'pay_x402' ? { wallet_id: 0 } : {}) }); got.push({ what: tool + path, text, ms: Date.now() - t0 }); }
    return got;
  }, { preload: true });
  await check('an endpoint that names a mint, a payee or an amount of endless length is answered at once', () => { for (const r of out) { assert.ok(r.ms < 3000, `${r.what} took ${r.ms} ms`); assert.doesNotMatch(r.text, /"would_pay":\s*true|"payment_made":\s*true/, `${r.what}: ${r.text.slice(0, 300)}`); } });
}

console.log('\nF. The network fee of a Solana send\n');
{
  const send = (extra) => serve(solEnv(extra), async (call) => call('transfer', { wallet_id: 0, chain_id: 900, to: SOL_PAYEE, amount: '0' }));
  let r = await send({ AGENTWALLET_MAX_FEE_NATIVE: '0' });
  await check('a fee cap below it refuses the send, and nothing reaches the node', () => { assert.match(r.value, /network fee of this transaction \(5000 lamports\) is above AGENTWALLET_MAX_FEE_NATIVE/, r.value.slice(0, 400)); assert.equal(solTried, 0); });
  r = await send({ AGENTWALLET_MAX_FEE_NATIVE: '0.000005' });
  await check('control: a cap of exactly the fee lets it through to the node', () => { assert.match(r.value, /no account|simulation failed/i, r.value.slice(0, 400)); assert.equal(solTried, 1); });
  r = await send({});
  await check('control: so does the default cap', () => assert.equal(solTried, 2));
}

console.log('\nR. The token risk verdict\n');
{
  const clean = { is_honeypot: '0', is_open_source: '1', is_in_dex: '1', holder_count: '5000', buy_tax: '0', sell_tax: '0' };
  const level = (more) => assessGoPlus({ ...clean, ...more }).level;
  await check('a token that cannot be bought keeps its score on the trust list', () => { assert.equal(level({ cannot_buy: '1', trust_list: '1' }), 'medium'); assert.equal(level({ cannot_buy: '1' }), 'medium'); });
  await check("the creator's other tokens are named, and alone are not a warning", () => { const v = assessGoPlus({ ...clean, honeypot_with_same_creator: '19' }); assert.deepEqual(v.flags, ['creator_made_honeypots']); assert.equal(v.level, 'low'); });
  await check('with another sign they are one', () => assert.equal(level({ honeypot_with_same_creator: '1', is_mintable: '1' }), 'medium'));
  await check('control: owner powers stay under the trust list', () => assert.equal(level({ transfer_pausable: '1', is_blacklisted: '1', owner_change_balance: '1', trust_list: '1' }), 'low'));
}

evm.close(); sol.close(); wall.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
