/**
 * 1.14.26 regression tests. Each section has a control that held before
 * 1.14.26 and a check that 1.14.25 does not pass.
 *
 * D. Hosted mode reads a token's decimals() answer the way local mode does:
 *    exactly one 32-byte word, and a value above 18 only when the operator
 *    pinned it. Two words, one byte, and an unpinned 36 are refused.
 * S. `data` beside a Solana chain is refused when the chain comes from
 *    AGENTWALLET_CHAIN_ID and the call names none (or names 0), in hosted
 *    and in local mode, on send_transaction and sign_transaction.
 * N. Local EVM sends on one chain run one at a time, so the nonce a send
 *    takes follows the order in which the token cap judged it. An increase
 *    that was judged first is mined first.
 * L. The path and the query of a configured RPC URL are scrubbed from error
 *    text each on its own, not only joined.
 * K. A Solana keyfile other users can read prints the warning an EVM keyfile
 *    prints (POSIX only).
 *
 * D, S, L and K drive build/index.js in child processes with an environment
 * that carries no AGENTWALLET_* variable of this process. N imports
 * build/local-wallet.js into this process.
 *
 * Every mock is on 127.0.0.1. Run: node test/audit-11426.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbi, parseTransaction } from 'viem';
import { Keypair } from '@solana/web3.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11426-'));
const CHAIN = 8453;
const WALLET = '0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A';
const PAYEE = '0x7777777777777777777777777777777777777777';
const SOL_TO = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';
const SOL_ALLOWED = '4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T';
const KEY = '0x' + '1'.repeat(64); // throwaway
const word = (n) => BigInt(n).toString(16).padStart(64, '0');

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

/* A loopback custodian. Every POST to a wallet route is recorded; /eth-call answers decimals() per token from `decimalsAnswers`. */
const TWO_WORDS_36 = '0x00000000000000000000000000000000000000a1';
const TWO_WORDS_6 = '0x00000000000000000000000000000000000000a2';
const ONE_BYTE = '0x00000000000000000000000000000000000000a3';
const ONE_WORD_36 = '0x00000000000000000000000000000000000000a4';
const ONE_WORD_6 = '0x00000000000000000000000000000000000000a5';
const ONE_WORD_18 = '0x00000000000000000000000000000000000000a6';
const decimalsAnswers = {
  [TWO_WORDS_36]: '0x' + word(0) + word(36),
  [TWO_WORDS_6]: '0x' + word(0) + word(6),
  [ONE_BYTE]: '0x12',
  [ONE_WORD_36]: '0x' + word(36),
  [ONE_WORD_6]: '0x' + word(6),
  [ONE_WORD_18]: '0x' + word(18),
};
const posts = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.method !== 'POST') return res.end(JSON.stringify({ id: 1, address: WALLET }));
    const body = JSON.parse(raw || '{}');
    if (req.url.startsWith('/eth-call')) {
      const answer = String(body.data || '').startsWith('0x313ce567') ? decimalsAnswers[String(body.to || '').toLowerCase()] : undefined;
      return res.end(JSON.stringify({ result: answer ?? '0x' }));
    }
    posts.push({ url: req.url, body });
    res.end(JSON.stringify({ success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: body.chain_id ?? CHAIN, signed_tx: '0x02', signature: '5'.repeat(87) }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });
const amountWord = (post) => BigInt('0x' + String(post.body.data).slice(10 + 64, 10 + 128));

/* D. hosted decimals */

console.log('\nD. Hosted mode takes a decimals() answer only as one 32-byte word, and above 18 only from a pin\n');

const transferToken = (token) => ({ name: 'transfer_token', arguments: { wallet_id: 1, token, to: PAYEE, amount: '1', chain_id: CHAIN } });
const approveToken = (token) => ({ name: 'approve_token', arguments: { wallet_id: 1, token, spender: PAYEE, amount: '1', chain_id: CHAIN } });
const REFUSED_DECIMALS = /could not resolve on-chain decimals/;

let before = posts.length;
const dControl = await session(hosted(), [transferToken(ONE_WORD_6), transferToken(ONE_WORD_18)]);
const dControlPosts = posts.slice(before);
await check('control: one word saying 6 or 18 is taken, and "1" is scaled by it', () => {
  assert.equal(dControlPosts.length, 2, dControl.out.map((t) => t.slice(0, 200)).join(' | '));
  assert.equal(amountWord(dControlPosts[0]), 10n ** 6n);
  assert.equal(amountWord(dControlPosts[1]), 10n ** 18n);
});

for (const [name, token] of [['two words, the second saying 36', TWO_WORDS_36], ['two words, the second saying 6', TWO_WORDS_6], ['a single byte', ONE_BYTE], ['one word saying 36 with no pin', ONE_WORD_36]]) {
  before = posts.length;
  const r = await session(hosted(), [transferToken(token), approveToken(token)]);
  const sent = posts.slice(before);
  await check(`a decimals() answer of ${name} is refused on transfer_token and approve_token`, () => {
    assert.equal(sent.length, 0, `the custodian was asked to sign: ${JSON.stringify(sent.map((p) => p.body)).slice(0, 300)}`);
    assert.match(r.out[0], REFUSED_DECIMALS);
    assert.match(r.out[1], REFUSED_DECIMALS);
  });
}

before = posts.length;
const dPinned = await session(hosted({ AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${ONE_WORD_36}=36` }), [transferToken(ONE_WORD_36)]);
const dPinnedPosts = posts.slice(before);
await check('control: the same token pinned at 36 by the operator is scaled by the pin', () => {
  assert.equal(dPinnedPosts.length, 1, dPinned.out[0].slice(0, 300));
  assert.equal(amountWord(dPinnedPosts[0]), 10n ** 36n);
});

/* S. data beside a Solana default chain */

console.log('\nS. `data` is refused on a Solana chain that comes from AGENTWALLET_CHAIN_ID\n');

const DATA_ON_SOLANA = /data is EVM calldata/;
const solCall = (name, args) => ({ name, arguments: { wallet_id: 1, to: SOL_TO, value: '5000', ...args } });

before = posts.length;
const sControl = await session(hosted({ AGENTWALLET_CHAIN_ID: '900' }), [solCall('send_transaction', {})]);
const sControlPosts = posts.slice(before);
await check('control: a plain SOL transfer with no chain_id goes out on the default chain 900', () => {
  assert.equal(sControlPosts.length, 1, sControl.out[0].slice(0, 300));
  assert.equal(sControlPosts[0].body.chain_id, 900);
  assert.ok(!sControlPosts[0].body.data, 'a Solana send carried a data field');
});

before = posts.length;
const sHosted = await session(hosted({ AGENTWALLET_CHAIN_ID: '900' }), [
  solCall('send_transaction', { data: '0xdeadbeef' }),
  solCall('sign_transaction', { data: '0xdeadbeef' }),
  solCall('send_transaction', { data: '0xdeadbeef', chain_id: 0 }),
]);
const sHostedPosts = posts.slice(before);
await check('hosted: send_transaction and sign_transaction refuse data when chain_id is left out or 0 and the default chain is Solana', () => {
  assert.equal(sHostedPosts.length, 0, `forwarded to the custodian: ${JSON.stringify(sHostedPosts.map((p) => p.body)).slice(0, 300)}`);
  for (const t of sHosted.out) assert.match(t, DATA_ON_SOLANA);
});

for (const id of ['901', '902']) {
  before = posts.length;
  const r = await session(hosted({ AGENTWALLET_CHAIN_ID: id }), [solCall('send_transaction', { data: '0xdeadbeef' })]);
  const sent = posts.slice(before);
  await check(`hosted: the same refusal with AGENTWALLET_CHAIN_ID=${id}`, () => {
    assert.equal(sent.length, 0);
    assert.match(r.out[0], DATA_ON_SOLANA);
  });
}

before = posts.length;
const sEvmDefault = await session(hosted(), [{ name: 'send_transaction', arguments: { wallet_id: 1, to: PAYEE, value: '0', data: '0xdeadbeef' } }]);
const sEvmPosts = posts.slice(before);
await check('control: with an EVM default chain, calldata and no chain_id still goes out with its data', () => {
  assert.equal(sEvmPosts.length, 1, sEvmDefault.out[0].slice(0, 300));
  assert.equal(sEvmPosts[0].body.data, '0xdeadbeef');
  assert.equal(sEvmPosts[0].body.chain_id, CHAIN);
});

// under a policy the zero-value call used to reserve nothing and skip recipients.allow
const sPolicyEnv = withPolicy('s-policy', { version: 1, budget: { daily: '10' }, recipients: { allow: [SOL_ALLOWED] }, unknown_calls: 'allow', unpriced_spends: 'allow' }, hosted({ AGENTWALLET_CHAIN_ID: '900' }));
before = posts.length;
const sPolicy = await session(sPolicyEnv, [
  { name: 'send_transaction', arguments: { wallet_id: 1, to: SOL_TO, value: '0' } },
  { name: 'send_transaction', arguments: { wallet_id: 1, to: SOL_TO, value: '0', data: '0xdeadbeef' } },
]);
const sPolicyPosts = posts.slice(before);
await check('policy: a zero-value send with data to a recipient outside recipients.allow is refused like the same send without data', () => {
  assert.equal(sPolicyPosts.length, 0, `forwarded to the custodian: ${JSON.stringify(sPolicyPosts.map((p) => p.body)).slice(0, 300)}`);
  assert.match(sPolicy.out[0], /recipients\.allow/);
  assert.match(sPolicy.out[1], DATA_ON_SOLANA);
});

// local Solana mode: the refusal comes before the node is asked for anything that builds a transfer
const solMethods = [];
const solNode = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    let m; try { m = JSON.parse(raw); } catch { m = {}; }
    for (const one of Array.isArray(m) ? m : [m]) solMethods.push(one.method);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id ?? 1, error: { code: -32601, message: 'mock: not served' } }));
  });
});
await new Promise((r) => solNode.listen(0, '127.0.0.1', r));
const solLocal = cleanEnv({
  AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(Keypair.generate().secretKey)),
  AGENTWALLET_SOLANA_RPC: `http://127.0.0.1:${solNode.address().port}/`,
  AGENTWALLET_CHAIN_ID: '900',
});
const sLocal = await session(solLocal, [solCall('send_transaction', { data: '0xdeadbeef' })]);
await check('local Solana mode: data with no chain_id is refused and the node is never asked to build or send a transfer', () => {
  assert.match(sLocal.out[0], DATA_ON_SOLANA);
  assert.deepEqual(solMethods.filter((x) => x === 'getLatestBlockhash' || x === 'sendTransaction'), []);
});
solNode.closeAllConnections?.();
solNode.close();

/* L. the RPC URL's path and query, each on its own */

console.log('\nL. The path and the query of a configured RPC URL are scrubbed from error text separately\n');

const echo = { mode: 'path' };
const leakNode = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    const u = new URL(req.url, 'http://127.0.0.1');
    res.statusCode = 404;
    res.setHeader('content-type', 'text/plain');
    res.end(echo.mode === 'path' ? `The requested URL ${u.pathname} was not found on this server.` : `No such plan for ${u.search} here, and no such key for ${u.search.slice(1)} either.`);
  });
});
await new Promise((r) => leakNode.listen(0, '127.0.0.1', r));
const leakEnv = cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${leakNode.address().port}/v3/APIKEY_LEAK_123?token=QUERYKEY_LEAK_456` });
const tokenInfo = { name: 'get_token_info', arguments: { token: ONE_WORD_6, chain_id: CHAIN } };
const balance = { name: 'get_balance', arguments: { wallet_id: 1, chain_id: CHAIN } };
echo.mode = 'path';
const lPath = await session(leakEnv, [tokenInfo, balance]);
await check('a node that echoes only the path does not put the key in the path into a tool result', () => {
  for (const t of lPath.out) assert.doesNotMatch(t, /APIKEY_LEAK_123/, t.slice(0, 400));
});
echo.mode = 'query';
const lQuery = await session(leakEnv, [tokenInfo, balance]);
await check('a node that echoes only the query does not put the key in the query into a tool result', () => {
  for (const t of lQuery.out) assert.doesNotMatch(t, /QUERYKEY_LEAK_456/, t.slice(0, 400));
});
leakNode.closeAllConnections?.();
leakNode.close();

/* K. the keyfile warning, on the Solana keyfile too */

console.log('\nK. A Solana keyfile other users can read prints a warning\n');

if (process.platform === 'win32') {
  console.log('  SKIP  file modes are not POSIX on this platform');
} else {
  const keyfile = join(dir, 'solana-key.json');
  writeFileSync(keyfile, JSON.stringify(Array.from(Keypair.generate().secretKey)));
  chmodSync(keyfile, 0o644);
  const open = await session(cleanEnv({ AGENTWALLET_SOLANA_KEYFILE: keyfile }), [{ name: 'wallet_mode', arguments: {} }, { name: 'list_wallets', arguments: {} }]);
  await check('mode 644 prints the warning', () => {
    assert.match(open.stderr, /AGENTWALLET_SOLANA_KEYFILE .* is readable by other users \(mode 644\); chmod 600 it\./, open.stderr.slice(-400));
  });
  chmodSync(keyfile, 0o600);
  const closed = await session(cleanEnv({ AGENTWALLET_SOLANA_KEYFILE: keyfile }), [{ name: 'wallet_mode', arguments: {} }, { name: 'list_wallets', arguments: {} }]);
  await check('control: mode 600 prints none', () => {
    assert.doesNotMatch(closed.stderr, /readable by other users/);
  });
}

api.closeAllConnections?.();
api.close();

/* N. nonce order follows the order the cap judged, driven in this process. The local-mode variables are restored afterwards. */

console.log('\nN. Local sends on one chain run one at a time, so an increase judged first is mined first\n');

const LOCAL_VARS = ['AGENTWALLET_PRIVATE_KEY', 'AGENTWALLET_MAX_TX_TOKEN', `AGENTWALLET_RPC_${CHAIN}`, 'AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', 'AGENTWALLET_POLICY', 'AGENTWALLET_MAX_FEE_NATIVE'];
const savedEnv = LOCAL_VARS.map((k) => [k, process.env[k]]);
const SPENDER = '0x000000000000000000000000000000000000dEaD';
const CAP = 1000000n; // AGENTWALLET_MAX_TX_TOKEN=1 at 6 decimals
const ABI = parseAbi(['function approve(address spender, uint256 amount)', 'function increaseAllowance(address spender, uint256 added)']);
const enc = (functionName, args) => encodeFunctionData({ abi: ABI, functionName, args });
const broadcasts = [];
let estimateDelayMs = 0;
const capNode = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x0' });
    if (rpc.method === 'eth_estimateGas') return setTimeout(() => reply({ result: '0x186a0' }), estimateDelayMs);
    if (rpc.method === 'eth_maxPriorityFeePerGas' || rpc.method === 'eth_gasPrice') return reply({ result: '0x3b9aca00' });
    if (rpc.method === 'eth_getBlockByNumber') return reply({ result: { number: '0x1', baseFeePerGas: '0x3b9aca00', gasLimit: '0x1c9c380', timestamp: '0x1', transactions: [] } });
    if (rpc.method === 'eth_feeHistory') return reply({ result: { oldestBlock: '0x1', baseFeePerGas: ['0x3b9aca00', '0x3b9aca00'], gasUsedRatio: [0.5], reward: [['0x3b9aca00']] } });
    if (rpc.method === 'eth_sendRawTransaction') { broadcasts.push(rpc.params[0]); return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return reply({ result: '0x' + word(6) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: '0x' + word(0) }); // the node shows no allowance yet: nothing is mined in this test
      return reply({ result: '0x' });
    }
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => capNode.listen(0, '127.0.0.1', r));
try {
  process.env.AGENTWALLET_PRIVATE_KEY = KEY;
  process.env.AGENTWALLET_MAX_TX_TOKEN = '1';
  process.env[`AGENTWALLET_RPC_${CHAIN}`] = `http://127.0.0.1:${capNode.address().port}/`;
  delete process.env.AGENTWALLET_POLICY;
  delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
  delete process.env.AGENTWALLET_MAX_FEE_NATIVE;
  const { localSend } = await import('../build/local-wallet.js');
  const GOOD = { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' };
  const outcome = async (p) => { try { const r = await p; return { sent: true, message: JSON.stringify(r) }; } catch (e) { return { sent: false, message: String(e.message) }; } };
  /** The allowance the broadcast transactions leave when mined in nonce order. */
  const allowanceLeft = (raws) => {
    let allowance = 0n;
    const txs = raws.map((r) => parseTransaction(r)).sort((a, b) => a.nonce - b.nonce);
    for (const tx of txs) {
      const amount = BigInt('0x' + tx.data.slice(10 + 64, 10 + 128));
      if (tx.data.startsWith('0x095ea7b3')) allowance = amount; else allowance += amount;
    }
    return { allowance, order: txs.map((tx) => (tx.data.startsWith('0x095ea7b3') ? 'approve' : 'increase')) };
  };

  await check('an increase waiting on its gas estimate and an approve sent behind it with its own gas figures leave no more than the cap', async () => {
    const token = '0x000000000000000000000000000000000000e101';
    broadcasts.length = 0;
    estimateDelayMs = 400;
    const first = outcome(localSend(CHAIN, token, 0n, enc('increaseAllowance', [SPENDER, CAP]))); // estimates gas: slow
    await new Promise((r) => setTimeout(r, 120));
    const second = outcome(localSend(CHAIN, token, 0n, enc('approve', [SPENDER, CAP]), GOOD)); // its own gas figures: nothing to wait for
    const [a, b] = await Promise.all([first, second]);
    estimateDelayMs = 0;
    assert.equal(a.sent, true, a.message);
    assert.equal(b.sent, true, b.message);
    const left = allowanceLeft(broadcasts);
    assert.deepEqual(left.order, ['increase', 'approve'], 'the approve took the lower nonce');
    assert.ok(left.allowance <= CAP, `mined in nonce order the two leave an allowance of ${left.allowance}, above the cap of ${CAP}`);
  });
  await check('control: two sends one after the other still go out, in the order they were made', async () => {
    const token = '0x000000000000000000000000000000000000e102';
    broadcasts.length = 0;
    assert.equal((await outcome(localSend(CHAIN, token, 0n, enc('approve', [SPENDER, 1n]), GOOD))).sent, true);
    assert.equal((await outcome(localSend(CHAIN, token, 0n, enc('approve', [SPENDER, 2n]), GOOD))).sent, true);
    const nonces = broadcasts.map((r) => parseTransaction(r).nonce);
    assert.equal(nonces[1], nonces[0] + 1);
  });
  await check('control: a send that is refused does not hold up the next one', async () => {
    const token = '0x000000000000000000000000000000000000e103';
    const refused = await outcome(localSend(CHAIN, token, 0n, enc('approve', [SPENDER, CAP + 1n]), GOOD));
    assert.equal(refused.sent, false);
    assert.match(refused.message, /AGENTWALLET_MAX_TX_TOKEN/);
    assert.equal((await outcome(localSend(CHAIN, token, 0n, enc('approve', [SPENDER, CAP]), GOOD))).sent, true);
  });
} finally {
  for (const [k, v] of savedEnv) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  capNode.closeAllConnections?.();
  capNode.close();
}

console.log(`\naudit-11426: ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
