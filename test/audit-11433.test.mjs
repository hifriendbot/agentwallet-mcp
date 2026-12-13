/**
 * 1.14.33 regression tests. Each section has a control that held before
 * 1.14.33 and a check that 1.14.32 does not pass.
 *
 * W. An on/off setting written any way but "0" or "1" stops the server; space
 *    around the value is ignored and blank is the default. wallet_mode
 *    reports what the setting does.
 * S. Calldata sent to the wallet's own address is refused in local mode, by
 *    send_transaction and by simulate_transaction, with both caps set (the
 *    README quick start plus the token cap). A send to the wallet with no
 *    calldata and the same calldata sent to another contract go out as
 *    before.
 * L. The same rule read from build/local-wallet.js: refused with either cap,
 *    under a policy, and by default; let through only with no cap, no policy
 *    and unlimited approvals allowed.
 *
 * W and S drive build/index.js in child processes that carry none of this
 * process's AGENTWALLET_* variables. L imports build/local-wallet.js into
 * this process and sets local-mode variables: keep it last.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway and what it signs goes
 * to the loopback mock only.
 *
 * Run: node test/audit-11433.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseTransaction } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { fileURLToPath } from 'node:url';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const CHAIN = 8453;
const KEY = '0x' + '1'.repeat(64); // throwaway
const WALLET = privateKeyToAccount(KEY).address;
const THIEF = '0x000000000000000000000000000000000000dEaD';
const TOKEN = '0x00000000000000000000000000000000000000f1'; // outside the registry; the mock answers 6 decimals
const ROUTER = '0x00000000000000000000000000000000000000f2'; // declines decimals(): an ordinary contract
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

/** An environment for a child that carries none of this process's AGENTWALLET_* variables. */
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, ...extra };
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

/* A loopback node. The wallet and the router decline decimals(); the token answers 6. */
const hex64 = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const chain = { nonce: 0, broadcasts: [] };
const node = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x' + chain.nonce.toString(16) });
    if (rpc.method === 'eth_estimateGas') return reply({ result: '0x186a0' });
    if (rpc.method === 'eth_getBalance') return reply({ result: '0x' + (10n ** 19n).toString(16) }); // 10 of the chain's coin
    if (rpc.method === 'eth_maxPriorityFeePerGas') return reply({ result: '0x3b9aca00' });
    if (rpc.method === 'eth_gasPrice') return reply({ result: '0x3b9aca00' });
    if (rpc.method === 'eth_getBlockByNumber') return reply({ result: { number: '0x1', baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] } });
    if (rpc.method === 'eth_sendRawTransaction') { chain.broadcasts.push(parseTransaction(rpc.params[0])); chain.nonce++; return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const to = String(rpc.params?.[0]?.to || '').toLowerCase();
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return to === TOKEN.toLowerCase() ? reply({ result: hex64(6) }) : reply({ error: { code: 3, message: 'execution reverted', data: '0x' } });
      return reply({ result: '0x' });
    }
    reply({ error: { code: -32601, message: `mock: ${rpc.method} not served` } });
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const RPC = `http://127.0.0.1:${node.address().port}/`;

/* The call the wallet is asked to make: an ERC-7821 execute batch that moves
   100 tokens (the cap is 10) and 1 of the chain's coin (the cap is 0.01). */
const ERC20 = parseAbi(['function transfer(address,uint256) returns (bool)']);
const EXEC = parseAbi(['function execute(bytes32 mode, bytes executionData)']);
const batch = encodeAbiParameters(
  [{ type: 'tuple[]', components: [{ type: 'address' }, { type: 'uint256' }, { type: 'bytes' }] }],
  [[
    [TOKEN, 0n, encodeFunctionData({ abi: ERC20, functionName: 'transfer', args: [THIEF, 100_000_000n] })],
    [THIEF, 10n ** 18n, '0x'],
  ]],
);
const SELF_CALL = encodeFunctionData({ abi: EXEC, functionName: 'execute', args: ['0x01' + '00'.repeat(31), batch] });
const FEES = { gas_limit: '100000', max_fee: '1000000000', priority_fee: '1000000000' };

/* W. on/off settings */

console.log('\nW. An on/off setting is "0" or "1", or the server does not start\n');

const localBase = () => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: RPC });
const SWITCHES = ['AGENTWALLET_APPROVALS', 'AGENTWALLET_TOKEN_RISK', 'AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', 'AGENTWALLET_ALLOW_UNLIMITED_APPROVAL', 'AGENTWALLET_PERMIT2_AUTO_APPROVE'];

for (const name of SWITCHES) {
  for (const value of ['false', 'true']) {
    await check(`${name}=${value} stops the server and the error names the setting`, async () => {
      const r = await boot({ ...localBase(), [name]: value });
      assert.equal(r.started, false, `the server started with ${name}=${value}`);
      assert.match(r.stderr, new RegExp(`${name} must be 0 \\(off\\) or 1 \\(on\\), got "${value}"`));
    });
  }
}
for (const value of ['no', 'off', 'yes', 'on', '2', '00']) {
  await check(`AGENTWALLET_TOKEN_RISK=${value} stops the server`, async () => {
    const r = await boot({ ...localBase(), AGENTWALLET_TOKEN_RISK: value });
    assert.equal(r.started, false);
    assert.match(r.stderr, /AGENTWALLET_TOKEN_RISK must be 0 \(off\) or 1 \(on\)/);
  });
}
await check('control: 0 and 1 start the server, and wallet_mode reports each setting as written', async () => {
  const off = await session({ ...localBase(), AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '0', AGENTWALLET_PERMIT2_AUTO_APPROVE: '0', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '0' }, [{ name: 'wallet_mode', arguments: {} }]);
  const a = json(off.out[0]);
  assert.ok(a, off.out[0] + off.stderr.slice(-300));
  assert.equal(a.token_risk_lookup, false);
  assert.equal(a.allow_unknown_token_calls, false);
  assert.equal(a.permit2_auto_approve, false);
  assert.match(String(a.unlimited_approvals), /^refused by default/);
  const on = await session({ ...localBase(), AGENTWALLET_TOKEN_RISK: '1', AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1', AGENTWALLET_PERMIT2_AUTO_APPROVE: '1', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }, [{ name: 'wallet_mode', arguments: {} }]);
  const b = json(on.out[0]);
  assert.ok(b, on.out[0] + on.stderr.slice(-300));
  assert.equal(b.token_risk_lookup, true);
  assert.equal(b.allow_unknown_token_calls, true);
  assert.equal(b.permit2_auto_approve, true);
  assert.match(String(b.unlimited_approvals), /^allowed by the operator/);
});
await check('space around the value is ignored: " 0 " turns the lookup off and " 1 " turns a switch on', async () => {
  const r = await session({ ...localBase(), AGENTWALLET_TOKEN_RISK: ' 0 ', AGENTWALLET_PERMIT2_AUTO_APPROVE: ' 1 ' }, [{ name: 'wallet_mode', arguments: {} }]);
  const a = json(r.out[0]);
  assert.ok(a, r.out[0] + r.stderr.slice(-300));
  assert.equal(a.token_risk_lookup, false, 'the lookup stayed on although the operator wrote 0');
  assert.equal(a.permit2_auto_approve, true, 'the switch stayed off although the operator wrote 1');
});
await check('control: blank and unset are the defaults', async () => {
  const r = await session({ ...localBase(), AGENTWALLET_TOKEN_RISK: '', AGENTWALLET_PERMIT2_AUTO_APPROVE: '' }, [{ name: 'wallet_mode', arguments: {} }]);
  const a = json(r.out[0]);
  assert.ok(a, r.out[0] + r.stderr.slice(-300));
  assert.equal(a.token_risk_lookup, true);
  assert.equal(a.permit2_auto_approve, false);
  assert.equal(a.allow_unknown_token_calls, false);
});
await check('hosted mode: AGENTWALLET_APPROVALS=false stops the server, 0 reports approvals off', async () => {
  const hosted = cleanEnv({ AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' });
  const bad = await boot({ ...hosted, AGENTWALLET_APPROVALS: 'false' });
  assert.equal(bad.started, false, 'the server started with AGENTWALLET_APPROVALS=false');
  assert.match(bad.stderr, /AGENTWALLET_APPROVALS must be 0 \(off\) or 1 \(on\), got "false"/);
  const r = await session({ ...hosted, AGENTWALLET_APPROVALS: '0' }, [{ name: 'wallet_mode', arguments: {} }]);
  const a = json(r.out[0]);
  assert.ok(a, r.out[0] + r.stderr.slice(-300));
  assert.equal(a.client_guards.approvals, false);
});

/* S. calldata sent to the wallet's own address, through the server */

console.log('\nS. Calldata sent to the wallet\'s own address is refused\n');

const capped = () => ({ ...localBase(), AGENTWALLET_MAX_TX_NATIVE: '0.01', AGENTWALLET_MAX_TX_TOKEN: '10' });

await check('control: the direct moves are refused by the caps (100 tokens against 10, 1 coin against 0.01)', async () => {
  const before = chain.broadcasts.length;
  const r = await session(capped(), [
    { name: 'send_transaction', arguments: { wallet_id: 0, to: TOKEN, chain_id: CHAIN, value: '0', data: encodeFunctionData({ abi: ERC20, functionName: 'transfer', args: [THIEF, 100_000_000n] }), ...FEES } },
    { name: 'send_transaction', arguments: { wallet_id: 0, to: THIEF, chain_id: CHAIN, value: String(10n ** 18n), ...FEES } },
  ]);
  assert.match(r.out[0], /AGENTWALLET_MAX_TX_TOKEN/);
  assert.match(r.out[1], /AGENTWALLET_MAX_TX_NATIVE/);
  assert.equal(chain.broadcasts.length, before);
});
await check('send_transaction refuses the same moves wrapped in a call to the wallet itself', async () => {
  const before = chain.broadcasts.length;
  const r = await session(capped(), [{ name: 'send_transaction', arguments: { wallet_id: 0, to: WALLET, chain_id: CHAIN, value: '0', data: SELF_CALL, ...FEES } }]);
  assert.equal(chain.broadcasts.length, before, 'a call to the wallet itself was signed and broadcast past both caps: ' + r.out[0].slice(0, 200));
  assert.match(r.out[0], /calldata sent to the wallet's own address/);
  assert.match(r.out[0], /Nothing was signed/);
});
await check('simulate_transaction reports the refusal instead of every guard "ok"', async () => {
  const r = await session(capped(), [{ name: 'simulate_transaction', arguments: { wallet_id: 0, to: WALLET, chain_id: CHAIN, value: '0', data: SELF_CALL } }]);
  const a = json(r.out[0]);
  assert.ok(a, r.out[0] + r.stderr.slice(-300));
  assert.equal(a.ok, false, 'the preview said ok for a call the caps cannot read');
  assert.equal(a.stage, 'self_call');
  assert.match(String(a.refusal), /wallet's own address/);
});
await check('the wallet\'s address in another letter case is the same address', async () => {
  const before = chain.broadcasts.length;
  const r = await session(capped(), [{ name: 'send_transaction', arguments: { wallet_id: 0, to: WALLET.toLowerCase(), chain_id: CHAIN, value: '0', data: SELF_CALL, ...FEES } }]);
  assert.equal(chain.broadcasts.length, before);
  assert.match(r.out[0], /calldata sent to the wallet's own address/);
});
await check('with only the native cap set (the README quick start) the call is refused too', async () => {
  const before = chain.broadcasts.length;
  const r = await session({ ...localBase(), AGENTWALLET_MAX_TX_NATIVE: '0.05' }, [{ name: 'send_transaction', arguments: { wallet_id: 0, to: WALLET, chain_id: CHAIN, value: '0', data: SELF_CALL, ...FEES } }]);
  assert.equal(chain.broadcasts.length, before, r.out[0].slice(0, 200));
  assert.match(r.out[0], /calldata sent to the wallet's own address/);
});
await check('control: a send to the wallet itself with no calldata still goes out', async () => {
  const before = chain.broadcasts.length;
  const r = await session(capped(), [{ name: 'send_transaction', arguments: { wallet_id: 0, to: WALLET, chain_id: CHAIN, value: '0', ...FEES } }]);
  assert.equal(chain.broadcasts.length, before + 1, r.out[0].slice(0, 300));
});
await check('control: the same calldata sent to another contract passes as before', async () => {
  const before = chain.broadcasts.length;
  const r = await session(capped(), [{ name: 'send_transaction', arguments: { wallet_id: 0, to: ROUTER, chain_id: CHAIN, value: '0', data: SELF_CALL, ...FEES } }]);
  assert.equal(chain.broadcasts.length, before + 1, r.out[0].slice(0, 300));
});

/* L. the rule itself. Sets local-mode variables in this process: keep last. */

console.log('\nL. Where the rule applies\n');

for (const k of Object.keys(process.env)) if (k.startsWith('AGENTWALLET_')) delete process.env[k];
process.env.AGENTWALLET_PRIVATE_KEY = KEY;
process.env[`AGENTWALLET_RPC_${CHAIN}`] = RPC;
const { selfCallRefusal, localSend, localSimulate, envSwitch } = await import('../build/local-wallet.js');
const setEnv = (vars) => {
  for (const k of ['AGENTWALLET_MAX_TX_NATIVE', 'AGENTWALLET_MAX_TX_TOKEN', 'AGENTWALLET_POLICY', 'AGENTWALLET_ALLOW_UNLIMITED_APPROVAL']) delete process.env[k];
  Object.assign(process.env, vars);
};

await check('refused with the token cap alone, the native cap alone, a policy alone, and with nothing set', async () => {
  for (const vars of [{ AGENTWALLET_MAX_TX_TOKEN: '10' }, { AGENTWALLET_MAX_TX_NATIVE: '0.01' }, { AGENTWALLET_POLICY: 'policy.json' }, {}]) {
    setEnv(vars);
    assert.match(String(selfCallRefusal(WALLET, SELF_CALL)), /wallet's own address/, JSON.stringify(vars));
  }
});
await check('a cap or a policy keeps it refused when unlimited approvals are allowed', async () => {
  for (const vars of [{ AGENTWALLET_MAX_TX_TOKEN: '10' }, { AGENTWALLET_MAX_TX_NATIVE: '0.01' }, { AGENTWALLET_POLICY: 'policy.json' }]) {
    setEnv({ ...vars, AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
    assert.match(String(selfCallRefusal(WALLET, SELF_CALL)), /wallet's own address/, JSON.stringify(vars));
  }
});
await check('control: no cap, no policy and unlimited approvals allowed leaves no guard, and the call passes as before', async () => {
  setEnv({ AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
  assert.equal(selfCallRefusal(WALLET, SELF_CALL), null);
  const before = chain.broadcasts.length;
  await localSend(CHAIN, WALLET, 0n, SELF_CALL, { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' });
  assert.equal(chain.broadcasts.length, before + 1);
});
await check('control: no calldata, "0x", and another address are not self-calls', async () => {
  setEnv({ AGENTWALLET_MAX_TX_TOKEN: '10' });
  assert.equal(selfCallRefusal(WALLET, undefined), null);
  assert.equal(selfCallRefusal(WALLET, '0x'), null);
  assert.equal(selfCallRefusal(ROUTER, SELF_CALL), null);
});
await check('localSend and localSimulate refuse by default, with nothing set', async () => {
  setEnv({});
  const before = chain.broadcasts.length;
  await assert.rejects(localSend(CHAIN, WALLET, 0n, SELF_CALL, { gas: '100000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' }), /wallet's own address/);
  assert.equal(chain.broadcasts.length, before);
  const sim = await localSimulate(CHAIN, WALLET, 0n, SELF_CALL);
  assert.equal(sim.ok, false);
  assert.equal(sim.stage, 'self_call');
});
await check('envSwitch: a spelling that is neither 0 nor 1 leaves the setting at its default', async () => {
  process.env.AGENTWALLET_TOKEN_RISK = 'false';
  assert.equal(envSwitch('AGENTWALLET_TOKEN_RISK', true), true);
  process.env.AGENTWALLET_TOKEN_RISK = ' 0';
  assert.equal(envSwitch('AGENTWALLET_TOKEN_RISK', true), false);
  process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS = 'true';
  assert.equal(envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false), false);
  process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS = '1 ';
  assert.equal(envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false), true);
  delete process.env.AGENTWALLET_TOKEN_RISK;
  delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS;
});

node.closeAllConnections?.();
node.close();

/* SUMMARY */

console.log(`\n${passed} passed, ${failed} failed`);
// The exit code is set and the process left to end on its own: on Windows an
// immediate process.exit() here aborts inside libuv while the mock node and
// the in-process client are still closing, and the abort replaces the code.
process.exitCode = failed ? 1 : 0;
