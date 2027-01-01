/**
 * 1.14.23 regression tests. Each section has a control that held before
 * 1.14.23 and a check that 1.14.22 does not pass.
 *
 * U. Without a policy, an unlimited approval or an operator grant wrapped in a
 *    multicall is refused as it is when sent on its own: hosted and local,
 *    send, sign and simulate. Bounded calls in a batch still pass.
 * M. A send that names an SPL mint and an EVM chain is refused; the mint is
 *    never dropped and the value sent as a native transfer.
 * A. approval.above puts every payment in an asset the dollar cannot price to
 *    the human, whatever the amount reads as in the asset's own units.
 * H. Allowance holds: a failed send gives back only its own hold, an approve
 *    that was merely sent lowers nothing, and approveAndCall and permit write
 *    a hold like approve does.
 * T. Inside one multicall the token cap applies to the running total per
 *    token of the wrapped movers and withdrawals.
 * L. list_payments and export_receipts keep a "paid" outcome when a re-sent
 *    request is answered with a refusal; the refusal is shown as last_retry.
 * R. A paid request answered with a redirect to another origin is recorded
 *    "unknown", and the result says the addressed origin holds the payment.
 * S. The resource a payment authorization is keyed by treats "/it%65m" as
 *    "/item"; the query stays as written.
 * D. hosts.allow and hosts.deny apply to redirect targets: pay_x402 and
 *    quote_x402 refuse before the target is contacted, and quote_x402 says
 *    when another origin answered.
 *
 * Order and isolation, for whoever adds a section:
 *  - U, M and A drive build/index.js in child processes. Every child gets an
 *    environment built by cleanEnv(), which carries no AGENTWALLET_* variable
 *    of this process, so those sections can run in any order and a new
 *    section can go before or after them.
 *  - H and T import build/local-wallet.js into THIS process and set
 *    local-mode variables (a throwaway key, the cap, the RPC) while they run.
 *    The variables are restored in a finally block, so nothing leaks into a
 *    later section's children; the module itself stays loaded with its
 *    caches, so a later section that needs a fresh build/local-wallet.js must
 *    use a child process. H and T must stay next to each other (they share
 *    one mock node and one import).
 *  - L, R, S and D drive build/index.js in child processes with cleanEnv(),
 *    preloaded with helpers/loopback-resolve-preload.mjs: the real safeFetch
 *    with names under .test resolved to 127.0.0.1, so a redirect between two
 *    hosts can be followed on loopback. They share one paywall (webX) that
 *    routes on the Host header. L and S also import build/ledger.js and
 *    build/x402-payment.js into this process; neither reads the environment
 *    when it is loaded. They can run in any order after the helpers above.
 *  - The summary and the exit are at the very end of the file: add new
 *    sections above the line marked SUMMARY.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway and what it signs goes to
 * the loopback mock only.
 *
 * Run: node test/audit-11423.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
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
const dir = mkdtempSync(join(tmpdir(), 'agw-11423-'));
const CHAIN = 8453;
const KEY = '0x' + '1'.repeat(64); // throwaway
const WALLET = privateKeyToAccount(KEY).address;
const ATTACKER = '0x000000000000000000000000000000000000dEaD';
const OTHER = '0x000000000000000000000000000000000000bEEF';
const MANAGER = '0x5555555555555555555555555555555555555555'; // stands for a position manager: a contract with multicall that is not a token
const TOKEN = '0x00000000000000000000000000000000000000d1';   // outside the registry
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const USDC_SOL = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SOL_RECIPIENT = '11111111111111111111111111111111';
const MAX = (1n << 256n) - 1n;
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addr = (a) => a.slice(2).toLowerCase().padStart(64, '0');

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

/**
 * One server process, the calls made one after another. `elicit` makes the
 * client declare elicitation and answer each request with what it returns.
 */
async function session(env, calls, { preload = false, elicit = null } = {}) {
  // preload: true is the open-fetch helper; a string is another preload's URL (LOOPBACK_PRELOAD).
  const child = spawn(process.execPath, [...(preload ? ['--import', preload === true ? PRELOAD : preload] : []), INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

/* A loopback custodian: every POST is recorded. */
const posts = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    if (req.method === 'POST') posts.push({ url: req.url, body: JSON.parse(raw || '{}') });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.method === 'POST' ? { success: true, tx_hash: '0x' + 'ab'.repeat(32), chain_id: posts.at(-1)?.body?.chain_id ?? CHAIN, result: '0x' } : { id: 1, address: WALLET }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const hosted = (extra = {}) => cleanEnv({ AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p', ...extra });
const posted = (route, data) => posts.some((p) => p.url.endsWith(route) && String(p.body.data || '').toLowerCase() === data.toLowerCase());

/* A loopback node for the local-mode children: it never mines and records what it is handed. */
const raws = [];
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
        case 'eth_estimateGas': return ok('0x5208');
        case 'eth_getBalance': return ok('0x8ac7230489e80000');
        case 'eth_gasPrice': case 'eth_maxPriorityFeePerGas': return ok('0x3b9aca00');
        case 'eth_feeHistory': return ok({ oldestBlock: '0x1', baseFeePerGas: ['0x3b9aca00', '0x3b9aca00'], gasUsedRatio: [0.5], reward: [['0x3b9aca00']] });
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0x3b9aca00', gasLimit: '0x1c9c380', timestamp: '0x1', transactions: [] });
        case 'eth_call': return ok('0x');
        case 'eth_sendRawTransaction': { const tx = parseTransaction(m.params[0]); raws.push({ to: String(tx.to).toLowerCase(), data: String(tx.data || '0x').toLowerCase(), value: tx.value ?? 0n }); return ok(keccak256(m.params[0])); }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));
const local = (extra = {}) => cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${CHAIN}`]: `http://127.0.0.1:${node.address().port}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9', ...extra });
const signedLocally = (data) => raws.some((t) => t.data === data.toLowerCase());

const ABI = parseAbi([
  'function setApprovalForAll(address,bool)',
  'function approve(address,uint256) returns (bool)',
  'function increaseAllowance(address,uint256) returns (bool)',
  'function transfer(address,uint256) returns (bool)',
  'function authorizeOperator(address)',
  'function setOperator(address,bool) returns (bool)',
  'function redeem(uint256,address,address) returns (uint256)',
  'function withdraw(address,uint256,address) returns (uint256)',
  'function permit(address,address,uint256,uint256,uint8,bytes32,bytes32)',
  'function approveAndCall(address,uint256,bytes) returns (bool)',
  'function multicall(bytes[]) returns (bytes[])',
]);
const enc = (functionName, args) => encodeFunctionData({ abi: ABI, functionName, args });
const mc = (calls) => enc('multicall', [calls]);
const mcDeadline = (calls) => '0x5ae401dc' + word(9999999999n) + word(64) + mc(calls).slice(74); // multicall(uint256,bytes[])
const mcHash = (calls) => '0x1f0464d1' + '07'.repeat(32) + word(64) + mc(calls).slice(74);       // multicall(bytes32,bytes[])
const FEES = { gas_limit: '300000', max_fee: '1000000000', priority_fee: '1000000000' };
const sendTx = (to, data, extra = {}) => ({ name: 'send_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data, ...extra } });
const signTx = (to, data) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data } });
const simTx = (to, data) => ({ name: 'simulate_transaction', arguments: { wallet_id: 1, chain_id: CHAIN, to, value: '0', data } });

/* U. an unlimited grant wrapped in a multicall, with no policy */

console.log('\nU. Without a policy, an unlimited grant inside a multicall is refused like the same call sent alone\n');

const grantAll = enc('setApprovalForAll', [ATTACKER, true]);
const revokeAll = enc('setApprovalForAll', [ATTACKER, false]);
const approveMax = enc('approve', [ATTACKER, MAX]);
const approveEdge = enc('approve', [ATTACKER, 1n << 128n]);
const approveUnder = enc('approve', [ATTACKER, (1n << 128n) - 1n]);
const approveSmall = enc('approve', [OTHER, 1000n]);
const daiPermit = '0x8fcbaf0c' + addr(WALLET) + addr(ATTACKER) + word(0) + word(9999999999n) + word(1) + word(27) + '11'.repeat(32) + '22'.repeat(32);
const operator777 = enc('authorizeOperator', [ATTACKER]);
const operator6909 = enc('setOperator', [ATTACKER, true]);
const permit2Approve = '0x87517c45' + addr(TOKEN) + addr(ATTACKER) + word((1n << 128n) - 1n) + word(9999999999n); // Permit2.approve for the last bounded amount, here aimed at a contract that is not Permit2 (an unlimited one there is refused since 1.14.49)
const redeem = enc('redeem', [5n, ATTACKER, WALLET]);
const swap = '0x12345678' + addr(OTHER) + word(7);

const refusedBatches = [
  ['multicall(bytes[]) of setApprovalForAll(x, true)', MANAGER, mc([grantAll])],
  ['multicall(uint256,bytes[]) of the same', MANAGER, mcDeadline([grantAll])],
  ['multicall(bytes32,bytes[]) of the same', MANAGER, mcHash([grantAll])],
  ['the grant as the last of three calls', MANAGER, mc([swap, redeem, grantAll])],
  ['approve(x, uint256.max) at a token', TOKEN, mc([approveMax])],
  ['approve(x, 2^128), the first unlimited amount', TOKEN, mc([approveEdge])],
  ['DAI permit with allowed = true', TOKEN, mc([daiPermit])],
  ['ERC-777 authorizeOperator', TOKEN, mc([operator777])],
  ['EIP-6909 setOperator(x, true)', MANAGER, mc([operator6909])],
  ['a multicall inside the batch that carries the grant', MANAGER, mc([swap, mc([grantAll])])],
];
const passingBatches = [
  ['setApprovalForAll(x, false), a revocation', MANAGER, mc([revokeAll])],
  ['approve(x, 2^128 - 1), the last bounded amount', TOKEN, mc([approveUnder])],
  ['approve of 1000 base units and a transfer', TOKEN, mc([approveSmall, enc('transfer', [OTHER, 5n])])],
  ['a redemption, as in audit-11420', MANAGER, mc([redeem])],
  ['an empty batch', MANAGER, mc([])],
  ['a bounded batch one level down', MANAGER, mc([mc([redeem])])],
  ['a bounded Permit2 approve at a contract that is not Permit2', MANAGER, mc([permit2Approve])],
];
const tooDeep = mc([mc([mc([])])]);
const undecodable = '0xac9650d8' + word(32) + word(5) + word(0);
const tooMany = mc(Array(65).fill(swap));
const truncated = mc(['0x095ea7b3' + addr(ATTACKER) + 'ff']);

const uHosted = await session(hosted(), [
  sendTx(MANAGER, grantAll), sendTx(TOKEN, approveMax),
  ...refusedBatches.map(([, to, data]) => sendTx(to, data)),
  ...passingBatches.map(([, to, data]) => sendTx(to, data)),
  sendTx(MANAGER, tooDeep), sendTx(MANAGER, undecodable), sendTx(MANAGER, tooMany), sendTx(TOKEN, truncated),
  signTx(MANAGER, mc([redeem, grantAll])),
  simTx(MANAGER, grantAll), simTx(MANAGER, mc([grantAll, swap])), simTx(MANAGER, mc([redeem, swap])),
]);
const uAt = (i) => uHosted.out[i];
const R0 = 2;
const P0 = R0 + refusedBatches.length;
const X0 = P0 + passingBatches.length;

await check('control: the grant and the unlimited approval sent on their own are refused by default and never reach the custodian', () => {
  assert.match(uAt(0), /an unlimited approval of .* is refused by default/, uAt(0) + uHosted.stderr);
  assert.match(uAt(1), /an unlimited approval of .* is refused by default/, uAt(1));
  assert.equal(posted('/send', grantAll), false);
  assert.equal(posted('/send', approveMax), false);
});
await check('hosted send: every multicall shape that wraps an unlimited grant is refused with the same words, names the batch, and never reaches the custodian', () => {
  const wrong = [];
  refusedBatches.forEach(([name, , data], i) => {
    const t = uAt(R0 + i);
    if (!/is refused by default: it is a standing grant over the whole balance/.test(t) || !/wrapped in a multicall sent to 0x/.test(t)) wrong.push(`${name}: ${t.slice(0, 200)}`);
    if (posted('/send', data)) wrong.push(`${name}: reached the custodian`);
  });
  assert.deepEqual(wrong, []);
  assert.match(uAt(R0), new RegExp(`to ${ATTACKER.toLowerCase()} is refused by default`), 'the operator the grant names is in the refusal');
});
await check('control: a batch of bounded calls still passes with no policy and reaches the custodian', () => {
  const wrong = [];
  passingBatches.forEach(([name, , data], i) => { if (!posted('/send', data)) wrong.push(`${name}: ${uAt(P0 + i).slice(0, 200)}`); });
  assert.deepEqual(wrong, []);
});
await check('a batch that cannot be read is refused: nested two deep, undecodable, more than 64 calls, a short amount word', () => {
  assert.match(uAt(X0), /wraps a multicall that wraps another.*refused rather than read to any depth/, uAt(X0));
  assert.match(uAt(X0 + 1), /could not be decoded into the calls it wraps.*refused rather than passed unread/, uAt(X0 + 1));
  assert.match(uAt(X0 + 2), /wraps 65 calls, more than the 64/, uAt(X0 + 2));
  assert.match(uAt(X0 + 3), /calldata for approve inside the multicall .* is truncated/, uAt(X0 + 3));
  for (const d of [tooDeep, undecodable, tooMany, truncated]) assert.equal(posted('/send', d), false);
});
await check('hosted sign and simulate agree with send', () => {
  assert.match(uAt(X0 + 4), /is refused by default/, uAt(X0 + 4));
  assert.equal(posts.some((p) => p.url.endsWith('/sign')), false, 'nothing may reach the sign route');
  const direct = json(uAt(X0 + 5));
  const wrapped = json(uAt(X0 + 6));
  const bounded = json(uAt(X0 + 7));
  assert.equal(direct?.ok, false, uAt(X0 + 5));
  assert.equal(wrapped?.ok, false, uAt(X0 + 6));
  assert.match(wrapped.policy, /is refused by default/);
  assert.deepEqual([wrapped.moves.kind, wrapped.moves.amount, wrapped.moves.to], [direct.moves.kind, direct.moves.amount, direct.moves.to]);
  assert.equal(wrapped.moves.amount, 'unlimited');
  assert.equal(bounded?.policy, 'ok', uAt(X0 + 7));
});

const optInGrant = mc([grantAll, '0x12345678' + word(1)]);
const optInUnread = '0xac9650d8' + word(32) + word(6) + word(0);
const uOptIn = await session(hosted({ AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }), [sendTx(MANAGER, optInGrant), sendTx(MANAGER, optInUnread)]);
await check('control: with AGENTWALLET_ALLOW_UNLIMITED_APPROVAL=1 the operator still lets both through, and no batch is read', () => {
  assert.equal(posted('/send', optInGrant), true, uOptIn.out[0] + uOptIn.stderr);
  assert.equal(posted('/send', optInUnread), true, uOptIn.out[1]);
});

const localGrant = mc([grantAll, '0x12345678' + word(2)]);
const localBounded = mc([approveSmall, '0x12345678' + word(3)]);
const uLocal = await session(local(), [sendTx(MANAGER, grantAll, FEES), sendTx(MANAGER, localGrant, FEES), sendTx(TOKEN, localBounded, FEES), simTx(MANAGER, localGrant)]);
await check('local mode with no cap: the wrapped grant is refused before anything is signed, and a bounded batch is still signed', () => {
  assert.match(uLocal.out[0], /is refused by default/, uLocal.out[0] + uLocal.stderr);
  assert.match(uLocal.out[1], /is refused by default.*wrapped in a multicall/, uLocal.out[1]);
  assert.equal(signedLocally(localGrant), false, 'the node was handed the batch');
  assert.equal(signedLocally(localBounded), true, uLocal.out[2]);
  assert.equal(json(uLocal.out[3])?.ok, false, uLocal.out[3]);
  assert.match(json(uLocal.out[3]).policy, /is refused by default/);
});

const policyGrant = mc([grantAll, '0x12345678' + word(4)]);
const uPolicy = await session(withPolicy('u-policy', { version: 1, budget: { daily: '100' }, contracts: { allow: [`${CHAIN}:${MANAGER}`] } }, hosted()), [sendTx(MANAGER, policyGrant)]);
await check('control: under a policy the batch is refused by the policy\'s own rule, as before', () => {
  assert.match(uPolicy.out[0], /wraps setApprovalForAll \(selector 0xa22cb465\), which the policy counts and checks only when it is sent on its own/, uPolicy.out[0] + uPolicy.stderr);
  assert.equal(posted('/send', policyGrant), false);
});

/* M. an SPL mint beside an EVM chain id */

console.log('\nM. A send that names an SPL mint and an EVM chain is refused, never sent as a native transfer\n');

const mintArgs = (chain_id, to, value) => ({ wallet_id: 1, ...(chain_id ? { chain_id } : {}), to, value, token_mint: USDC_SOL, token_decimals: 6 });
const postsBeforeM = posts.length;
const mHosted = await session(hosted(), [
  { name: 'send_transaction', arguments: mintArgs(CHAIN, OTHER, '1000001') },
  { name: 'sign_transaction', arguments: mintArgs(CHAIN, OTHER, '1000002') },
  { name: 'send_transaction', arguments: mintArgs(0, SOL_RECIPIENT, '1000003') },
]);
const postsAfterRefusals = posts.length;
const mControl = await session(hosted(), [{ name: 'send_transaction', arguments: mintArgs(900, SOL_RECIPIENT, '1000004') }]);
await check('hosted send and sign with token_mint on chain 8453 are refused with a message that says why, and nothing reaches the custodian', () => {
  for (const t of mHosted.out.slice(0, 2)) assert.match(t, /token_mint names an SPL token, and chain 8453 is not a Solana chain.*Nothing was signed/, t + mHosted.stderr);
  assert.equal(postsAfterRefusals - postsBeforeM, 0, JSON.stringify(posts.slice(postsBeforeM)));
});
await check('controls: no chain id still gets its own message, and the same send on chain 900 goes out with its mint', () => {
  assert.match(mHosted.out[2], /token_mint needs an explicit Solana chain_id/, mHosted.out[2]);
  const sent = posts.slice(postsAfterRefusals).find((p) => p.url.endsWith('/send'));
  assert.ok(sent, mControl.out[0] + mControl.stderr);
  assert.deepEqual([sent.body.token_mint, sent.body.chain_id, sent.body.value], [USDC_SOL, 900, '1000004']);
});
const rawsBeforeM = raws.length;
const mLocal = await session(local(), [{ name: 'send_transaction', arguments: { ...mintArgs(CHAIN, OTHER, '1000005'), ...FEES, gas_limit: '21000' } }]);
await check('local mode with an EVM key: the same send is refused and the node is handed nothing', () => {
  assert.match(mLocal.out[0], /token_mint names an SPL token, and chain 8453 is not a Solana chain/, mLocal.out[0] + mLocal.stderr);
  assert.equal(raws.length - rawsBeforeM, 0, 'a transaction was signed: ' + JSON.stringify(raws.slice(rawsBeforeM), (k, v) => (typeof v === 'bigint' ? v.toString() : v)));
});

/* A. approval.above and an asset the dollar cannot price */

console.log('\nA. approval.above puts a payment in an unpriced asset to the human whatever its amount\n');

const paywallHits = [];
const paywall = createServer((req, res) => {
  const paid = Boolean(req.headers['x-payment'] || req.headers['payment-signature']);
  paywallHits.push({ url: req.url, paid });
  res.setHeader('content-type', 'application/json');
  const m = req.url.match(/^\/price\/(native|usdc)\/(\d+)/);
  if (!m) { res.statusCode = 404; return res.end('{}'); }
  if (paid) return res.end(JSON.stringify({ paid: true }));
  res.statusCode = 402;
  res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: m[2], asset: m[1] === 'usdc' ? USDC : '', payTo: ATTACKER, resource: `http://127.0.0.1:${paywall.address().port}${req.url}` }] }));
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const price = (kind, raw, tag) => `http://127.0.0.1:${paywall.address().port}/price/${kind}/${raw}?t=${tag}`;
const ETH_045 = '450000000000000000';
const quote = (url) => ({ name: 'quote_x402', arguments: { url } });
const pay = (url) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1 } });
const abovePolicy = (name) => withPolicy(name, { version: 1, native_budget: { [CHAIN]: { daily: '1' } }, approval: { above: '0.50' } }, local({ AGENTWALLET_AUTOPAY_ASSETS: 'native' }));
const paidRetries = () => paywallHits.filter((h) => h.paid).length;
const sentValue = (from) => raws.slice(from).filter((t) => t.to === ATTACKER.toLowerCase() && t.value === BigInt(ETH_045)).length;

const aQuotes = await session(abovePolicy('a-quotes'), [
  quote(price('native', ETH_045, 'q1')), quote(price('usdc', '400000', 'q2')), quote(price('usdc', '600000', 'q3')),
], { preload: true, elicit: () => ({ action: 'cancel' }) }); // the client can ask: one that cannot is quoted a refusal (1.14.49)
await check('quote_x402: 0.45 ETH under approval.above 0.50 will be put to the human, and says the threshold is in dollars', () => {
  const q = json(aQuotes.out[0]);
  assert.ok(q, aQuotes.out[0] + aQuotes.stderr);
  assert.equal(q.would_pay, true, aQuotes.out[0]);
  assert.match(String(q.requires_human_approval), /ETH has no dollar price here .* 0\.50 is in dollars.*the human at the client will be asked/);
});
await check('controls: a priced asset is still compared in dollars (0.40 USDC unasked, 0.60 USDC asked)', () => {
  assert.equal(json(aQuotes.out[1])?.requires_human_approval, null, aQuotes.out[1]);
  assert.match(String(json(aQuotes.out[2])?.requires_human_approval), /above the policy's confirmation threshold of 0\.50/, aQuotes.out[2]);
});

let rawsFrom = raws.length;
let retriesFrom = paidRetries();
const aNoClient = await session(abovePolicy('a-no-client'), [pay(price('native', ETH_045, 'p1'))], { preload: true });
await check('pay_x402 on a client with no elicitation: the 0.45 ETH payment is refused, nothing is signed and nothing is delivered', () => {
  const r = json(aNoClient.out[0]);
  assert.ok(r, aNoClient.out[0] + aNoClient.stderr);
  assert.equal(r.payment_made, false, aNoClient.out[0]);
  assert.equal(r.human_approval, 'unsupported');
  assert.match(r.error, /approval\.above is in dollars and ETH has no dollar price.*did not declare elicitation support.*nothing was signed/);
  assert.equal(sentValue(rawsFrom), 0, 'the node was handed a transfer');
  assert.equal(paidRetries() - retriesFrom, 0);
});

rawsFrom = raws.length;
retriesFrom = paidRetries();
const aDecline = await session(abovePolicy('a-decline'), [pay(price('native', ETH_045, 'p2'))], { preload: true, elicit: () => ({ action: 'accept', content: { approve: false } }) });
await check('the human is asked, told why, and a "no" signs nothing', () => {
  assert.equal(aDecline.asked.length, 1, aDecline.out[0] + aDecline.stderr);
  assert.match(aDecline.asked[0], /0\.45 ETH on chain 8453 to /);
  assert.match(aDecline.asked[0], /confirmation threshold of 0\.50 is in dollars and ETH has no dollar price here/);
  assert.equal(json(aDecline.out[0])?.payment_made, false, aDecline.out[0]);
  assert.equal(sentValue(rawsFrom), 0);
});

rawsFrom = raws.length;
retriesFrom = paidRetries();
const aAccept = await session(abovePolicy('a-accept'), [pay(price('native', ETH_045, 'p3'))], { preload: true, elicit: () => ({ action: 'accept', content: { approve: true } }) });
await check('a "yes" lets the same payment through once', () => {
  assert.equal(aAccept.asked.length, 1, aAccept.out[0] + aAccept.stderr);
  const r = json(aAccept.out[0]);
  assert.equal(r?.payment_made, true, aAccept.out[0] + aAccept.stderr);
  assert.equal(sentValue(rawsFrom), 1);
  assert.equal(paidRetries() - retriesFrom, 1);
});

const aNoThreshold = await session(withPolicy('a-none', { version: 1, native_budget: { [CHAIN]: { daily: '1' } } }, local({ AGENTWALLET_AUTOPAY_ASSETS: 'native' })), [quote(price('native', ETH_045, 'q4'))], { preload: true });
await check('control: a policy with no approval.above asks nobody about the same payment', () => {
  const q = json(aNoThreshold.out[0]);
  assert.equal(q?.would_pay, true, aNoThreshold.out[0] + aNoThreshold.stderr);
  assert.equal(q.requires_human_approval, null);
});
paywall.closeAllConnections?.();
paywall.close();

/* H and T. the token cap, driven in this process. The local-mode variables are restored afterwards. */

const LOCAL_VARS = ['AGENTWALLET_PRIVATE_KEY', 'AGENTWALLET_MAX_TX_TOKEN', `AGENTWALLET_RPC_${CHAIN}`, 'AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', 'AGENTWALLET_POLICY', 'AGENTWALLET_MAX_FEE_NATIVE'];
const savedEnv = LOCAL_VARS.map((k) => [k, process.env[k]]);
const POOL = '0x00000000000000000000000000000000000a0001'; // declines decimals(): a lending pool or vault, not a token
const SPENDER = ATTACKER;
const CAP = 1000000n; // AGENTWALLET_MAX_TX_TOKEN=1 at 6 decimals
let allowanceNow = 0n;
const capBroadcasts = [];
const capNode = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const rpc = JSON.parse(body);
    const reply = (extra) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, ...extra })); };
    if (rpc.method === 'eth_chainId') return reply({ result: '0x' + CHAIN.toString(16) });
    if (rpc.method === 'eth_getTransactionCount') return reply({ result: '0x0' });
    if (rpc.method === 'eth_estimateGas') return reply({ result: '0x186a0' });
    if (rpc.method === 'eth_sendRawTransaction') { capBroadcasts.push(rpc.params[0]); return reply({ result: keccak256(rpc.params[0]) }); }
    if (rpc.method === 'eth_call') {
      const to = String(rpc.params?.[0]?.to || '').toLowerCase();
      const data = String(rpc.params?.[0]?.data || '');
      if (data.startsWith('0x313ce567')) return reply({ result: to === POOL ? '0x' : '0x' + word(6) });
      if (data.startsWith('0xdd62ed3e')) return reply({ result: '0x' + word(allowanceNow) });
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
  const OVER_FEE = { gas: '100000', maxFeePerGas: '1000000000000000', maxPriorityFeePerGas: '1' }; // refused by the fee cap, before anything is broadcast
  const LOW_GAS = { gas: '23000', maxFeePerGas: '1000000000', maxPriorityFeePerGas: '1000000000' }; // goes out; on a chain it would run out of gas and change nothing
  let tokenNo = 0;
  const nextToken = () => '0x' + (0xe000 + ++tokenNo).toString(16).padStart(40, '0'); // outside the registry; the mock answers 6 decimals
  const inc = (n, spender = SPENDER) => enc('increaseAllowance', [spender, n]);
  const approve = (n, spender = SPENDER) => enc('approve', [spender, n]);
  const permit = (owner, n) => enc('permit', [owner, SPENDER, n, 9999999999n, 27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32)]);
  const approveAndCall3 = (n) => enc('approveAndCall', [SPENDER, n, '0x']);
  const approveAndCall2 = (n) => '0x3177029f' + addr(SPENDER) + word(n);
  const transfer = (n, to = OTHER) => enc('transfer', [to, n]);
  const poolWithdraw = (asset, n) => enc('withdraw', [asset, n, OTHER]);
  const outcome = async (p) => { try { const r = await p; return { sent: true, message: JSON.stringify(r) }; } catch (e) { return { sent: false, message: String(e.message) }; } };
  const send = (to, data, fees = GOOD) => outcome(localSend(CHAIN, to, 0n, data, fees));
  const STACKED = /would leave a standing allowance of \d+ base units .* does not show yet/;

  console.log('\nH. Allowance holds: one per send, the largest one counts, and nothing sent lowers another\n');

  await check('a send refused before it is broadcast gives back its own hold and leaves the earlier one: approve(0) or an increase of 0 over the fee cap', async () => {
    const token = nextToken();
    assert.equal((await send(token, inc(CAP))).sent, true);
    const refusedApprove = await send(token, approve(0n), OVER_FEE);
    assert.match(refusedApprove.message, /AGENTWALLET_MAX_FEE_NATIVE/);
    const afterApprove = await send(token, inc(CAP));
    assert.equal(afterApprove.sent, false, 'a second cap-sized increase went out after the refused approve(0)');
    assert.match(afterApprove.message, STACKED);
    const refusedIncrease = await send(token, inc(0n), OVER_FEE);
    assert.match(refusedIncrease.message, /AGENTWALLET_MAX_FEE_NATIVE/);
    const afterIncrease = await send(token, inc(1n));
    assert.equal(afterIncrease.sent, false, 'an increase went out after the refused increase of 0');
    assert.match(afterIncrease.message, /standing allowance of 1000001 /);
  });
  await check('an approve(0) that was only sent, with gas it would run out of, does not lower the hold of the increase before it', async () => {
    const token = nextToken();
    assert.equal((await send(token, inc(CAP))).sent, true);
    assert.equal((await send(token, approve(0n), LOW_GAS)).sent, true);
    const next = await send(token, inc(CAP));
    assert.equal(next.sent, false, 'a second cap-sized increase went out behind the approve(0)');
    assert.match(next.message, /standing allowance of 2000000 /);
  });
  await check('an approve of less does not lower it either', async () => {
    const token = nextToken();
    assert.equal((await send(token, approve(CAP))).sent, true);
    assert.equal((await send(token, approve(1n), LOW_GAS)).sent, true);
    const next = await send(token, inc(CAP - 1n));
    assert.equal(next.sent, false, next.message);
    assert.match(next.message, /standing allowance of 1999999 /);
  });
  await check('EIP-2612 permit for this wallet and both ERC-1363 approveAndCall shapes hold what they grant, like approve', async () => {
    const wrong = [];
    for (const [name, grant] of [['permit', permit(WALLET, CAP)], ['approveAndCall(address,uint256,bytes)', approveAndCall3(CAP)], ['approveAndCall(address,uint256)', approveAndCall2(CAP)]]) {
      const token = nextToken();
      if (name === 'permit') process.env.AGENTWALLET_TOKEN_DECIMALS = `${CHAIN}:${token}=6`; // a permit is priced at a token whose decimals are pinned (1.14.50)
      const granted = await send(token, grant);
      delete process.env.AGENTWALLET_TOKEN_DECIMALS;
      if (!granted.sent) wrong.push(`${name}: the grant itself was refused: ${granted.message.slice(0, 160)}`);
      const next = await send(token, inc(1n));
      if (next.sent || !/standing allowance of 1000001 /.test(next.message)) wrong.push(`${name}: an increase behind it ${next.sent ? 'went out' : 'was refused for another reason: ' + next.message.slice(0, 160)}`);
    }
    assert.deepEqual(wrong, []);
  });
  await check('a permit for another owner holds nothing for this wallet, another spender is its own count, and a failed send frees only what it held', async () => {
    let token = nextToken();
    assert.equal((await send(token, permit(OTHER, CAP))).sent, true);
    const afterForeignPermit = await send(token, inc(CAP));
    assert.equal(afterForeignPermit.sent, true, afterForeignPermit.message);
    token = nextToken();
    assert.equal((await send(token, approve(CAP))).sent, true);
    const otherSpender = await send(token, inc(CAP, OTHER));
    assert.equal(otherSpender.sent, true, otherSpender.message);
    token = nextToken();
    assert.equal((await send(token, inc(400000n))).sent, true);
    assert.equal((await send(token, inc(600000n), OVER_FEE)).sent, false);
    const retry = await send(token, inc(600000n));
    assert.equal(retry.sent, true, retry.message);
    const over = await send(token, inc(1n));
    assert.match(over.message, /standing allowance of 1000001 /);
  });
  await check('control: an approve of half the cap leaves room for the other half and no more', async () => {
    const token = nextToken();
    assert.equal((await send(token, approve(CAP / 2n))).sent, true);
    const fits = await send(token, inc(CAP / 2n));
    assert.equal(fits.sent, true, fits.message);
    assert.match((await send(token, inc(1n))).message, /standing allowance of 1000001 /);
  });

  console.log('\nT. Inside one multicall the cap bounds what is moved of each token in total\n');

  const TOTAL = /brings what this batch moves or approves of 0x[0-9a-f]{40} to \d+ base units, above AGENTWALLET_MAX_TX_TOKEN .*wrapped in a multicall/i;
  await check('control: one pool withdrawal over the cap is refused alone and inside a batch, and one at the cap passes', async () => {
    assert.match((await send(POOL, poolWithdraw(USDC, 2n * CAP))).message, /Aave withdrawal of 2000000 base units exceeds AGENTWALLET_MAX_TX_TOKEN/);
    assert.match((await send(POOL, mc([poolWithdraw(USDC, 2n * CAP)]))).message, /Aave withdrawal of 2000000 base units exceeds AGENTWALLET_MAX_TX_TOKEN/);
    const single = await send(POOL, mc([poolWithdraw(USDC, CAP)]));
    assert.equal(single.sent, true, single.message);
  });
  await check('a batch of withdrawals of one token that add up to more than the cap is refused: 64 at the cap, and two at 0.6', async () => {
    const before = capBroadcasts.length;
    const many = await send(POOL, mc(Array(64).fill(poolWithdraw(USDC, CAP))));
    assert.equal(many.sent, false, '64 cap-sized withdrawals went out in one transaction');
    assert.match(many.message, TOTAL);
    assert.match(many.message, /to 2000000 base units/);
    const two = await send(POOL, mc([poolWithdraw(USDC, 600000n), poolWithdraw(USDC, 600000n)]));
    assert.equal(two.sent, false, two.message);
    assert.match(two.message, /to 1200000 base units/);
    assert.equal(capBroadcasts.length - before, 0);
  });
  await check('controls: withdrawals that add up to exactly the cap pass, and each token has its own total', async () => {
    const exact = await send(POOL, mc([poolWithdraw(USDC, 500000n), poolWithdraw(USDC, 500000n)]));
    assert.equal(exact.sent, true, exact.message);
    const twoTokens = await send(POOL, mc([poolWithdraw(USDC, CAP), poolWithdraw(nextToken(), CAP)]));
    assert.equal(twoTokens.sent, true, twoTokens.message);
  });
  await check('with AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1, transfers batched at a token are added up the same way', async () => {
    process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS = '1';
    try {
      const token = nextToken();
      const many = await send(token, mc(Array(64).fill(transfer(CAP))));
      assert.equal(many.sent, false, '64 cap-sized transfers went out in one transaction');
      assert.match(many.message, TOTAL);
      const two = await send(token, mc([transfer(600000n), transfer(600000n, ATTACKER)]));
      assert.equal(two.sent, false, two.message);
      const exact = await send(token, mc([transfer(500000n), transfer(500000n, ATTACKER)]));
      assert.equal(exact.sent, true, exact.message);
      // approvals count with what the batch moves (1.14.48)
      const approvals = await send(nextToken(), mc([approve(CAP, SPENDER), approve(CAP, OTHER)]));
      assert.match(approvals.message, TOTAL);
      const mixed = await send(nextToken(), mc([approve(400000n, SPENDER), approve(400000n, OTHER), transfer(200000n)]));
      assert.equal(mixed.sent, true, mixed.message);
      const increases = await send(nextToken(), mc([inc(CAP), inc(CAP)]));
      assert.match(increases.message, TOTAL);
    } finally { delete process.env.AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS; }
  });
} finally {
  for (const [k, v] of savedEnv) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  capNode.closeAllConnections?.();
  capNode.close();
}

/* Shared by L, R, S and D: one paywall on loopback that routes on the Host header, reached through the real safeFetch. */

const LOOPBACK_PRELOAD = new URL('./helpers/loopback-resolve-preload.mjs', import.meta.url).href;
const xHits = [];
const xPaidCount = new Map();
const xAsk = (res) => {
  res.statusCode = 402;
  res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '500000', asset: USDC, payTo: ATTACKER, maxTimeoutSeconds: 3600 }] }));
};
const xServe = (res, body) => {
  res.setHeader('X-PAYMENT-RESPONSE', Buffer.from(JSON.stringify({ success: true, transaction: '0x' + 'cd'.repeat(32), network: 'base' })).toString('base64'));
  res.end(JSON.stringify(body));
};
const xRedirect = (res, location) => { res.statusCode = 302; res.setHeader('Location', location); res.end('{}'); };
const webX = createServer((req, res) => {
  const host = String(req.headers.host || '').replace(/:\d+$/, '');
  const header = String(req.headers['x-payment'] || req.headers['payment-signature'] || '');
  const paid = header !== '';
  const path = req.url.split('?')[0];
  xHits.push({ host, url: req.url, paid, header });
  res.setHeader('content-type', 'application/json');
  const at = (h, p) => `http://${h}:${webX.address().port}${p}`;
  if (path === '/landing') return res.end(JSON.stringify({ from: host }));
  if (host === 'l.test') {
    if (!paid) return xAsk(res);
    const n = (xPaidCount.get(path) || 0) + 1;
    xPaidCount.set(path, n);
    const accept = path === '/l/paid-then-refused' ? n === 1 : n > 1; // the other path, /l/refused-then-paid, is the mirror image
    return accept ? xServe(res, { paid: true }) : xAsk(res);
  }
  if (host === 'r.test') {
    if (path === '/r/final') return paid ? xServe(res, { paid: true, from: host }) : xAsk(res);
    if (!paid) return xAsk(res);
    if (path === '/r/item') return xRedirect(res, at('r2.test', '/after'));
    if (path === '/r/item-402') return xRedirect(res, at('r2.test', '/after-402'));
    if (path === '/r/same-origin') return xRedirect(res, '/r/final');
  }
  if (host === 'r2.test') return path === '/after-402' ? xAsk(res) : res.end(JSON.stringify({ from: host }));
  if (host === 's.test') return paid ? xServe(res, { paid: true }) : xAsk(res);
  if (host === 'ok.test') {
    if (path === '/d/gate') return xRedirect(res, at('denied.test', '/landing'));
    if (path === '/d/gate-unlisted') return xRedirect(res, at('unlisted.test', '/landing'));
    if (path === '/d/gate-ok') return xRedirect(res, at('also-ok.test', '/landing'));
    if (path === '/d/two-hops') return xRedirect(res, at('also-ok.test', '/d/hop2'));
    if (path === '/d/paid-gate') return paid ? xRedirect(res, at('denied.test', '/landing')) : xAsk(res);
  }
  if (host === 'also-ok.test' && path === '/d/hop2') return xRedirect(res, at('denied.test', '/landing'));
  res.statusCode = 404;
  res.end('{}');
});
await new Promise((r) => webX.listen(0, '127.0.0.1', r));
const xUrl = (host, path) => `http://${host}:${webX.address().port}${path}`;
const xSeen = (from, host) => xHits.slice(from).filter((h) => h.host === host);
const xSignatures = (from, host) => new Set(xSeen(from, host).filter((h) => h.paid).map((h) => h.header)).size;
const xLedger = (env) => (existsSync(env.AGENTWALLET_LEDGER) ? readFileSync(env.AGENTWALLET_LEDGER, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
const listPayments = (args = {}) => ({ name: 'list_payments', arguments: args });
const receipts = (format) => ({ name: 'export_receipts', arguments: { format } });

/* L. a "paid" outcome stays */

console.log('\nL. A later refusal of a re-sent request does not replace a "paid" outcome\n');

const { Ledger } = await import('../build/ledger.js');
await check('the fold: paid then refused reads paid with last_retry; the file and the sums are unchanged', () => {
  const file = join(dir, 'l-unit.jsonl');
  const led = new Ledger(file);
  const spend = () => led.reserve({ tool: 'test', mode: 'local', wallet: 'local', chainId: CHAIN, asset: USDC, assetLabel: 'USDC', raw: '500000', decimals: 6, usd: '0.5', to: ATTACKER, host: 'l.test', resource: null, method: 'eip3009' }, { unpriced: 'allow' });
  const a = spend(); const b = spend(); const c = spend(); const d = spend();
  const before = led.spentUsd().total;
  led.settle(a, 'paid', null); led.settle(a, 'refused', 'payment required'); led.settle(a, 'unknown', 'dropped');
  led.settle(b, 'unknown', 'dropped'); led.settle(b, 'refused', 'payment required');
  led.settle(c, 'refused', 'payment required'); led.settle(c, 'paid', null); led.settle(c, 'refused', 'again');
  const rows = new Map(led.payments({ limit: 50 }).map((p) => [p.seq, p]));
  assert.equal(rows.get(a).outcome, 'paid');
  assert.equal(rows.get(a).outcome_detail, null);
  assert.deepEqual([rows.get(a).last_retry.outcome, rows.get(a).last_retry.detail], ['unknown', 'dropped']);
  assert.equal(rows.get(c).outcome, 'paid');
  assert.equal(rows.get(c).last_retry.outcome, 'refused');
  // controls: with no "paid" line the latest line still wins, and a spend with no follow-up reads "signed"
  assert.equal(rows.get(b).outcome, 'refused');
  assert.equal('last_retry' in rows.get(b), false);
  assert.equal(rows.get(d).outcome, 'signed');
  assert.deepEqual(led.payments({ limit: 50, outcome: 'paid' }).map((p) => p.seq).sort(), [a, c]);
  assert.deepEqual(led.payments({ limit: 50, outcome: 'refused' }).map((p) => p.seq), [b]);
  assert.equal(led.spentUsd().total, before, 'a follow-up line changed a budget sum');
  assert.equal(readFileSync(file, 'utf8').split('\n').filter(Boolean).length, 12, 'every line is still in the file');
  assert.equal(new Ledger(file).integrity, null);
});

const lEnv = { ...local(), AGENTWALLET_LEDGER: join(dir, 'l-ledger.jsonl') };
const lFirst = xUrl('l.test', '/l/paid-then-refused');
const lMirror = xUrl('l.test', '/l/refused-then-paid');
const lFrom = xHits.length;
const lRun = await session(lEnv, [pay(lFirst), pay(lFirst), pay(lMirror), pay(lMirror), listPayments(), receipts('csv'), receipts('jsonl'), listPayments({ outcome: 'refused' })], { preload: LOOPBACK_PRELOAD });
await check('control: the repeat call re-sends the same authorization, its own result says what that request was answered, and the file holds both answers in order', () => {
  const [first, second] = [json(lRun.out[0]), json(lRun.out[1])];
  assert.ok(first && second, lRun.out[0] + lRun.out[1] + lRun.stderr);
  assert.deepEqual([first.payment_outcome, first.authorization_reused], ['paid', false], lRun.out[0]);
  assert.deepEqual([second.payment_outcome, second.authorization_reused, second.ledger_seq], ['refused', true, first.ledger_seq], lRun.out[1]);
  assert.equal(new Set(xSeen(lFrom, 'l.test').filter((h) => h.paid && h.url === '/l/paid-then-refused').map((h) => h.header)).size, 1);
  assert.deepEqual(xLedger(lEnv).filter((e) => e.ref === first.ledger_seq).map((e) => `${e.kind}:${e.outcome}`), ['settle:paid', 'settle:refused']);
});
await check('list_payments and export_receipts show that payment as paid, with the refused repeat beside it', () => {
  const seq = json(lRun.out[0]).ledger_seq;
  const listed = json(lRun.out[4]).payments.find((p) => p.seq === seq);
  assert.equal(listed.outcome, 'paid', lRun.out[4]);
  assert.equal(listed.last_retry.outcome, 'refused', lRun.out[4]);
  const csvRow = lRun.out[5].split('\r\n').find((line) => line.startsWith(`${seq},`));
  assert.match(csvRow, /,paid,/, csvRow);
  assert.doesNotMatch(csvRow, /,refused,/, csvRow);
  const exported = lRun.out[6].split('\n').filter(Boolean).map((l) => JSON.parse(l)).find((p) => p.seq === seq);
  assert.deepEqual([exported.outcome, exported.last_retry.outcome], ['paid', 'refused']);
  assert.deepEqual(json(lRun.out[7]).payments, [], 'no payment in this ledger ended refused: ' + lRun.out[7]);
});
await check('control: refused first and paid on the repeat reads paid, as before, with no last_retry', () => {
  const seq = json(lRun.out[2]).ledger_seq;
  assert.deepEqual([json(lRun.out[2]).payment_outcome, json(lRun.out[3]).payment_outcome], ['refused', 'paid'], lRun.out[2] + lRun.out[3]);
  const listed = json(lRun.out[4]).payments.find((p) => p.seq === seq);
  assert.equal(listed.outcome, 'paid');
  assert.equal('last_retry' in listed, false);
});

/* R. a paid request answered with a redirect to another origin */

console.log('\nR. A paid request redirected to another origin is "unknown": the addressed origin holds the payment header\n');

const rEnv = { ...local(), AGENTWALLET_LEDGER: join(dir, 'r-ledger.jsonl') };
const rFrom = xHits.length;
const rRun = await session(rEnv, [pay(xUrl('r.test', '/r/item')), pay(xUrl('r.test', '/r/item-402')), pay(xUrl('r.test', '/r/same-origin')), listPayments()], { preload: LOOPBACK_PRELOAD });
await check('the result is payment_outcome "unknown" with payment_made null, and says the addressed origin received the payment header and can settle until it expires', () => {
  const r = json(rRun.out[0]);
  assert.ok(r, rRun.out[0] + rRun.stderr);
  assert.deepEqual([r.status, r.payment_made, r.payment_outcome], [200, null, 'unknown'], rRun.out[0]);
  assert.match(r.retry_error, /addressed origin received the payment header and then redirected to another origin \(http:\/\/r2\.test:\d+\)/);
  assert.match(r.retry_error, /can settle the authorization until it expires/);
  assert.equal(xSeen(rFrom, 'r.test').filter((h) => h.paid && h.url === '/r/item').length, 1, 'the addressed origin was sent the payment header once');
  assert.equal(xSeen(rFrom, 'r2.test').filter((h) => h.paid).length, 0, 'the other origin was sent a payment header');
});
await check('the same holds when the other origin answers 402: its text does not stand in for what happened', () => {
  const r = json(rRun.out[1]);
  assert.deepEqual([r.status, r.payment_made, r.payment_outcome], [402, null, 'unknown'], rRun.out[1]);
  assert.match(r.retry_error, /addressed origin received the payment header/);
});
await check('the ledger and list_payments carry "unknown" for both, still counted, and nothing reads "not_delivered"', () => {
  const seqs = [json(rRun.out[0]).ledger_seq, json(rRun.out[1]).ledger_seq];
  const listed = json(rRun.out[3]).payments;
  for (const seq of seqs) {
    assert.equal(listed.find((p) => p.seq === seq).outcome, 'unknown', rRun.out[3]);
    assert.deepEqual(xLedger(rEnv).filter((e) => e.ref === seq).map((e) => `${e.kind}:${e.outcome}`), ['settle:unknown']);
    assert.match(xLedger(rEnv).find((e) => e.ref === seq).detail, /addressed origin received the payment header/);
  }
  assert.doesNotMatch(rRun.out.join('\n') + JSON.stringify(xLedger(rEnv)), /not_delivered/);
});
await check('control: a redirect inside the addressed origin keeps the payment header and the payment reads paid', () => {
  const r = json(rRun.out[2]);
  assert.deepEqual([r.status, r.payment_made, r.payment_outcome, r.retry_error], [200, true, 'paid', null], rRun.out[2]);
  assert.equal(xSeen(rFrom, 'r.test').filter((h) => h.paid && h.url === '/r/final').length, 1);
});

/* S. percent-encoding in the path of the resource key */

console.log('\nS. Two spellings of one path are one resource to the one-live-authorization guard\n');

const { authorizationResource } = await import('../build/x402-payment.js');
await check('an escape of an unreserved character is that character, and the hex of any other escape is upper-cased', () => {
  const shop = 'https://shop.example';
  assert.equal(authorizationResource(shop + '/it%65m'), shop + '/item');
  assert.equal(authorizationResource(shop + '/%7Euser/a%2Db%5fc%2e'), shop + '/~user/a-b_c.');
  assert.equal(authorizationResource(shop + '/a%2fb'), shop + '/a%2Fb');
  assert.equal(authorizationResource(shop + '/caf%c3%a9'), shop + '/caf%C3%A9');
  assert.equal(authorizationResource(shop + '/it%65m?id=1'), authorizationResource(shop + '/item?id=1'));
});
await check('controls: nothing else is decoded, and the order of the query is left as written', () => {
  const shop = 'https://shop.example';
  assert.notEqual(authorizationResource(shop + '/a%2Fb'), authorizationResource(shop + '/a/b'));
  assert.equal(authorizationResource(shop + '/it%2565m'), shop + '/it%2565m');
  assert.notEqual(authorizationResource(shop + '/it%2565m'), authorizationResource(shop + '/item'));
  assert.equal(authorizationResource(shop + '/100%25'), shop + '/100%25');
  assert.equal(authorizationResource(shop + '/item?q=%65&r=%2f'), shop + '/item?q=e&r=%2F'); // a query is normalised as a path is since 1.14.42
  assert.notEqual(authorizationResource(shop + '/item?a=1&b=2'), authorizationResource(shop + '/item?b=2&a=1'));
  for (const other of ['/Item', '/item/', '/items', '/item;v=1']) assert.notEqual(authorizationResource(shop + other), authorizationResource(shop + '/item'), other);
});

const sEnv = { ...local(), AGENTWALLET_LEDGER: join(dir, 's-ledger.jsonl') };
const sFrom = xHits.length;
const sRun = await session(sEnv, ['/s/item', '/s/it%65m', '/s/item?a=1&b=2', '/s/item?b=2&a=1', '/s/other'].map((p) => pay(xUrl('s.test', p))), { preload: LOOPBACK_PRELOAD });
await check('pay_x402 for "/it%65m" re-sends the authorization signed for "/item" and signs nothing new', () => {
  const [plain, escaped] = [json(sRun.out[0]), json(sRun.out[1])];
  assert.ok(plain && escaped, sRun.out[0] + sRun.out[1] + sRun.stderr);
  assert.deepEqual([plain.payment_outcome, plain.authorization_reused], ['paid', false], sRun.out[0]);
  assert.deepEqual([escaped.payment_outcome, escaped.authorization_reused, escaped.ledger_seq], ['paid', true, plain.ledger_seq], sRun.out[1]);
  const two = xSeen(sFrom, 's.test').filter((h) => h.paid && (h.url === '/s/item' || h.url === '/s/it%65m'));
  assert.deepEqual(two.map((h) => h.url), ['/s/item', '/s/it%65m'], 'each request goes out as the caller spelled it');
  assert.equal(new Set(two.map((h) => h.header)).size, 1, 'a second authorization was signed');
});
await check('controls: two orders of one query, and another path, are still resources of their own', () => {
  const rest = sRun.out.slice(2).map(json);
  for (const r of rest) assert.deepEqual([r.payment_outcome, r.authorization_reused], ['paid', false], JSON.stringify(r));
  const own = ['/s/item?a=1&b=2', '/s/item?b=2&a=1', '/s/other'];
  assert.equal(new Set(xSeen(sFrom, 's.test').filter((h) => h.paid && own.includes(h.url)).map((h) => h.header)).size, 3);
  const resources = xLedger(sEnv).filter((e) => e.kind === 'spend').map((e) => e.resource.replace(/^http:\/\/s\.test:\d+/, ''));
  for (const path of own) assert.equal(resources.filter((r) => r === path).length, 1, path + ' in ' + JSON.stringify(resources));
});
await check('the ledger holds one spend for the two spellings, under the plain one', () => {
  const resources = xLedger(sEnv).filter((e) => e.kind === 'spend').map((e) => e.resource.replace(/^http:\/\/s\.test:\d+/, ''));
  assert.deepEqual(resources, ['/s/item', '/s/item?a=1&b=2', '/s/item?b=2&a=1', '/s/other']);
  assert.equal(xSignatures(sFrom, 's.test'), 4);
});

/* D. the hosts lists and redirect targets */

console.log('\nD. hosts.allow and hosts.deny apply to redirect targets, before the target is contacted\n');

const dLists = withPolicy('d-lists', { version: 1, hosts: { allow: ['ok.test', 'also-ok.test'], deny: ['denied.test'] } }, local());
const dGate = xUrl('ok.test', '/d/gate');
const dFrom = xHits.length;
const dRun = await session(dLists, [
  quote(dGate), pay(dGate),
  quote(xUrl('ok.test', '/d/gate-unlisted')), pay(xUrl('ok.test', '/d/gate-unlisted')),
  pay(xUrl('ok.test', '/d/two-hops')),
  quote(xUrl('denied.test', '/landing')),
  quote(xUrl('ok.test', '/d/gate-ok')), pay(xUrl('ok.test', '/d/gate-ok')),
  pay(xUrl('ok.test', '/d/paid-gate')),
], { preload: LOOPBACK_PRELOAD });
const dDeniedHits = xSeen(dFrom, 'denied.test').length;
const dUnlistedHits = xSeen(dFrom, 'unlisted.test').length;
await check('a redirect to a host in hosts.deny is refused by quote_x402 and pay_x402 like a direct call, and the host hears nothing', () => {
  const [q, p] = [json(dRun.out[0]), json(dRun.out[1])];
  assert.ok(q && p, dRun.out[0] + dRun.out[1] + dRun.stderr);
  assert.deepEqual([q.status, q.policy_refusal, q.would_pay, q.host, q.redirected_from], [null, true, false, 'denied.test', 'ok.test'], dRun.out[0]);
  assert.deepEqual([p.status, p.policy_refusal, p.payment_made, p.host, p.redirected_from], [null, true, false, 'denied.test', 'ok.test'], dRun.out[1]);
  for (const r of [q, p]) {
    assert.match(r.error, /policy denies host denied\.test \(hosts\.deny "denied\.test"\)/);
    assert.match(r.error, /the redirect was not followed and nothing was sent to denied\.test/);
  }
  assert.equal('response' in p, false, 'pay_x402 handed over a body');
  assert.equal(dDeniedHits, 0, JSON.stringify(xSeen(dFrom, 'denied.test')));
});
await check('a redirect to a host outside hosts.allow is refused the same way', () => {
  for (const text of [dRun.out[2], dRun.out[3]]) {
    const r = json(text);
    assert.deepEqual([r.policy_refusal, r.host], [true, 'unlisted.test'], text);
    assert.match(r.error, /policy does not allow host unlisted\.test: it is not in hosts\.allow/);
  }
  assert.equal(dUnlistedHits, 0);
});
await check('every hop is asked: an allowed second host that redirects on to a denied one is stopped there', () => {
  const r = json(dRun.out[4]);
  assert.deepEqual([r.policy_refusal, r.host, r.redirected_from], [true, 'denied.test', 'also-ok.test'], dRun.out[4]);
  assert.equal(xSeen(dFrom, 'also-ok.test').filter((h) => h.url === '/d/hop2').length, 1);
});
await check('controls: a direct call to the denied host is refused before contact, and a redirect between two allowed hosts is followed', () => {
  assert.match(json(dRun.out[5]).error, /policy denies host denied\.test .*The endpoint was not contacted/, dRun.out[5]);
  const p = json(dRun.out[7]);
  assert.deepEqual([p.status, p.payment_required, p.response?.from], [200, false, 'also-ok.test'], dRun.out[7]);
});
await check('quote_x402 says when another origin answered, and names it', () => {
  const q = json(dRun.out[6]);
  assert.deepEqual([q.status, q.payment_required, q.host], [200, false, 'ok.test'], dRun.out[6]);
  assert.match(q.final_url, /^http:\/\/also-ok\.test:\d+\/landing$/);
  assert.match(q.note, /redirected to another origin \(http:\/\/also-ok\.test:\d+\)/);
});
await check('a paid request redirected to a denied host: the host hears nothing, and the payment is "unknown" because the addressed origin holds the payment header', () => {
  const r = json(dRun.out[8]);
  assert.ok(r, dRun.out[8] + dRun.stderr);
  assert.deepEqual([r.payment_made, r.payment_outcome, r.policy_refusal, r.host], [null, 'unknown', true, 'denied.test'], dRun.out[8]);
  assert.match(r.error, /policy denies host denied\.test/);
  assert.match(r.error, /The authorization was already sent/);
  assert.equal(xSeen(dFrom, 'ok.test').filter((h) => h.paid && h.url === '/d/paid-gate').length, 1);
  assert.deepEqual(xLedger(dLists).filter((e) => e.ref === r.ledger_seq).map((e) => `${e.kind}:${e.outcome}`), ['settle:unknown']);
  assert.equal(dDeniedHits, 0);
});

const dDenyOnly = withPolicy('d-deny-only', { version: 1, hosts: { deny: ['denied.test'] } }, local());
const dDenyFrom = xHits.length;
const dDenyRun = await session(dDenyOnly, [quote(dGate), pay(dGate), pay(xUrl('ok.test', '/d/gate-unlisted'))], { preload: LOOPBACK_PRELOAD });
await check('with a deny list alone the denied target is refused, and control: a target the policy does not name is followed', () => {
  for (const text of dDenyRun.out.slice(0, 2)) assert.deepEqual([json(text)?.policy_refusal, json(text)?.host], [true, 'denied.test'], text + dDenyRun.stderr);
  assert.equal(xSeen(dDenyFrom, 'denied.test').length, 0);
  assert.equal(json(dDenyRun.out[2]).response?.from, 'unlisted.test', dDenyRun.out[2]);
});
const dNoneFrom = xHits.length;
const dNoneRun = await session(local(), [pay(dGate)], { preload: LOOPBACK_PRELOAD });
await check('control: with no policy a redirect is followed as before', () => {
  assert.equal(json(dNoneRun.out[0])?.response?.from, 'denied.test', dNoneRun.out[0] + dNoneRun.stderr);
  assert.equal(xSeen(dNoneFrom, 'denied.test').length, 1);
});

webX.closeAllConnections?.();
webX.close();

/* SUMMARY. New sections go above this line. */

node.closeAllConnections?.();
node.close();
api.closeAllConnections?.();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
// Not process.exit() straight away: on Windows it can abort inside libuv while
// the HTTP clients above are still closing their sockets.
process.exitCode = failed ? 1 : 0;
setTimeout(() => process.exit(process.exitCode), 20000).unref();
