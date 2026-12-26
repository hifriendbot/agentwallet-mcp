/**
 * 1.14.42 regression tests: what the spend classifier reads in a contract call.
 * Each section has controls that held before.
 *
 * 1. Under a policy a Permit2 call that moves tokens is refused at any contract.
 * 2. Under a policy Permit2 approve is an approval at any contract.
 * 3. A permit carried inside a router or lending call is read as the grant it is.
 * 4. A call that wraps calls to several targets is read like a multicall.
 * 5. The same holds for the other shapes that carry a signature of the wallet.
 *
 * Every mock is on 127.0.0.1; nothing is signed with a real key and nothing
 * leaves the machine.
 *
 * Run: node test/audit-11442.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { concatHex, encodeFunctionData, encodePacked, keccak256, parseAbiItem, size } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'agw-11442-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // Base, 6 decimals in the registry
const OTHER = '0x9999999999999999999999999999999999999999'; // a token with no price
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const LISTED = '0x7777777777777777777777777777777777777777';
const UNLISTED = '0x8888888888888888888888888888888888888888';
const ROUTER = '0x6666666666666666666666666666666666666666';
const POOL = '0x4444444444444444444444444444444444444444';
const AGG = '0xcA11bde05977b3631167028862bE2a173976CA11'; // Multicall3
const VAULT = '0x2222222222222222222222222222222222222222';
const SPENDER = '0x3333333333333333333333333333333333333333';
const PAYEE = '0x5555555555555555555555555555555555555555';
const WALLET = '0x1111111111111111111111111111111111111111';
const B32 = '0x' + '12'.repeat(32);
const MAX = (1n << 256n) - 1n;
const MAX160 = (1n << 160n) - 1n;
const FAR = 2000000000;

const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** Runs the calls one after another in one server and returns their texts. */
async function session(env, calls) {
  const child = spawn(process.execPath, [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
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
  const exited = new Promise((r) => child.on('exit', r));
  const ask = (method, params) => new Promise((resolve) => {
    const n = ++id;
    pending.set(n, (r) => resolve(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r))));
    setTimeout(() => { if (pending.delete(n)) resolve(`no answer; stderr: ${stderr.slice(-300)}`); }, 45000).unref();
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
  });
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
  const out = [];
  for (const c of calls) out.push(await ask('tools/call', c));
  child.kill();
  await exited;
  return out;
}

/* The hosted API: signs whatever reaches it and remembers the call. */
const signer = [];
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    const m = /^\/wallets\/1\/(send|sign)$/.exec(path);
    if (req.method === 'POST' && m) {
      signer.push(`${m[1]}:${body.to}:${body.data}`);
      return reply(m[1] === 'sign' ? { raw_tx: '0x02ab' } : { tx_hash: '0x' + (0xb000 + signer.length).toString(16).padStart(64, '0'), chain_id: body.chain_id });
    }
    if (path === '/eth-call') return reply({ result: '0x' + (6n).toString(16).padStart(64, '0'), ...(body.from ? { from: body.from } : {}) });
    if (path === '/wallets/1') return reply({ id: 1, address: WALLET });
    reply({});
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };

/* A node for local mode on Base. No contract here answers decimals(). */
const ORACLE = '0x420000000000000000000000000000000000000f';
const rawSent = [];
const evm = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const msg = JSON.parse(raw);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      const err = (message, code = -32000) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
      const num = (v) => ok('0x' + BigInt(v).toString(16).padStart(64, '0'));
      const PER_GAS = '0x' + (10n ** 9n).toString(16);
      switch (m.method) {
        case 'eth_chainId': return ok('0x2105');
        case 'eth_getTransactionCount': return ok('0x' + rawSent.length.toString(16));
        case 'eth_getCode': return ok(String(m.params[0]).toLowerCase() === ORACLE ? '0x6080' : '0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
        case 'eth_estimateGas': return ok('0x186a0');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok(PER_GAS);
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: PER_GAS, timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': rawSent.push(m.params[0]); return ok(keccak256(m.params[0]));
        case 'eth_call': {
          const to = String(m.params[0]?.to || '').toLowerCase();
          const data = String(m.params[0]?.data || '');
          if (to === ORACLE) return num(data.startsWith('0x275aedd2') ? 0 : 10n ** 12n);
          if (data.startsWith('0xdd62ed3e')) return num(0); // allowance()
          return data.startsWith('0x313ce567') ? err('execution reverted') : ok('0x');
        }
        default: return err(`mock: ${m.method} not served`, -32601);
      }
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evm.listen(0, '127.0.0.1', r));
const LOCAL = { AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `http://127.0.0.1:${evm.address().port}`, AGENTWALLET_API_URL: 'http://127.0.0.1:9' };

/* Every session is a list of [label, call]; the answers come back by label. */
const SENT = /"?(tx_hash|raw_tx)"?\s*:/;
const OP = { send_transaction: 'send', sign_transaction: 'sign' };
let files = 0;
async function run(pol, labelled, extra = {}) {
  let env = cleanEnv({ ...HOSTED, ...extra });
  let ledgerFile = null;
  if (pol) {
    const n = ++files;
    ledgerFile = join(dir, `ledger-${n}.jsonl`);
    writeFileSync(join(dir, `policy-${n}.json`), JSON.stringify({ version: 1, ...pol }));
    env = cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: join(dir, `policy-${n}.json`), AGENTWALLET_LEDGER: ledgerFile, ...extra });
  }
  const mark = signer.length;
  const texts = await session(env, labelled.map(([, c]) => c));
  const spends = ledgerFile && existsSync(ledgerFile) ? readFileSync(ledgerFile, 'utf8').split('\n').filter(Boolean).map(json).filter((l) => l.kind === 'spend') : [];
  const signed = new Set(signer.slice(mark));
  const rows = labelled.map(([label, c], i) => ({ label, text: texts[i], dry: !OP[c.name], reached: signed.has(`${OP[c.name]}:${c.arguments.to}:${c.arguments.data}`) }));
  return { spends, pick: (start = '') => rows.filter((r) => r.label.startsWith(start)), text: (label) => rows.find((r) => r.label === label).text };
}
/** Every row was refused: nothing reached the signer, and a dry run said no. */
const refused = (rows, words = /refus|not allow|denies|polic|cannot|unlimited|blocked/i) => {
  assert.ok(rows.length > 0, 'no rows');
  const through = rows.filter((r) => (r.dry ? (json(r.text) ? json(r.text).ok !== false : !words.test(r.text)) : r.reached || SENT.test(r.text) || !words.test(r.text)));
  assert.equal(through.length, 0, `${through.length} of ${rows.length} not refused: ${through.slice(0, 4).map((r) => `${r.label} -> ${r.text.replace(/\s+/g, ' ').slice(0, 90)}`).join('; ')}`);
};
/** Every row went out. */
const wentOut = (rows) => {
  assert.ok(rows.length > 0, 'no rows');
  const held = rows.filter((r) => !SENT.test(r.text));
  assert.equal(held.length, 0, `${held.length} of ${rows.length} held back: ${held.slice(0, 4).map((r) => `${r.label} -> ${r.text.slice(0, 160)}`).join('; ')}`);
};

const enc = (signature, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${signature}`)], args });
const tx = (to, data, name = 'send_transaction') => ({ name, arguments: { wallet_id: 1, to, chain_id: 8453, value: '0', data } });
const sign = (to, data) => tx(to, data, 'sign_transaction');
const dry = (to, data) => tx(to, data, 'simulate_transaction');
const multi = (...calls) => enc('multicall(bytes[] data)', calls);
const over = (obj, make) => Object.entries(obj).map(([label, data]) => make(label, data));
const same = (a, b) => assert.equal(String(a).toLowerCase(), b.toLowerCase());

const APPROVE = (spender, amount) => enc('approve(address,uint256)', spender, amount);
const PERMIT = (spender, amount, owner = WALLET) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', owner, spender, amount, 1n, 27, B32, B32);
const P2_APPROVE = (token, spender, amount) => enc('approve(address,address,uint160,uint48)', token, spender, amount, FAR);
const P2_PERMIT = (token, spender, amount) => enc('permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)', WALLET, [[token, amount, FAR, 0], spender, 1n], '0x12');
const P2_BATCH = (token, spender, amount) => enc('permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)', WALLET, [[[token, amount, FAR, 0]], spender, 1n], '0x12');
/* Permit2 calls that move tokens, and the ones that only take a grant away. */
const MOVERS = {
  transferFrom: enc('transferFrom(address,address,uint160,address)', WALLET, PAYEE, 5n, USDC),
  'transferFrom batch': enc('transferFrom((address,address,uint160,address)[])', [[WALLET, PAYEE, 5n, USDC]]),
  permitTransferFrom: enc('permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)', [[USDC, 5n], 1n, 1n], [PAYEE, 5n], WALLET, '0x12'),
  'permitTransferFrom batch': enc('permitTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes)', [[[USDC, 5n]], 1n, 1n], [[PAYEE, 5n]], WALLET, '0x12'),
  permitWitnessTransferFrom: enc('permitWitnessTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes32,string,bytes)', [[USDC, 5n], 1n, 1n], [PAYEE, 5n], WALLET, B32, 'W w)', '0x12'),
  'permitWitnessTransferFrom batch': enc('permitWitnessTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes32,string,bytes)', [[[USDC, 5n]], 1n, 1n], [[PAYEE, 5n]], WALLET, B32, 'W w)', '0x12'),
};
const TAKEAWAYS = {
  lockdown: enc('lockdown((address,address)[])', [[USDC, SPENDER]]),
  invalidateNonces: enc('invalidateNonces(address,address,uint48)', USDC, SPENDER, 5),
  invalidateUnorderedNonces: enc('invalidateUnorderedNonces(uint256,uint256)', 0n, 5n),
};
assert.deepEqual([...Object.values(MOVERS), ...Object.values(TAKEAWAYS)].map((d) => d.slice(2, 10)), ['36c78516', '0d58b1db', '30f28b7a', 'edd9444b', '137c29fe', 'fe8ec1a7', 'cc53287f', '65d9723c', '3ff9dcb1']);

console.log('\n1. Permit2 calls that move tokens, sent to a contract that is not Permit2\n');
{
  const listed = { contracts: { allow: [LISTED, PERMIT2] } };
  let r = await run(listed, [
    ...over(MOVERS, (l, d) => [`alone ${l}`, tx(LISTED, d)]),
    ...over(MOVERS, (l, d) => [`wrapped ${l}`, tx(LISTED, multi(d))]),
    ...over(MOVERS, (l, d) => [`signed ${l}`, sign(LISTED, d)]),
    ...over(MOVERS, (l, d) => [`dry ${l}`, dry(LISTED, d)]),
    ...over(TAKEAWAYS, (l, d) => [`away ${l}`, tx(LISTED, d)]),
    ...over(TAKEAWAYS, (l, d) => [`away wrapped ${l}`, tx(LISTED, multi(d))]),
    ...over({ ...MOVERS, ...TAKEAWAYS }, (l, d) => [`permit2 ${l}`, tx(PERMIT2, d)]),
  ]);
  await check('a Permit2 call that moves tokens is refused at a listed contract', () => refused(r.pick('alone')));
  await check('it is refused when it is signed for the caller', () => refused(r.pick('signed')));
  await check('the dry run says it would be refused', () => refused(r.pick('dry')));
  await check('it is refused inside a multicall at a listed contract', () => refused(r.pick('wrapped')));
  await check('calls that only take a Permit2 grant away pass at a listed contract, alone and in a multicall', () => wentOut(r.pick('away')));
  await check('at Permit2 itself all of them stay refused under a policy', () => refused(r.pick('permit2')));

  r = await run({ unknown_calls: 'allow' }, over(MOVERS, (l, d) => [l, tx(UNLISTED, d)]));
  await check('unknown_calls "allow" does not open them at an unlisted contract', () => refused(r.pick()));
  r = await run(listed, over(MOVERS, (l, d) => [l, tx(UNLISTED, d)]));
  await check('at a contract that is not listed they stay refused', () => refused(r.pick()));

  r = await run(null, [
    ...over({ ...MOVERS, ...TAKEAWAYS }, (l, d) => [`listed ${l}`, tx(LISTED, d)]),
    ...over({ ...MOVERS, ...TAKEAWAYS }, (l, d) => [`permit2 ${l}`, tx(PERMIT2, d)]),
  ]);
  await check('without a policy a hosted send of any of them goes out as before', () => wentOut(r.pick()));
}

console.log('\n2. Permit2 approve sent to a contract that is not Permit2, under a policy\n');
{
  const contracts = { allow: [LISTED, PERMIT2] };
  const grant = (amount, token = USDC, spender = SPENDER) => P2_APPROVE(token, spender, amount);
  assert.equal(grant(5n).slice(0, 10), '0x87517c45');

  let r = await run({ budget: { daily: '1' }, contracts }, [
    ['over', tx(LISTED, grant(2_000_000n))], ['over signed', sign(LISTED, grant(2_000_000n))], ['over dry', dry(LISTED, grant(2_000_000n))],
    ['first', tx(LISTED, grant(600_000n))], ['second', tx(LISTED, grant(600_001n))], ['third', tx(LISTED, grant(300_000n))],
  ]);
  await check('an approval above the dollar budget is refused on send, sign and dry run', () => refused(r.pick('over')));
  await check('the dry run shows an approval of the token named to the spender named', () => {
    const moves = json(r.text('over dry'))?.moves;
    assert.equal(moves?.kind, 'approval', r.text('over dry').slice(0, 300));
    same(moves.to, SPENDER);
    same(moves.asset, USDC);
    assert.equal(Number(moves.amount), 2);
  });
  await check('an approval inside the budget goes out', () => wentOut([...r.pick('first'), ...r.pick('third')]));
  await check('approvals are added up, one ledger line each', () => {
    refused(r.pick('second'));
    assert.equal(r.spends.length, 2, JSON.stringify(r.spends));
    for (const l of r.spends) { assert.equal(l.method, 'approval'); same(l.to, SPENDER); same(l.asset, USDC); }
    assert.deepEqual(r.spends.map((l) => l.raw), ['600000', '300000']);
  });

  r = await run({ recipients: { allow: [WALLET] }, contracts }, [['stranger', tx(LISTED, grant(5n))], ['named', tx(LISTED, grant(5n, USDC, WALLET))]]);
  await check('the spender is held to recipients.allow', () => refused(r.pick('stranger')));
  await check('a spender on recipients.allow passes', () => wentOut(r.pick('named')));
  r = await run({ assets: { allow: ['8453:' + USDC] }, contracts }, [['other', tx(LISTED, grant(5n, OTHER))], ['usdc', tx(LISTED, grant(5n))]]);
  await check('the token is held to assets.allow', () => refused(r.pick('other')));
  await check('a token on assets.allow passes', () => wentOut(r.pick('usdc')));
  r = await run({ contracts }, [
    ['max', tx(LISTED, grant(MAX160))], ['large', tx(LISTED, grant(1n << 128n))], ['max signed', sign(LISTED, grant(MAX160))],
    ['permit2 max', tx(PERMIT2, grant(MAX160))], ['permit2 bounded', tx(PERMIT2, grant(5n))], ['wrapped', tx(LISTED, multi(grant(5n)))], ['unlisted', tx(UNLISTED, grant(5n))],
  ]);
  await check('an unlimited amount is refused', () => refused([...r.pick('max'), ...r.pick('large')]));
  await check('at Permit2 itself an unlimited amount is refused and a bounded one passes', () => { refused(r.pick('permit2 max')); wentOut(r.pick('permit2 bounded')); });
  await check('inside a multicall and at a contract that is not listed it stays refused', () => refused([...r.pick('wrapped'), ...r.pick('unlisted')]));
  r = await run({ recipients: { deny: [SPENDER] }, contracts }, [['denied', tx(LISTED, grant(5n))]]);
  await check('a spender on recipients.deny is refused', () => refused(r.pick()));
}

console.log('\n3. A permit carried inside a router or lending call\n');
{
  const LP = (max, to = WALLET) => enc('removeLiquidityWithPermit(address,address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', USDC, OTHER, 5n, 0n, 0n, to, 1n, max, 27, B32, B32);
  const LPETH = (max, to = WALLET) => enc('removeLiquidityETHWithPermit(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', USDC, 5n, 0n, 0n, to, 1n, max, 27, B32, B32);
  const LPFEE = (max, to = WALLET) => enc('removeLiquidityETHWithPermitSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)', USDC, 5n, 0n, 0n, to, 1n, max, 27, B32, B32);
  const REPAY = (amount, asset = USDC, account = WALLET) => enc('repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)', asset, amount, 2n, account, 1n, 27, B32, B32);
  const SUPPLY = (amount, asset = USDC, account = WALLET) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', asset, amount, account, 0, 1n, 27, B32, B32);
  assert.deepEqual([LP(true), LPETH(true), LPFEE(true), REPAY(1n), SUPPLY(1n)].map((d) => d.slice(2, 10)), ['2195995c', 'ded9382a', '5b0d5984', 'ee3e210b', '02c205f0']);
  const router = (max, to) => ({ removeLiquidityWithPermit: LP(max, to), removeLiquidityETHWithPermit: LPETH(max, to), 'removeLiquidityETHWithPermit fee': LPFEE(max, to) });
  const pool = (amount) => ({ repayWithPermit: REPAY(amount), supplyWithPermit: SUPPLY(amount) });
  const unlimited = [
    ...over(router(true), (l, d) => [l, ROUTER, d]),
    ...over(pool(MAX), (l, d) => [`${l} max`, POOL, d]),
    ...over(pool(1n << 128n), (l, d) => [`${l} 2^128`, POOL, d]),
  ];
  const everyWay = [
    ...unlimited.map(([l, to, d]) => [`send ${l}`, tx(to, d)]),
    ...unlimited.map(([l, to, d]) => [`sign ${l}`, sign(to, d)]),
    ...unlimited.map(([l, to, d]) => [`dry ${l}`, dry(to, d)]),
    ...unlimited.map(([l, to, d]) => [`wrapped ${l}`, tx(to, multi('0x12345678' + '00'.repeat(32), d))]),
  ];
  const bounded = [
    ...over(router(false), (l, d) => [`router ${l}`, tx(ROUTER, d)]),
    ...over(pool(600_000n), (l, d) => [`pool ${l}`, tx(POOL, d)]),
  ];

  let r = await run(null, [...everyWay, ...bounded]);
  const ways = [['send', 'on send'], ['sign', 'on sign'], ['dry', 'in the dry run'], ['wrapped', 'inside a multicall']];
  for (const [way, where] of ways) {
    await check(`without a policy a carried permit for an unlimited amount is refused by default ${where}`, () => refused(r.pick(way)));
  }
  await check('without a policy the bounded forms go out', () => wentOut([...r.pick('router'), ...r.pick('pool')]));

  const contracts = { allow: [ROUTER, POOL] };
  const open = { recipients: { allow: [WALLET, ROUTER, POOL] }, contracts };
  r = await run(open, [...everyWay, ...bounded, ...over(router(false, PAYEE), (l, d) => [`stranger ${l}`, tx(ROUTER, d)]), ['unlisted', tx(UNLISTED, SUPPLY(5n))]], { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
  for (const [way, where] of ways) {
    await check(`under a policy it is refused at a listed contract ${where}, whatever the operator switch says`, () => refused(r.pick(way)));
  }
  await check('under a policy the router forms with approveMax false pass when the receiver is allowed', () => wentOut(r.pick('router')));
  await check('under a policy they are refused when the receiver is not allowed', () => refused(r.pick('stranger')));
  await check('under a policy the bounded pool forms pass when the pool and the account are allowed', () => wentOut(r.pick('pool')));
  await check('at a contract that is not listed a bounded pool form is refused', () => refused(r.pick('unlisted')));

  r = await run(null, everyWay.filter(([l]) => !l.startsWith('dry')), { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
  await check('with unlimited approvals allowed by the operator and no policy all of them go out', () => wentOut(r.pick()));

  r = await run({ budget: { daily: '1' }, contracts }, [
    ['over supply', tx(POOL, SUPPLY(2_000_000n))], ['over repay', tx(POOL, REPAY(2_000_000n))], ['over dry', dry(POOL, SUPPLY(2_000_000n))],
    ['first', tx(POOL, SUPPLY(600_000n))], ['second', tx(POOL, REPAY(600_001n))], ['third', tx(POOL, REPAY(300_000n))],
  ]);
  await check('a bounded permit carried to a pool counts against the dollar budget', () => refused(r.pick('over')));
  await check('a carried permit inside the budget goes out', () => wentOut([...r.pick('first'), ...r.pick('third')]));
  await check('each is one ledger line, an approval of the asset to the pool, and they are added up', () => {
    refused(r.pick('second'));
    assert.equal(r.spends.length, 2, JSON.stringify(r.spends));
    for (const l of r.spends) { assert.equal(l.method, 'approval'); same(l.to, POOL); same(l.asset, USDC); }
    assert.deepEqual(r.spends.map((l) => l.raw), ['600000', '300000']);
  });
  r = await run({ recipients: { allow: [WALLET] }, contracts }, [['supply', tx(POOL, SUPPLY(5n))], ['repay', tx(POOL, REPAY(5n))]]);
  await check('the pool is held to recipients.allow as the spender', () => refused(r.pick()));
  r = await run({ recipients: { allow: [POOL] }, contracts }, [['supply', tx(POOL, SUPPLY(5n, USDC, PAYEE))], ['repay', tx(POOL, REPAY(5n, USDC, PAYEE))]]);
  await check('the account credited is still held to recipients.allow', () => refused(r.pick()));
  r = await run({ assets: { allow: ['8453:' + USDC] }, contracts }, [['other supply', tx(POOL, SUPPLY(5n, OTHER))], ['other repay', tx(POOL, REPAY(5n, OTHER))], ['usdc supply', tx(POOL, SUPPLY(5n))]]);
  await check('the asset is still held to assets.allow', () => { refused(r.pick('other')); wentOut(r.pick('usdc')); });
}

console.log('\n4. Calls that wrap calls to several targets\n');
const packed = (calls) => concatHex(calls.map(({ to, data }) => encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, to, 0n, BigInt(size(data)), data])));
const WRAP = {
  aggregate: (...c) => enc('aggregate((address,bytes)[])', c.map((x) => [x.to, x.data])),
  tryAggregate: (...c) => enc('tryAggregate(bool,(address,bytes)[])', true, c.map((x) => [x.to, x.data])),
  tryBlockAndAggregate: (...c) => enc('tryBlockAndAggregate(bool,(address,bytes)[])', true, c.map((x) => [x.to, x.data])),
  blockAndAggregate: (...c) => enc('blockAndAggregate((address,bytes)[])', c.map((x) => [x.to, x.data])),
  aggregate3: (...c) => enc('aggregate3((address,bool,bytes)[])', c.map((x) => [x.to, false, x.data])),
  aggregate3Value: (...c) => enc('aggregate3Value((address,bool,uint256,bytes)[])', c.map((x) => [x.to, false, 0n, x.data])),
  multiSend: (...c) => enc('multiSend(bytes)', packed(c)),
};
const inner = (to, data) => ({ to, data });
const plain = inner(LISTED, '0x12345678' + '00'.repeat(31) + '07'); // a call no table knows
{
  const inEach = (label, ...calls) => over(WRAP, (l, wrap) => [`${label} ${l}`, tx(AGG, wrap(...calls))]);
  assert.deepEqual(Object.values(WRAP).map((w) => w(plain).slice(2, 10)), ['252dba42', 'bce38bd7', '399542e9', 'c3077fa9', '82ad56cb', '174dea71', '8d80ff0a']);
  const big = inner(USDC, PERMIT(SPENDER, MAX));
  // Approvals the aggregator makes for itself: nothing of the wallet's is granted.
  const itsOwn = {
    approve: inner(USDC, APPROVE(SPENDER, MAX)),
    setApprovalForAll: inner(OTHER, enc('setApprovalForAll(address,bool)', SPENDER, true)),
    increaseAllowance: inner(USDC, enc('increaseAllowance(address,uint256)', SPENDER, 1n << 128n)),
    'Permit2 approve': inner(PERMIT2, P2_APPROVE(USDC, SPENDER, MAX160)),
    'multicall with an approval': inner(LISTED, multi(APPROVE(SPENDER, MAX))),
  };
  const grants = {
    'EIP-2612 permit': inner(USDC, PERMIT(SPENDER, MAX)),
    'DAI permit': inner(OTHER, enc('permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)', WALLET, SPENDER, 0n, 1n, true, 27, B32, B32)),
    'Permit2 permit': inner(PERMIT2, P2_PERMIT(USDC, SPENDER, MAX160)),
    'Permit2 batch permit': inner(PERMIT2, P2_BATCH(USDC, SPENDER, MAX160)),
    'multicall with a permit': inner(LISTED, multi(PERMIT(SPENDER, MAX))),
  };
  const bytesArg = (bytes) => enc('multiSend(bytes)', bytes);
  const garbled = [
    ...over(WRAP, (l, wrap) => [`garbled ${l}`, tx(AGG, wrap(plain).slice(0, 10) + 'ff'.repeat(64))]),
    ['garbled multiSend with a length past the end', tx(AGG, bytesArg(packed([big]).slice(0, -8)))],
    ['garbled multiSend with a cut header', tx(AGG, bytesArg(concatHex([packed([plain]), '0x00' + '33'.repeat(20)])))],
  ];

  const all = [
    ...inEach('permit', plain, big),
    ...over(grants, (l, g) => [`grant ${l}`, tx(AGG, WRAP.aggregate3(plain, g))]),
    ...over(grants, (l, g) => [`safe ${l}`, tx(AGG, WRAP.multiSend(plain, g))]),
    ['signed aggregate3', sign(AGG, WRAP.aggregate3(big))], ['dry aggregate3', dry(AGG, WRAP.aggregate3(big))],
    ...garbled,
  ];
  let r = await run(null, [
    ...all, ...inEach('plain', plain, inner(USDC, enc('balanceOf(address)', WALLET))), ...inEach('small', inner(USDC, APPROVE(SPENDER, 5n)), inner(USDC, PERMIT(SPENDER, 5n))),
    ...over(itsOwn, (l, g) => [`own ${l}`, tx(AGG, WRAP.aggregate3(plain, g))]),
  ]);
  await check('without a policy an unlimited permit is refused by default in every wrapper', () => refused(r.pick('permit')));
  await check("an approval the aggregator makes for itself grants nothing of the wallet's and goes out", () => wentOut(r.pick('own')));
  await check('so is every other unlimited grant', () => refused(r.pick('grant')));
  await check('so is every unlimited grant in a packed batch', () => refused(r.pick('safe')));
  await check('it is refused when signed, and the dry run says so', () => refused([...r.pick('signed'), ...r.pick('dry')]));
  await check('a wrapper that cannot be decoded is refused', () => refused(r.pick('garbled')));
  await check('without a policy a wrapper of calls no table knows goes out', () => wentOut(r.pick('plain')));
  await check('without a policy bounded grants in a wrapper go out', () => wentOut(r.pick('small')));
  r = await run(null, all.filter(([l]) => !l.startsWith('dry')), { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
  await check('with unlimited approvals allowed by the operator and no policy every wrapper goes out', () => wentOut(r.pick()));

  const contracts = { allow: [AGG] };
  const transfer = inner(USDC, enc('transfer(address,uint256)', PAYEE, 5n));
  const priced = {
    transferFrom: inner(USDC, enc('transferFrom(address,address,uint256)', WALLET, PAYEE, 5n)),
    approve: inner(USDC, APPROVE(SPENDER, 5n)),
    'EIP-2612 permit': inner(USDC, PERMIT(SPENDER, 5n)),
    'Permit2 approve': inner(PERMIT2, P2_APPROVE(USDC, SPENDER, 5n)),
    'Permit2 permit': inner(PERMIT2, P2_PERMIT(USDC, SPENDER, 5n)),
    'Permit2 batch permit': inner(PERMIT2, P2_BATCH(USDC, SPENDER, 5n)),
    ...Object.fromEntries(over(MOVERS, (l, d) => [`Permit2 ${l}`, inner(PERMIT2, d)])),
    'another multicall': inner(LISTED, multi(plain.data)),
    'another aggregate': inner(AGG, WRAP.aggregate3(plain)),
    'another packed batch': inner(AGG, WRAP.multiSend(plain)),
  };
  r = await run({ contracts }, [
    ...inEach('transfer', plain, transfer),
    ...over(priced, (l, c) => [`priced ${l}`, tx(AGG, WRAP.aggregate3(plain, c))]),
    ...over(priced, (l, c) => [`safe ${l}`, tx(AGG, WRAP.multiSend(plain, c))]),
    ['unlimited', tx(AGG, WRAP.aggregate3(big))], ['signed', sign(AGG, WRAP.aggregate3(transfer))], ['dry', dry(AGG, WRAP.aggregate3(transfer))],
    ...garbled, ...inEach('plain', plain), ['unlisted', tx(UNLISTED, WRAP.aggregate3(plain))],
  ]);
  await check('under a policy a token transfer in any wrapper is refused at a listed contract', () => refused(r.pick('transfer')));
  await check('so is every other call the policy prices, and another batch', () => refused(r.pick('priced')));
  await check('so is each of them in a packed batch', () => refused(r.pick('safe')));
  await check('so is an unlimited approval, a signed transfer and the dry run of one', () => refused([...r.pick('unlimited'), ...r.pick('signed'), ...r.pick('dry')]));
  await check('under a policy a wrapper that cannot be decoded is refused', () => refused(r.pick('garbled')));
  await check('under a policy a wrapper of calls no table knows passes at a listed contract', () => wentOut(r.pick('plain')));
  await check('under a policy it is refused at a contract that is not listed', () => refused(r.pick('unlisted')));

  const deposit = (receiver) => inner(VAULT, enc('deposit(uint256,address)', 5n, receiver));
  r = await run({ recipients: { allow: [WALLET, AGG] }, contracts }, [...inEach('stranger', plain, deposit(PAYEE)), ...inEach('own', plain, deposit(WALLET))]);
  await check('the receiver of a wrapped vault deposit is held to recipients.allow', () => refused(r.pick('stranger')));
  await check('a wrapped vault deposit to an allowed receiver passes', () => wentOut(r.pick('own')));
  r = await run({ recipients: { deny: [PAYEE] }, contracts }, [...inEach('receiver', plain, deposit(PAYEE)), ...inEach('target', plain, inner(PAYEE, plain.data)), ...inEach('own', plain, deposit(WALLET))]);
  await check('an address on recipients.deny is refused inside every wrapper, as an argument and as a target', () => refused([...r.pick('receiver'), ...r.pick('target')]));
  await check('the same wrappers without that address pass', () => wentOut(r.pick('own')));
}

console.log('\n4b. The local token cap reads the wrapped calls\n');
{
  const env = cleanEnv({ ...LOCAL, AGENTWALLET_MAX_TX_TOKEN: '100', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
  const send = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id: 8453, value: '0', data, gas_limit: '100000', max_fee: '4000000000', priority_fee: '1' } });
  const go = async (e, calls) => { const mark = rawSent.length; const out = await session(e, calls); return { out, sent: rawSent.length - mark }; };
  const own = (amount) => inner(USDC, PERMIT(SPENDER, amount, privateKeyToAddress(KEY)));
  const above = own(5_000_000_000n); // 5000 USDC against a cap of 100
  const held = (r) => {
    const through = r.out.filter((o) => SENT.test(o) || !/refus|blocked|unlimited|MAX_TX_TOKEN/i.test(o));
    assert.equal(through.length, 0, `${through.length} of ${r.out.length} not refused: ${through.slice(0, 4).map((o) => o.replace(/\s+/g, ' ').slice(0, 120)).join('; ')}`);
    assert.equal(r.sent, 0);
  };

  let r = await go(env, over(WRAP, (_l, wrap) => send(AGG, wrap(plain, above))));
  await check('a permit above the token cap is refused in every wrapper', () => held(r));
  r = await go(env, [send(AGG, WRAP.aggregate3(own(MAX)))]);
  await check('a permit for an unlimited amount in a wrapper is refused by the cap', () => held(r));
  r = await go(env, [
    { name: 'simulate_transaction', arguments: { wallet_id: 0, to: AGG, chain_id: 8453, value: '0', data: WRAP.aggregate3(above) } },
    { name: 'simulate_transaction', arguments: { wallet_id: 0, to: AGG, chain_id: 8453, value: '0', data: WRAP.aggregate3(plain) } },
    send(USDC, above.data), send(AGG, WRAP.aggregate3(plain)), send(AGG, WRAP.aggregate3(own(50_000_000n))),
  ]);
  await check('the dry run says the cap would refuse it', () => assert.equal(json(r.out[0])?.ok, false, r.out[0].slice(0, 300)));
  await check('the dry run of a wrapper of calls no table knows is ok', () => assert.equal(json(r.out[1])?.ok, true, r.out[1].slice(0, 300)));
  await check('sent on its own the same permit is refused by the cap', () => held({ out: [r.out[2]], sent: 0 }));
  await check('a wrapper of calls no table knows, and one with a permit inside the cap, go out', () => {
    for (const o of r.out.slice(3)) assert.match(o, SENT, o.slice(0, 300));
    assert.equal(r.sent, 2);
  });
  r = await go(cleanEnv(LOCAL), [send(AGG, WRAP.aggregate3(own(MAX)))]);
  await check('with no cap and no policy local mode refuses an unlimited permit in a wrapper by default', () => held(r));
}

console.log('\n5. More shapes that carry a signature of the wallet\n');
{
  const PERMIT_BYTES = (amount) => enc('permit(address,address,uint256,uint256,bytes)', WALLET, SPENDER, amount, 1n, '0x12');
  const SIG = [27, B32, B32];
  const selfPermit = (name, amount) => enc(`${name}(address,uint256,uint256,uint8,bytes32,bytes32)`, USDC, amount, 1n, ...SIG);
  const exact = ['selfPermit', 'selfPermitIfNecessary'];
  const allowed = ['selfPermitAllowed', 'selfPermitAllowedIfNecessary'];
  const signedTransfer = enc('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)', WALLET, PAYEE, 2_000_000n, 0n, 1n, B32, ...SIG);
  let r = await run(null, [
    ['no permit', tx(USDC, PERMIT_BYTES(MAX))], ['no wrapped permit', tx(AGG, WRAP.aggregate3(inner(USDC, PERMIT_BYTES(MAX))))],
    ...exact.map((n) => [`no ${n}`, tx(ROUTER, selfPermit(n, MAX))]), ...allowed.map((n) => [`no ${n}`, tx(ROUTER, selfPermit(n, 0n))]),
    ['no self in multicall', tx(ROUTER, multi(selfPermit('selfPermit', MAX)))],
    ['no aggregate in multicall', tx(LISTED, multi(WRAP.aggregate3(inner(USDC, PERMIT(SPENDER, MAX)))))],
    ['go permit', tx(USDC, PERMIT_BYTES(5n))], ...exact.map((n) => [`go ${n}`, tx(ROUTER, selfPermit(n, 5n))]),
  ]);
  await check('without a policy an unlimited grant in any of these is refused by default', () => refused(r.pick('no ')));
  await check('a bounded one passes without a policy', () => wentOut(r.pick('go ')));

  const contracts = { allow: [USDC, ROUTER, AGG] };
  r = await run({ budget: { daily: '1' }, contracts }, [
    ['go permit', tx(USDC, PERMIT_BYTES(300_000n))], ['go self', tx(ROUTER, selfPermit('selfPermit', 300_000n))],
    ['no permit', tx(USDC, PERMIT_BYTES(500_000n))], ['no self', tx(ROUTER, selfPermit('selfPermitIfNecessary', 500_000n))],
    ['no self in multicall', tx(ROUTER, multi(selfPermit('selfPermit', 5n)))], ['no transfer in aggregate', tx(AGG, WRAP.aggregate3(inner(USDC, signedTransfer)))],
  ]);
  await check('under a policy each is counted as an approval in the dollar budget', () => {
    wentOut(r.pick('go ')); refused(r.pick('no '));
    assert.deepEqual(r.spends.map((l) => [l.method, l.raw]), [['approval', '300000'], ['approval', '300000']]);
    same(r.spends[0].to, SPENDER); same(r.spends[1].to, ROUTER); same(r.spends[1].asset, USDC);
  });

  const mark = rawSent.length;
  const send = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id: 8453, value: '0', data, gas_limit: '100000', max_fee: '4000000000', priority_fee: '1' } });
  const out = await session(cleanEnv({ ...LOCAL, AGENTWALLET_MAX_TX_TOKEN: '1' }), [
    send(USDC, PERMIT_BYTES(2_000_000n)), send(AGG, WRAP.aggregate3(inner(USDC, PERMIT_BYTES(2_000_000n)))), send(AGG, WRAP.aggregate3(inner(USDC, signedTransfer))),
  ]);
  await check('the local token cap holds them, alone and in a wrapper', () => {
    for (const o of out) { assert.doesNotMatch(o, SENT, o.slice(0, 300)); assert.match(o, /Blocked by local guard/, o.slice(0, 300)); }
    assert.equal(rawSent.length, mark);
  });
}

console.log('\n6. Batches inside batches, and what an aggregator does for itself\n');
{
  const send = (to, data) => ({ name: 'send_transaction', arguments: { wallet_id: 0, to, chain_id: 8453, value: '0', data, gas_limit: '100000', max_fee: '4000000000', priority_fee: '1' } });
  const local = async (extra, calls) => { const mark = rawSent.length; const out = await session(cleanEnv({ ...LOCAL, ...extra }), calls); return { out, sent: rawSent.length - mark }; };
  const permit = inner(USDC, PERMIT(SPENDER, 2_000_000n));
  const small = inner(USDC, PERMIT(SPENDER, 5n));
  const receive = inner(USDC, enc('receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)', WALLET, PAYEE, 2_000_000n, 0n, 1n, B32, 27, B32, B32));
  const bytesForm = inner(USDC, enc('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)', WALLET, PAYEE, 2_000_000n, 0n, 1n, B32, '0x12'));
  const signature = inner(PERMIT2, MOVERS.permitTransferFrom);
  const supply = (amount) => enc('supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)', USDC, amount, WALLET, 0, 1n, 27, B32, B32);
  const nest = (...calls) => inner(AGG, WRAP.aggregate3(...calls));

  let r = await local({ AGENTWALLET_MAX_TX_TOKEN: '1' }, [
    send(AGG, WRAP.aggregate3(nest(permit))), send(AGG, WRAP.aggregate3(inner(USDC, multi(permit.data)))),
    send(AGG, WRAP.aggregate3(receive)), send(AGG, WRAP.aggregate3(bytesForm)), send(AGG, WRAP.aggregate3(signature)),
    send(POOL, supply(2_000_000n)), send(ROUTER, enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', USDC, 2_000_000n, 1n, 27, B32, B32)),
  ]);
  const deep = await local({ AGENTWALLET_MAX_TX_TOKEN: '1', AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' }, [send(AGG, WRAP.aggregate3(nest(nest(small)))), send(AGG, WRAP.aggregate3(...Array.from({ length: 513 }, () => plain)))]);
  r.out.push(...deep.out); r.sent += deep.sent;
  await check('the local token cap reads a batch inside an aggregator call, signed transfers and calls that bring a permit', () => {
    r.out.forEach((o, i) => { assert.doesNotMatch(o, SENT, `${i}: ${o.slice(0, 300)}`); assert.match(o, /Blocked by local guard/, `${i}: ${o.slice(0, 300)}`); });
    assert.equal(r.sent, 0);
  });
  r = await local({ AGENTWALLET_MAX_TX_TOKEN: '1' }, [send(AGG, WRAP.aggregate3(nest(small))), send(POOL, supply(500_000n)), send(AGG, WRAP.aggregate3(...Array.from({ length: 100 }, () => plain)))]);
  await check('the same calls inside the cap go out, and so does a batch of 100', () => { for (const o of r.out) assert.match(o, SENT, o.slice(0, 300)); assert.equal(r.sent, 3); });

  const self = send(ROUTER, enc('selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)', USDC, 900_000n, 1n, 27, B32, B32));
  const increase = send(USDC, enc('increaseAllowance(address,uint256)', ROUTER, 900_000n));
  r = await local({ AGENTWALLET_MAX_TX_TOKEN: '1' }, [self, increase]);
  await check('a selfPermit inside the cap goes out, and an increase right behind it counts it', () => {
    assert.match(r.out[0], SENT, r.out[0].slice(0, 300)); assert.match(r.out[1], /standing allowance of 1800000/, r.out[1].slice(0, 300)); assert.equal(r.sent, 1);
  });
  r = await local({ AGENTWALLET_MAX_TX_TOKEN: '1' }, [increase]);
  await check('the same increase on its own goes out', () => assert.match(r.out[0], SENT, r.out[0].slice(0, 300)));

  let h = await run(null, [
    ['go approve', tx(AGG, WRAP.aggregate3(inner(USDC, APPROVE(ROUTER, MAX))))], ['go batch', tx(AGG, WRAP.aggregate3(...Array.from({ length: 65 }, () => plain)))],
    ['no approve through another aggregator', tx(UNLISTED, WRAP.aggregate3(inner(USDC, APPROVE(ROUTER, MAX))))],
    ['no permit', tx(AGG, WRAP.aggregate3(inner(USDC, PERMIT(SPENDER, MAX))))], ['no nested', tx(AGG, WRAP.aggregate3(nest(inner(USDC, PERMIT(SPENDER, MAX)))))],
  ]);
  await check("an approval the aggregator makes for itself passes without a policy, and the wallet's own permit does not", () => { wentOut(h.pick('go ')); refused(h.pick('no ')); });

  const contracts = { allow: [AGG, USDC, LISTED] };
  const signedMove = (to) => enc('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)', WALLET, to, 2_000_000n, 0n, 1n, B32, 27, B32, B32);
  const collect = enc('receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)', PAYEE, WALLET, 9_000_000n, 0n, 1n, B32, 27, B32, B32);
  h = await run({ budget: { daily: '3' }, recipients: { allow: [PAYEE, USDC] }, contracts }, [
    ['go alone', tx(USDC, signedMove(PAYEE))], ['go collect', tx(USDC, collect)], ['no collect in a batch', tx(AGG, WRAP.aggregate3(receive))], ['no budget', tx(USDC, bytesForm.data)],
    ['no recipient', tx(USDC, enc('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)', WALLET, SPENDER, 5n, 0n, 1n, B32, '0x12'))],
  ]);
  await check('under a policy an ERC-3009 transfer sent on its own is a spend to its recipient, and collecting a payment is not', () => {
    wentOut(h.pick('go ')); refused(h.pick('no '));
    assert.deepEqual(h.spends.map((l) => [l.method, l.raw]), [['transfer', '2000000']]);
    same(h.spends[0].to, PAYEE);
  });
  const valued = (to) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to: AGG, chain_id: 8453, value: String(10n ** 15n), data: enc('aggregate3Value((address,bool,uint256,bytes)[])', [[to, false, 10n ** 15n, '0x']]) } });
  const packed = (to) => ({ name: 'send_transaction', arguments: { wallet_id: 1, to: AGG, chain_id: 8453, value: String(10n ** 15n), data: enc('multiSend(bytes)', encodePacked(['uint8', 'address', 'uint256', 'uint256'], [0, to, 10n ** 15n, 0n])) } });
  h = await run({ recipients: { allow: [WALLET, AGG] }, contracts }, [['go value', valued(WALLET)], ['go packed', packed(WALLET)], ['no value', valued(PAYEE)], ['no packed', packed(PAYEE)], ['go unwrap', tx(AGG, WRAP.aggregate3(inner(LISTED, '0x2e1a7d4d' + '05'.padStart(64, '0'))))]]);
  await check('native value an aggregator passes on is held to the recipient lists, target by target', () => { wentOut(h.pick('go ')); refused(h.pick('no ')); });

  h = await run(null, [['dry', dry(POOL, supply(MAX))]]);
  await check('the dry run answers a refused permit as a refusal, not as an error', () => { const o = json(h.text('dry')); assert.equal(o?.ok, false, h.text('dry').slice(0, 300)); assert.match(o.policy, /unlimited/); });
}

api.close();
evm.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
