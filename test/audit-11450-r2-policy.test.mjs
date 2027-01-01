/**
 * 1.14.50 regression tests for the spend policy, second file. Each section
 * has controls that held before.
 *
 * A. The bytes a priced call passes on to its recipient or spender are held to
 *    recipients.deny and contracts.deny.
 * B. The two signed approvals of the Uniswap V4 position manager are read as
 *    the NFT approval and the operator grant they are.
 * C. A Permit2 permit inside a Universal Router call is refused when it names
 *    another spender than that router.
 * D. What Balancer manageUserBalance and a debt-mode Aave flashLoan pay to
 *    another account is a spend, one for each payout.
 * E. simulate_transaction counts the spends of one call together.
 * F. An x402 domain is held to each of name() and version() the token answers.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway. AGW_TEST_BUILD names
 * another build folder to run against.
 *
 * Run: node test/audit-11450-r2-policy.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { domainSeparator, encodeAbiParameters, encodeFunctionData, keccak256, parseAbiItem, parseAbiParameters } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;

const INDEX = process.env.AGW_TEST_BUILD ? join(process.env.AGW_TEST_BUILD, 'index.js') : fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11450r-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const WALLET = '0x1111111111111111111111111111111111111111'; // the hosted wallet
const BASE = 8453;
const CELO = 42220;
const CELO_COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438';
const DENIED = '0xdededededededededededededededededededede';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const WETH = '0x4200000000000000000000000000000000000006';
const NONE = '0x7777777777777777777777777777777777777777'; // declines decimals()
const POOL = '0x3333333333333333333333333333333333333333'; // the listed protocol contract
const SPENDER = '0x4444444444444444444444444444444444444444';
const PAYEE = '0x5555555555555555555555555555555555555555';
const ONE = 10n ** 18n;
const USD = 10n ** 6n;
const FAR = 9999999999n;

/* Tokens listed for x402, and what each answers. */
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const text = (s) => encodeAbiParameters([{ type: 'string' }], [s]);
const NAMED = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; // name() and no version()
const VERSIONED = '0xabababababababababababababababababababab'; // version() and no name()
const RENAMED = '0xacacacacacacacacacacacacacacacacacacacac'; // name(), and a DOMAIN_SEPARATOR() made with another name
const SPELLED = '0xaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae'; // name(), and an eip712Domain() with another name
const SALTED = '0xafafafafafafafafafafafafafafafafafafafaf'; // the same with a salt in its domain
const BOTH = '0xbabababababababababababababababababababa'; // both, and a DOMAIN_SEPARATOR() made with others
const BUSY = '0xbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'; // the node does not answer for its DOMAIN_SEPARATOR()
const SILENT = '0xadadadadadadadadadadadadadadadadadadadad'; // neither
const spelled = (fields, at) => encodeAbiParameters(parseAbiParameters('bytes1, string, string, uint256, address, bytes32, uint256[]'), [fields, 'Signing Name', '1', BigInt(BASE), at, '0x' + '00'.repeat(32), []]);
const SIX = { '0x313ce567': '0x' + word(6) };
const TOKENS = {
  [NAMED]: { ...SIX, '0x06fdde03': text('Real Token') },
  [VERSIONED]: { ...SIX, '0x54fd4d50': text('3') },
  [RENAMED]: { ...SIX, '0x06fdde03': text('New Name'), '0x3644e515': domainSeparator({ domain: { name: 'Old Name', version: '1', chainId: BASE, verifyingContract: RENAMED } }) },
  [SPELLED]: { ...SIX, '0x06fdde03': text('Display Name'), '0x84b0196e': spelled('0x0f', SPELLED) },
  [SALTED]: { ...SIX, '0x06fdde03': text('Display Name'), '0x84b0196e': spelled('0x1f', SALTED) },
  [BOTH]: { ...SIX, '0x06fdde03': text('Shown'), '0x54fd4d50': text('9'), '0x3644e515': domainSeparator({ domain: { name: 'Signed', version: '1', chainId: BASE, verifyingContract: BOTH } }) },
  [BUSY]: { ...SIX, '0x06fdde03': text('Shown'), '0x3644e515': 'busy' },
  [SILENT]: SIX,
};

/* An endpoint that asks for a payment. Its path holds the token, the name and the version it declares. */
const shop = createServer((req, res) => {
  req.resume();
  const [, asset, name, version] = req.url.split('/').map(decodeURIComponent);
  res.setHeader('content-type', 'application/json');
  if (req.headers['x-payment'] || req.headers['payment-signature']) return res.end('{"delivered":true}');
  res.statusCode = 402;
  res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset, payTo: PAYEE, maxTimeoutSeconds: 300, extra: { name, version } }] }));
});
await new Promise((r) => shop.listen(0, '127.0.0.1', r));

/* The hosted API. */
let signed = 0;
let authorized = 0;
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const body = json(raw) || {};
    const path = req.url.split('?')[0];
    const reply = (o, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (req.method === 'POST' && path === '/wallets/1/send') { signed++; return reply({ tx_hash: '0x' + (0xb000 + signed).toString(16).padStart(64, '0'), chain_id: body.chain_id }); }
    if (req.method === 'POST' && path === '/wallets/1/sign') { signed++; return reply({ raw_tx: '0x02ab' }); }
    if (path === '/wallets/1/x402/authorize') { authorized++; return reply({ signature: '0x' + 'ab'.repeat(65) }); }
    const named = TOKENS[String(body.to).toLowerCase()];
    if (path === '/eth-call' && named) { const a = named[String(body.data).slice(0, 10)]; return a === 'busy' ? reply({ error: 'bad gateway' }, 502) : a ? reply({ result: a }) : reply({ error: 'execution reverted' }, 400); }
    if (path === '/eth-call') return [NONE, POOL].includes(String(body.to).toLowerCase()) ? reply({ error: 'execution reverted' }, 400) : reply({ result: '0x' + word(18) });
    if (path === '/wallets/1') return reply({ id: 1, address: WALLET });
    reply({});
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));

/* A node for local mode: the chain is in the path. */
const node = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const chain = Number(req.url.split('/')[1]);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      switch (m.method) {
        case 'eth_chainId': return ok('0x' + chain.toString(16));
        case 'eth_getTransactionCount': return ok('0x0');
        case 'eth_getCode': return ok('0x');
        case 'eth_getBalance': return ok('0x' + (10n ** 24n).toString(16));
        case 'eth_estimateGas': return ok('0x186a0');
        case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
        case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
        case 'eth_sendRawTransaction': return ok(keccak256(m.params[0]));
        case 'eth_call': {
          if (!String(m.params[0]?.data || '').startsWith('0x313ce567')) return ok('0x');
          return [NONE, POOL].includes(String(m.params[0]?.to).toLowerCase()) ? { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } } : ok('0x' + word(18));
        }
        default: return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } };
      }
    };
    const msg = JSON.parse(raw);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => node.listen(0, '127.0.0.1', r));

let runs = 0;
/** One server; the calls go one after another. Returns their texts and the spends on the ledger. */
async function run(mode, chain, policy, calls, env = {}) {
  const n = ++runs;
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0' }, mode === 'hosted'
    ? { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' }
    : { AGENTWALLET_API_URL: 'http://127.0.0.1:9', AGENTWALLET_PRIVATE_KEY: KEY, [`AGENTWALLET_RPC_${chain}`]: `http://127.0.0.1:${node.address().port}/${chain}/` }, env);
  const ledger = join(dir, `ledger-${n}.jsonl`);
  if (policy) {
    writeFileSync(join(dir, `policy-${n}.json`), JSON.stringify({ version: 1, ...policy }));
    Object.assign(e, { AGENTWALLET_POLICY: join(dir, `policy-${n}.json`), AGENTWALLET_LEDGER: ledger });
  }
  const child = spawn(process.execPath, mode === 'hosted' ? ['--import', PRELOAD, INDEX] : [INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const m = json(buf.slice(0, i)); buf = buf.slice(i + 1); if (m) { pending.get(m.id)?.(m); pending.delete(m.id); } }
  });
  const exited = new Promise((r) => child.on('exit', r));
  const gone = exited.then(() => { throw new Error(`the server stopped: ${stderr.slice(-400)}`); });
  gone.catch(() => {});
  const ask = (method, params) => { const k = ++id; const p = new Promise((r) => pending.set(k, r)); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: k, method, params }) + '\n'); return Promise.race([p, gone]); };
  const out = [];
  try {
    await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    for (const [to, data, { value = '0', tool = 'send_transaction', args } = {}] of calls) {
      const r = await ask('tools/call', { name: tool, arguments: args ?? { wallet_id: 1, to, chain_id: chain, value, data } });
      out.push(String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)));
    }
  } finally {
    child.kill();
    await exited;
  }
  const all = existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(json) : [];
  return { out, spends: all.filter((l) => l.kind === 'spend'), voids: all.filter((l) => l.kind === 'void').length };
}
const went = (t) => assert.match(t, /"tx_hash": ?"0x/, t.slice(0, 500));
const refused = (t, why) => { assert.doesNotMatch(t, /"tx_hash"|"raw_tx"/, `it went out: ${t.slice(0, 200)}`); assert.match(t, why, t.slice(0, 600)); };

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const multi = (...c) => enc('multicall(bytes[])', c);
const transfer = (n, to = PAYEE) => enc('transfer(address,uint256)', to, n);
const sim = { tool: 'simulate_transaction' };
const lines = (r) => r.spends.map((l) => [String(l.asset).toLowerCase(), l.raw, l.usd, String(l.to).toLowerCase()]);
const MAX160 = (1n << 160n) - 1n;
const SIGNATURE = '0x' + '11'.repeat(65);

/* Each passes `bytes` on to `to`. */
const PASSES = {
  transferAndCall: (to, bytes) => [USDC, enc('transferAndCall(address,uint256,bytes)', to, USD, bytes)],
  approveAndCall: (to, bytes) => [USDC, enc('approveAndCall(address,uint256,bytes)', to, USD, bytes)],
  'ERC-223 transfer': (to, bytes) => [USDC, enc('transfer(address,uint256,bytes)', to, USD, bytes)],
  'ERC-777 send': (to, bytes) => [USDC, enc('send(address,uint256,bytes)', to, USD, bytes)],
  'ERC-777 operatorSend': (to, bytes, me) => [USDC, enc('operatorSend(address,address,uint256,bytes,bytes)', me, to, USD, bytes, '0x')],
  transferFromAndCall: (to, bytes, me) => [USDC, enc('transferFromAndCall(address,address,uint256,bytes)', me, to, USD, bytes)],
  'ERC-721 safeTransferFrom': (to, bytes, me) => [NONE, enc('safeTransferFrom(address,address,uint256,bytes)', me, to, 42n, bytes)],
  'ERC-1155 safeTransferFrom': (to, bytes, me) => [NONE, enc('safeTransferFrom(address,address,uint256,uint256,bytes)', me, to, 42n, 1n, bytes)],
  'ERC-1155 safeBatchTransferFrom': (to, bytes, me) => [NONE, enc('safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', me, to, [42n], [1n], bytes)],
};
const PASS_SELECTORS = ['4000aea0', 'cae9ca51', 'be45fd62', '9bd9bbc6', '62ad1b83', 'c1d34b89', 'b88d4fde', 'f242432a', '2eb2c2d6'];

/* The signed approvals of NFTs. */
const v4Permit = (who) => enc('permit(address,uint256,uint256,uint256,bytes)', who, 42n, FAR, 1n, SIGNATURE);
const v4PermitAll = (owner, who, on) => enc('permitForAll(address,address,bool,uint256,uint256,bytes)', owner, who, on, FAR, 1n, SIGNATURE);
const v3Permit = (who) => enc('permit(address,uint256,uint256,uint8,bytes32,bytes32)', who, 42n, FAR, 27, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32));

/* Universal Router calls. */
const params = (types, ...values) => encodeAbiParameters(parseAbiParameters(types), values);
const permit = (spender, amount) => params('((address,uint160,uint48,uint48),address,uint256), bytes', [[USDC, amount, 9999999999, 0], spender, FAR], SIGNATURE);
const permits = (spender, ...amounts) => params('((address,uint160,uint48,uint48)[],address,uint256), bytes', [amounts.map((n) => [USDC, n, 9999999999, 0]), spender, FAR], SIGNATURE);
const swapIn = params('address, uint256, uint256, bytes, bool', '0x0000000000000000000000000000000000000001', USD, 1n, `${USDC}0001f4${WETH.slice(2)}`, true);
const plan = (commands, inputs) => params('bytes, bytes[]', commands, inputs);
const router = (commands, inputs) => enc('execute(bytes,bytes[],uint256)', commands, inputs, FAR);
const routerNoDeadline = (commands, inputs) => enc('execute(bytes,bytes[])', commands, inputs);
const sentAlone = (spender, amount) => '0x2b67b570' + params('address, ((address,uint160,uint48,uint48),address,uint256), bytes', OWN, [[USDC, amount, 9999999999, 0], spender, FAR], SIGNATURE).slice(2);

/* Balancer and Aave. */
const COIN = '0x0000000000000000000000000000000000000000';
const ops = (...list) => '0x0e8e3e84' + params('(uint8,address,uint256,address,address)[]', list).slice(2);
const FLASH = 'flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)';
const flash = (to, list, owner) => enc(FLASH, to, list.map((x) => x[0]), list.map((x) => x[1]), list.map((x) => x[2]), owner, '0x', 0);

try {
  // The two modes run side by side, one server each; what each has to say is printed when it is done.
  await Promise.all(['local', 'hosted'].map(async (mode) => {
    const said = [];
    const section = (title) => said.push(`\n${title} (${mode})\n`);
    const check = async (name, fn) => { try { await fn(); passed++; said.push(`  PASS  ${name}`); } catch (e) { failed++; said.push(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ')}`); } };
    try {
    const me = mode === 'local' ? OWN : WALLET;

    section('A. The bytes a priced call passes on');
    {
      const names = Object.keys(PASSES);
      const contracts = { allow: [USDC, NONE] };
      const packed = '0x01' + DENIED.slice(2) + 'ff';
      const call = (n, bytes, more) => [...PASSES[n](PAYEE, bytes, me), ...(more ? [more] : [])];
      await check('the selectors are the ones the standards define', () => assert.deepEqual(names.map((n) => call(n, '0x')[1].slice(2, 10)), PASS_SELECTORS));
      let r = await run(mode, BASE, { contracts, recipients: { deny: [DENIED] } }, [...names.map((n) => call(n, '0x' + word(DENIED))), ...names.map((n) => call(n, packed)), call('transferAndCall', packed, sim), [USDC, transfer(1n, DENIED)]]);
      for (const [i, n] of names.entries()) await check(`${n}: an address in recipients.deny is refused in the bytes, as a word and packed`, () => { for (const t of [r.out[i], r.out[i + names.length]]) refused(t, new RegExp(`passes bytes on to ${PAYEE}.*carry ${DENIED}`)); });
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out.at(-2))?.ok, false); assert.match(r.out.at(-2), /passes bytes on/); });
      await check('control: a transfer to that address is refused', () => refused(r.out.at(-1), /denies|denied/));
      await check('nothing was reserved for them', () => assert.equal(r.spends.length, 0));
      r = await run(mode, BASE, { contracts: { ...contracts, deny: [`${BASE}:${DENIED}`, `${CELO}:${SPENDER}`] } }, [...names.map((n) => call(n, packed)), ...names.map((n) => call(n, SPENDER))]);
      await check('an address in contracts.deny of the chain is refused the same way', () => r.out.slice(0, names.length).forEach((t) => refused(t, /passes bytes on/)));
      await check('control: one denied on another chain is not', () => r.out.slice(names.length).forEach(went));
      r = await run(mode, BASE, { contracts, recipients: { deny: [DENIED, COIN] } }, [...names.map((n) => call(n, '0x' + word(me))), ...names.map((n) => call(n, '0x')), ...names.map((n) => call(n, '0x' + word(7)))]);
      await check("control: with the wallet's own address, with nothing and with a number in the bytes each goes out, where the zero address is denied as well", () => r.out.forEach(went));
      // A batch hands on its bytes, and not its ids, amounts and list lengths.
      const LOW = '0x0000000000000000000000000000000000000001';
      const batch = (id, bytes) => [NONE, enc('safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', me, PAYEE, [id], [1n], bytes)];
      const inId = BigInt(DENIED + '0'.repeat(24));
      const lost = [NONE, batch(1n, '0x')[1].replace(word(0x120), word(0xffff))];
      r = await run(mode, BASE, { contracts, recipients: { deny: [DENIED, LOW] } }, [batch(1n, '0x'), batch(inId, '0x'), batch(inId, packed), batch(1n, '0x' + word(LOW)), lost]);
      await check('control: an ERC-1155 batch goes out whose ids, amounts or list lengths look like a denied address', () => r.out.slice(0, 2).forEach(went));
      await check('with one in its bytes it is refused, and so is a batch whose bytes start outside the call', () => { r.out.slice(2, 4).forEach((t) => refused(t, /passes bytes on/)); assert.notEqual(lost[1], batch(1n, '0x')[1]); refused(r.out[4], /do not start inside the call/); });
      r = await run(mode, BASE, null, [call('transferAndCall', packed)]);
      await check('control: with no policy it goes out', () => went(r.out[0]));
    }

    section('B. The signed approvals of the Uniswap V4 position manager');
    {
      await check('the selectors are the ones of the contract', () => assert.deepEqual([v4Permit(SPENDER), v4PermitAll(me, SPENDER, true)].map((c) => c.slice(2, 10)), ['0f5730f1', '3aea60f0']));
      const contracts = { allow: [NONE] };
      let r = await run(mode, BASE, null, [[NONE, v4PermitAll(me, SPENDER, true)], [NONE, multi(v4PermitAll(me, SPENDER, true))], [NONE, enc('setApprovalForAll(address,bool)', SPENDER, true)], [NONE, v4PermitAll(me, SPENDER, true), sim],
        [NONE, v4PermitAll(me, SPENDER, false)], [NONE, multi(v4PermitAll(me, SPENDER, false))], [NONE, v4Permit(SPENDER)], [NONE, v3Permit(SPENDER)], [NONE, multi(v4Permit(SPENDER))]]);
      await check('with no policy a signed operator grant is refused by default, alone and in a multicall', () => r.out.slice(0, 2).forEach((t) => refused(t, /unlimited approval.*refused by default/)));
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[3])?.ok, false); assert.match(r.out[3], /refused by default/); });
      await check('control: setApprovalForAll is refused the same way', () => refused(r.out[2], /unlimited approval.*refused by default/));
      await check('control: a grant taken away goes out, and so does the approval of one NFT', () => r.out.slice(4).forEach(went));
      r = await run(mode, BASE, null, [[NONE, v4PermitAll(me, SPENDER, true)]], { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
      await check('control: where the operator allows unlimited approvals the grant goes out', () => went(r.out[0]));
      r = await run(mode, BASE, { contracts, recipients: { allow: [me] } }, [[NONE, v4PermitAll(me, me, true)], [NONE, multi(v4PermitAll(me, SPENDER, true))], [NONE, v4Permit(SPENDER)], [NONE, multi(v4Permit(me))], [NONE, v4PermitAll(me, me, false)]]);
      await check('under a policy the grant is refused whoever it names, and both are refused in a multicall', () => { refused(r.out[0], /unlimited approval/); refused(r.out[1], /wraps NFT permitForAll/); refused(r.out[3], /wraps NFT permit /); });
      await check('the spender of the approval of one NFT is held to recipients.allow', () => refused(r.out[2], /recipients\.allow/));
      await check('control: a grant taken away goes out at a listed contract', () => went(r.out[4]));
      r = await run(mode, BASE, { contracts, budget: { daily: '10' } }, [[NONE, v4Permit(SPENDER)], [NONE, v3Permit(SPENDER)]]);
      await check('under a dollar budget the approval of one NFT is refused as the V3 one is', () => r.out.forEach((t) => refused(t, /dollar budget cannot count it/)));
      r = await run(mode, BASE, { contracts }, [[NONE, v4Permit(SPENDER)]]);
      await check('at a listed contract it goes out, and is on the ledger as one token to the spender', () => { went(r.out[0]); assert.deepEqual(lines(r), [[NONE, '1', null, SPENDER]]); });
      r = await run(mode, BASE, { contracts: { deny: [PAYEE] } }, [[NONE, v4Permit(SPENDER)]]);
      await check('with a contract denied on the chain, the contract called has to be named', () => refused(r.out[0], /the signed approval of one NFT .*has not listed in contracts\.allow/));
    }

    section('C. A Permit2 permit inside a Universal Router call');
    {
      const contracts = { allow: [POOL] };
      const good = [
        [POOL, router('0x0a00', [permit(POOL, MAX160), swapIn])], [POOL, routerNoDeadline('0x8a00', [permit(POOL, MAX160), swapIn])], [POOL, router('0x0300', [permits(POOL, MAX160, 5n), swapIn])],
        [POOL, router('0x21', [plan('0x0a00', [permit(POOL, MAX160), swapIn])])], [POOL, router('0x00', [swapIn])],
        [POOL, router('0x23', [params('address, uint256, uint256, address[], uint256[], bool', '0x0000000000000000000000000000000000000001', USD, 1n, [USDC, WETH], [2n], true)])],
      ];
      const bad = [
        [POOL, router('0x0a', [permit(SPENDER, MAX160)])], [POOL, routerNoDeadline('0x000a', [swapIn, permit(SPENDER, MAX160)])], [POOL, router('0x8a', [permit(SPENDER, 1n << 128n)])],
        [POOL, router('0x03', [permits(SPENDER, 5n, MAX160)])], [POOL, router('0x21', [plan('0x0a', [permit(SPENDER, MAX160)])])], [POOL, multi(router('0x0a', [permit(SPENDER, MAX160)]))], [POOL, router('0x2a', [permit(SPENDER, MAX160)])], [POOL, router('0x23', [permits(SPENDER, MAX160)])],
      ];
      const bounded = [[POOL, router('0x0a', [permit(SPENDER, 5n)])], [POOL, router('0x03', [permits(SPENDER, 5n)])]];
      const unread = [[POOL, router('0x21', [plan('0x21', [plan('0x0a', [permit(SPENDER, MAX160)])])])], [POOL, router('0x0a', ['0x1234'])], [POOL, '0x3593564c' + 'ff'.repeat(96)]];
      let r = await run(mode, BASE, null, [...bad, [POOL, sentAlone(SPENDER, MAX160)], [...bad[0], sim], ...good, ...bounded, ...unread]);
      const rest = r.out.slice(bad.length + 2);
      await check('with no policy an unlimited one that names another spender is refused: both forms, the batch, a plan, a multicall', () => r.out.slice(0, bad.length).forEach((t) => refused(t, new RegExp(`unlimited approval of .*to ${SPENDER}`, 'i'))));
      await check('control: the same permit sent on its own is refused', () => refused(r.out[bad.length], /unlimited approval/));
      await check('simulate_transaction gives the same refusal', () => { assert.equal(json(r.out[bad.length + 1])?.ok, false); assert.match(r.out[bad.length + 1], /unlimited approval/); });
      await check('control: a swap goes out with its unlimited permit for the router called, and without one', () => rest.slice(0, good.length).forEach(went));
      await check('control: a bounded one goes out', () => rest.slice(good.length, good.length + 2).forEach(went));
      await check('a call whose permits cannot be read is refused', () => rest.slice(good.length + 2).forEach((t) => refused(t, /could not be decoded into its commands/)));
      r = await run(mode, BASE, { contracts, budget: { daily: '10' } }, [...bad, ...bounded, ...good]);
      await check('under a policy one that names another spender is refused, bounded or not', () => { r.out.slice(0, bad.length).forEach((t) => refused(t, /unlimited approval|which is not that router/)); r.out.slice(bad.length, bad.length + 2).forEach((t) => refused(t, /which is not that router/)); });
      await check('control: at a listed router the swaps go out, and reserve nothing as before', () => { r.out.slice(bad.length + 2).forEach(went); assert.equal(r.spends.length, 0); });
      const nft = (who) => [POOL, router('0x1100', [v3Permit(who), swapIn])];
      r = await run(mode, BASE, { contracts }, [nft(SPENDER), nft(POOL), [POOL, router('0x11', ['0x1234'])]]);
      await check('a signed NFT permit in one is refused under a policy when it names another spender', () => refused(r.out[0], /carries a signed NFT permit to 0x4444444444444444444444444444444444444444/));
      await check('control: for the router itself, or where the input is no permit, the call goes out', () => r.out.slice(1).forEach(went));
      r = await run(mode, BASE, null, [nft(SPENDER)]);
      await check('control: with no policy it goes out', () => went(r.out[0]));
      r = await run(mode, BASE, null, [bad[0], unread[1]], { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' });
      await check('control: where the operator allows unlimited approvals it goes out', () => r.out.forEach(went));
    }

    section('D. Payouts through a list');
    {
      const contracts = { allow: [POOL] };
      const budget = { daily: '10' };
      const usdc = USDC.toLowerCase();
      const big = [
        [POOL, ops([1, USDC, 11n * USD, me, PAYEE])], [POOL, ops([2, USDC, 11n * USD, me, PAYEE])], [POOL, ops([1, USDC, 6n * USD, me, PAYEE], [2, USDC, 6n * USD, me, SPENDER])],
        [POOL, flash(PAYEE, [[USDC, 11n * USD, 2n]], me)], [POOL, flash(PAYEE, [[USDC, 6n * USD, 2n], [USDC, 6n * USD, 1n]], me)],
      ];
      let r = await run(mode, BASE, { budget, contracts }, [...big, [POOL, ops([1, WETH, 1n, me, PAYEE])], [POOL, ops([1, COIN, 1n, me, PAYEE])], [POOL, flash(PAYEE, [[WETH, 1n, 2n]], me)], ...big.map((c) => [...c, sim])]);
      await check('above the budget they are refused, one payout or several together', () => r.out.slice(0, big.length).forEach((t) => refused(t, /budget/)));
      await check('simulate_transaction gives the same answers', () => r.out.slice(-big.length).forEach((t) => { assert.equal(json(t)?.ok, false, t.slice(0, 300)); assert.match(json(t).policy, /budget/); }));
      await check('a token the budget cannot price and the coin are refused', () => r.out.slice(big.length, big.length + 3).forEach((t) => refused(t, /cannot (count|price)/)));
      await check('what was reserved for a refused call is released', () => assert.equal(r.spends.length, r.voids));

      r = await run(mode, BASE, { budget, contracts }, [[POOL, ops([1, USDC, 2n * USD, me, PAYEE], [2, USDC, USD, me, SPENDER], [1, USDC, 50n * USD, me, me])], [POOL, flash(PAYEE, [[USDC, 3n * USD, 2n], [USDC, 90n * USD, 0n]], me)], [POOL, flash(PAYEE, [[USDC, USD, 2n], [USDC, USD, 2n]], me), sim], [USDC, transfer(5n * USD)]]);
      await check('inside the budget they go out, each payout on the ledger to the account it pays, and they add up with a transfer', () => {
        r.out.slice(0, 2).forEach(went);
        assert.deepEqual(lines(r), [[usdc, String(2n * USD), '2', PAYEE], [usdc, String(USD), '1', SPENDER], [usdc, String(3n * USD), '3', PAYEE]]);
        refused(r.out[3], /budget/);
      });
      await check('simulate_transaction lists each payout', () => { const m = json(r.out[2]); assert.equal(m?.policy, 'ok', r.out[2].slice(0, 400)); assert.equal(m.moves.amount, '1.0'); assert.equal(m.moves.also_pays?.length, 1); assert.equal(m.moves.also_pays[0].to, PAYEE); });

      r = await run(mode, BASE, { budget, contracts }, [[POOL, ops([1, USDC, 1000n * USD, me, me])], [POOL, ops([1, WETH, ONE, me, me])], [POOL, ops([0, USDC, 1000n * USD, me, PAYEE])], [POOL, ops([3, USDC, 1000n * USD, me, PAYEE])],
        [POOL, flash(PAYEE, [[USDC, 1000n * USD, 0n], [WETH, ONE, 0n]], me)], [POOL, flash(me, [[USDC, 1000n * USD, 2n]], me)], [POOL, multi(flash(PAYEE, [[USDC, 1000n * USD, 0n]], me))], [POOL, multi(ops([1, USDC, 1000n * USD, me, me]))], [POOL, ops([1, USDC, 1000n * USD, PAYEE, me])]]);
      await check('control: a payout to the wallet itself, the kinds an approval covers and a flash loan that is paid back go out and reserve nothing', () => { r.out.forEach(went); assert.equal(r.spends.length, 0); });

      r = await run(mode, BASE, { budget, contracts }, [[POOL, multi(ops([1, USDC, 1n, me, PAYEE]))], [POOL, multi(flash(PAYEE, [[USDC, 1n, 2n]], me))],
        [POOL, enc(FLASH, PAYEE, [USDC, USDC], [1n, 1n], [2n], me, '0x', 0)], [POOL, '0xab9c4b5d' + word(PAYEE).repeat(5)]]);
      await check('in a multicall they are refused, and so are lists that differ in length or cannot be read', () => { refused(r.out[0], /wraps Balancer manageUserBalance/); refused(r.out[1], /wraps Aave flashLoan/); refused(r.out[2], /differ in length/); refused(r.out[3], /could not be decoded/); });

      r = await run(mode, BASE, { contracts, recipients: { allow: [me, SPENDER] } }, [[POOL, ops([1, USDC, 1n, me, PAYEE])], [POOL, ops([1, USDC, 1n, me, SPENDER])], [POOL, flash(SPENDER, [[USDC, 1n, 2n]], me)]]);
      await check('control: the recipient is held to recipients.allow', () => { refused(r.out[0], /recipients\.allow/); went(r.out[1]); went(r.out[2]); });
      r = await run(mode, BASE, { budget }, [[POOL, ops([1, USDC, 1n, me, PAYEE])]]);
      await check('control: the contract still has to be listed', () => refused(r.out[0], /contracts\.allow/));
      r = await run(mode, CELO, { native_budget: { [CELO]: { daily: '1' } }, contracts }, [[POOL, ops([1, COIN, 2n * ONE, me, PAYEE])], [POOL, ops([1, COIN, ONE / 2n, me, PAYEE])], [POOL, flash(PAYEE, [[CELO_COIN, ONE, 2n]], me)]]);
      await check('the coin of the chain, by the zero address or by its token, is counted by native_budget', () => { refused(r.out[0], /native_budget/); went(r.out[1]); refused(r.out[2], /native_budget/); });
      r = await run(mode, BASE, null, [big[0], big[3]]);
      await check('control: with no policy they go out', () => r.out.forEach(went));
    }

    section('E. One call that makes two spends');
    {
      const [most, rest] = [6n * ONE / 10n, 4n * ONE / 10n];
      const two = (wei) => [CELO_COIN, transfer(most), { value: String(wei) }];
      const dry = (coins) => [CELO_COIN, transfer(most), { value: coins, ...sim }]; // takes the value in coins
      const r = await run(mode, CELO, { native_budget: { [CELO]: { daily: '1' } } }, [dry('0.6'), two(most), dry('0.4'), dry('0.4'), two(rest)]);
      await check('a dry run is refused where the send is, for the two amounts together', () => { refused(r.out[1], /native_budget/); assert.equal(json(r.out[0])?.ok, false, r.out[0].slice(0, 400)); assert.match(json(r.out[0]).policy, /0\.6 already spent in the window/); });
      await check('control: inside the budget it says ok, writes nothing, and the send goes out', () => { assert.equal(json(r.out[2])?.policy, 'ok', r.out[2].slice(0, 400)); assert.equal(json(r.out[3])?.policy, 'ok'); went(r.out[4]); });
    }

    if (mode === 'hosted') {
      section('F. The domain an x402 endpoint declares');
      const url = (...p) => `http://127.0.0.1:${shop.address().port}/${p.map(encodeURIComponent).join('/')}`;
      const at = (...p) => ['quote_x402', 'pay_x402'].map((tool) => ['', '', { tool, args: { url: url(...p), ...(tool === 'pay_x402' ? { wallet_id: 1 } : {}) } }]);
      const env = { AGENTWALLET_AUTOPAY_ASSETS: Object.keys(TOKENS).map((a) => `${BASE}:${a}`).join(',') };
      const before = authorized;
      let r = await run(mode, BASE, null, [...at(NAMED, 'Evil', '9'), ...at(VERSIONED, 'Evil', '9'), ...at(RENAMED, 'Evil', '1'), ...at(SPELLED, 'Evil', '1'), ...at(SPELLED, 'Signing Name', '2'), ...at(SALTED, 'Signing Name', '1'), ...at(BOTH, 'Evil', '9')], env);
      await check('one that contradicts the field the token answers is refused, and nothing is signed', () => {
        assert.equal(authorized, before);
        for (const t of r.out) assert.match(t, /contract reports (the (name|version)|\\?")/, t.slice(0, 400));
        for (const i of [0, 2, 4, 6, 8, 10, 12]) assert.equal(json(r.out[i])?.would_pay, false);
      });
      const busy = await run(mode, BASE, null, at(BUSY, 'Signed', '1'), env);
      await check('where the node does not answer, the refusal says so and does not blame the domain', () => { for (const t of busy.out) { assert.match(t, /could not be read \(.*bad gateway.*call again once the node answers/, t.slice(0, 500)); assert.doesNotMatch(t, /may reject/); } });
      r = await run(mode, BASE, null, [...at(NAMED, 'Real Token', '1'), ...at(VERSIONED, 'Any Name', '3'), ...at(RENAMED, 'Old Name', '1'), ...at(SPELLED, 'Signing Name', '1'), ...at(BOTH, 'Signed', '1'), ...at(SILENT, 'Quiet Token', '1')], env);
      await check('control: one that matches that field, one the domain separator or the eip712Domain() of the token confirms, and one for a token that answers neither are paid', () => {
        for (const [i, t] of r.out.entries()) assert.equal(json(t)?.[i % 2 ? 'payment_made' : 'would_pay'], true, t.slice(0, 500));
      });
    }
    } finally { console.log(said.join('\n')); }
  }));
} finally {
  for (const s of [api, node, shop]) { s.closeAllConnections?.(); s.close(); }
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
