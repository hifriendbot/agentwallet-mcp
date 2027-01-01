/**
 * 1.14.50 regression tests of AGENTWALLET_MAX_TX_TOKEN and AGENTWALLET_MAX_TX_NATIVE.
 *
 * A. transfer at a contract with no usable decimals() answer is refused under
 *    the token cap, as transferFrom and approve are.
 * B. Every signed NFT approval is refused under the token cap: the ERC-4494
 *    permit with its signature as bytes, and both permits of the Uniswap V4
 *    position manager.
 * C. A signed call at a contract whose decimals nobody vouches for counts as
 *    one of the chain's coin, whatever that contract answers to decimals().
 * D. A permit the wallet signed, sent to such a contract, is refused under the
 *    token cap: the contract can pass it on to another token.
 *
 * Every mock is on 127.0.0.1; the key is a throwaway.
 *
 * Run: node test/audit-11450-caps.test.mjs
 * (AGW_TEST_INDEX names another build/index.js to run it against.)
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, keccak256, parseAbiItem, toFunctionSelector } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = process.env.AGW_TEST_INDEX || fileURLToPath(new URL('../build/index.js', import.meta.url));
const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const CHAIN = 59144; // no L1 fee oracle, no coin contract
const BASE = 8453;
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // in the registry, 6 decimals
const CELO = 42220;
const CELO_COIN = '0x471EcE3750Da237f93B8E339c536989b8978a438';
const ARC = 5042;
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const OTHER = '0x1111111111111111111111111111111111111111'; // an aggregator that is not Multicall3
const PLAIN = '0x3333333333333333333333333333333333333333'; // declines decimals(): an old collection, a router, a forwarder
const PAYEE = '0x5555555555555555555555555555555555555555';
const SPENDER = '0x7777777777777777777777777777777777777777';
const TOKEN = '0x000000000000000000000000000000000000e001'; // a real token of 6 decimals, in no registry
const B32 = '0x' + '11'.repeat(32);
const SIG = [27, B32, '0x' + '22'.repeat(32)];
const BYTES = '0x' + '11'.repeat(65);
const FAR = 9999999999n;
const ONE = 10n ** 18n;
const CAP = 1000000n; // 1 token at 6 decimals

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const multi = (...c) => enc('multicall(bytes[])', c);
const agg = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const transfer = (n) => enc('transfer(address,uint256)', PAYEE, n);
const transferFrom = (n) => enc('transferFrom(address,address,uint256)', OWN, PAYEE, n);
const approve = (n) => enc('approve(address,uint256)', SPENDER, n);
const increase = (n) => enc('increaseAllowance(address,uint256)', SPENDER, n);
const permit = (n, owner = OWN) => enc('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', owner, SPENDER, n, FAR, ...SIG);
const permitBytes = (n, owner = OWN) => enc('permit(address,address,uint256,uint256,bytes)', owner, SPENDER, n, FAR, BYTES);
const daiPermit = (allowed, holder = OWN) => enc('permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)', holder, SPENDER, 0n, FAR, allowed, ...SIG);
const authorization = (kind, n, from = OWN) => enc(`${kind}WithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)`, from, PAYEE, n, 0n, FAR, B32, ...SIG);
const authorizationBytes = (kind, n, from = OWN) => enc(`${kind}WithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)`, from, PAYEE, n, 0n, FAR, B32, BYTES);
/* The signed approvals of NFTs. */
const nftPermit = enc('permit(address,uint256,uint256,uint8,bytes32,bytes32)', SPENDER, 42n, FAR, ...SIG);
const nftPermitBytes = enc('permit(address,uint256,uint256,bytes)', SPENDER, 42n, FAR, BYTES);
const nftPermitV4 = enc('permit(address,uint256,uint256,uint256,bytes)', SPENDER, 42n, FAR, 0n, BYTES);
const permitForAll = (approved, owner = OWN) => enc('permitForAll(address,address,bool,uint256,uint256,bytes)', owner, SPENDER, approved, FAR, 0n, BYTES);

const REVERT = { error: { code: 3, message: 'execution reverted', data: '0x' } };
/** What decimals() answers at some addresses. The rest decline it. */
const at = (n) => `0x00000000000000000000000000000000000000d${n}`;
const SAYS = {
  [TOKEN]: { result: '0x' + word(6) },
  [at(1)]: { result: '0x' + word(77) },
  [at(2)]: { result: '0x' + word(24) },
  [at(3)]: { result: '0x1234' },
  [at(4)]: { error: { code: -32005, message: 'limit exceeded' } },
  [at(5)]: { error: { code: -32000, message: 'invalid opcode: INVALID' } },
  [at(6)]: { result: '0x' + word(0) },
  [at(7)]: { result: '0x' + word(18) },
  [at(8)]: { result: '0x' + word(18) },
};

/** One server and one node per run; the calls go one after another. */
async function run(calls, { env = {}, chain = CHAIN } = {}) {
  const sent = [];
  const node = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const one = (m) => {
        const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
        switch (m.method) {
          case 'eth_chainId': return ok('0x' + chain.toString(16));
          case 'eth_getTransactionCount': return ok('0x' + (3 + sent.length).toString(16));
          case 'eth_getBalance': return ok('0x' + (10n ** 21n).toString(16));
          case 'eth_estimateGas': return ok('0x5208');
          case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
          case 'eth_getBlockByNumber': return ok({ number: '0x1', baseFeePerGas: '0xf4240', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
          case 'eth_getCode': return ok('0x');
          case 'eth_sendRawTransaction': { const hash = keccak256(m.params[0]); sent.push(hash); return ok(hash); }
          case 'eth_call': {
            const data = String(m.params[0]?.data || '');
            if (data.startsWith('0x313ce567')) return { jsonrpc: '2.0', id: m.id, ...(SAYS[String(m.params[0].to).toLowerCase()] ?? REVERT) };
            if (data.startsWith('0xdd62ed3e') || data.startsWith('0x70a08231')) return ok('0x' + word(0));
            return ok(chain === BASE ? '0x' + word(0) : '0x'); // the L1 fee oracle of Base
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
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_API_URL: 'http://127.0.0.1:9', [`AGENTWALLET_RPC_${chain}`]: `http://127.0.0.1:${node.address().port}/`, ...env });
  const child = spawn(process.execPath, [INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(line); pending.get(m.id)?.(m); pending.delete(m.id); } catch { /* not a message */ } }
  });
  const gone = new Promise((_, reject) => child.on('exit', () => reject(new Error(`the server stopped: ${stderr.slice(-400)}`))));
  gone.catch(() => {});
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); return Promise.race([p, gone]); };
  const out = [];
  try {
    await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    for (const [to, data, tool = 'send_transaction'] of calls) {
      const before = sent.length;
      const r = await ask('tools/call', { name: tool, arguments: { wallet_id: 0, to, chain_id: chain, value: '0', data } });
      out.push({ sent: sent.length > before, text: String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)) });
    }
  } finally {
    child.kill();
    node.closeAllConnections?.();
    node.close();
  }
  return out;
}
const went = (r) => assert.equal(r.sent, true, r.text.slice(0, 500));
const refused = (r, ...why) => { assert.equal(r.sent, false, `it went out: ${r.text.slice(0, 300)}`); for (const w of why) assert.match(r.text, w); };
/** Runs both maps in one server: those of `bad` have to be refused for their reasons, those of `good` go out. */
async function judge(bad, good, options) {
  const r = await run([...Object.values(bad).map((b) => b[0]), ...Object.values(good)], options);
  let i = 0;
  for (const [name, [, ...why]] of Object.entries(bad)) { const x = r[i++]; await check(`refused: ${name}`, () => refused(x, ...why)); }
  for (const name of Object.keys(good)) { const x = r[i++]; await check(`control, goes out: ${name}`, () => went(x)); }
}
const OVER = /exceeds AGENTWALLET_MAX_TX_TOKEN/;
const UNLIMITED = { AGENTWALLET_ALLOW_UNLIMITED_APPROVAL: '1' };
const OPEN = { ...UNLIMITED, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' };

console.log('\nA. transfer where decimals() gives no usable answer\n');
{
  const env = { AGENTWALLET_MAX_TX_TOKEN: '1000' };
  const odd = {
    'decimals() is 77': [at(1), /above 18/], 'decimals() is 24': [at(2), /above 18/], 'the decimals() answer is short': [at(3), /32-byte word/],
    'the node will not answer decimals()': [at(4), /Retry if the node was unavailable/], 'decimals() ends in an invalid opcode': [at(5), /no usable reply/],
  };
  const OLD_NFT = /NFT contracts that predate ERC-721/;
  await judge({
    ...Object.fromEntries(Object.entries(odd).map(([name, [to, why]]) => [`transfer of 42 where ${name}`, [[to, transfer(42n)], why, OLD_NFT, /AGENTWALLET_TOKEN_DECIMALS/]])),
    'the same in a multicall': [[at(1), multi(transfer(42n))], OLD_NFT],
    'the same in an aggregator that may act for the wallet': [[OTHER, agg([at(4), transfer(42n)])], OLD_NFT],
    'transferFrom there, in the words for it': [[at(1), transferFrom(42n)], /ERC-721 uses this selector for an NFT approval or transfer/],
    'transfer where decimals() reverts': [[PLAIN, transfer(42n)], /declines decimals\(\)/, OLD_NFT],
    'a transfer above the cap at a token of 6': [[TOKEN, transfer(1001n * CAP)], OVER],
  }, {
    'transfer at a token of 6 decimals in no registry': [TOKEN, transfer(1000n * CAP)],
    'transfer at a token of 18': [at(7), transfer(1000n * ONE)],
    'transfer at a token of 0': [at(6), transfer(1000n)],
    'a transfer that Multicall3 makes for itself': [MULTICALL3, agg([at(1), transfer(42n)])],
    'a transfer in another aggregator at a token': [OTHER, agg([TOKEN, transfer(CAP)], [at(7), transfer(ONE)])],
  }, { env });
  let r = await run([[at(2), transfer(1000n * 10n ** 24n)], [at(4), transfer(1000n * ONE)], [at(2), transfer(1001n * 10n ** 24n)]], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${at(2)}=24,${CHAIN}:${at(4)}=18` } });
  await check('control: a token whose decimals the operator pinned is priced at them, whatever it or the node answers', () => { went(r[0]); went(r[1]); refused(r[2], OVER); });
  r = await run([[at(1), transfer(42n)], [at(4), transfer(42n)], [at(1), transfer(1001n)]], { env: { ...env, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
  await check('control: the operator can let it through, and the number is then held to the cap', () => { went(r[0]); went(r[1]); refused(r[2], OVER); });
  r = await run([[at(1), transfer(42n)], [at(4), transfer(42n)]]);
  await check('control: with no cap it goes out', () => r.forEach(went));
}

console.log('\nB. The signed approvals of NFTs\n');
{
  await check('the selectors are those of the functions', () => assert.deepEqual(
    ['permit(address,uint256,uint256,uint8,bytes32,bytes32)', 'permit(address,uint256,uint256,bytes)', 'permit(address,uint256,uint256,uint256,bytes)', 'permitForAll(address,address,bool,uint256,uint256,bytes)'].map((s) => toFunctionSelector(`function ${s}`)),
    ['0x7ac2ff7b', '0x745a41bc', '0x0f5730f1', '0x3aea60f0']));
  const NFT = /is an NFT approval or transfer/;
  const capped = { env: { AGENTWALLET_MAX_TX_TOKEN: '1000', ...UNLIMITED } };
  const grants = { 'an NFT permit in parts': nftPermit, 'an NFT permit with the signature as bytes': nftPermitBytes, 'a V4 position permit': nftPermitV4, 'a V4 permitForAll': permitForAll(true) };
  await judge(Object.fromEntries(Object.entries(grants).flatMap(([name, d]) => [
    [name, [[PLAIN, d], NFT]], [`${name}, in a multicall`, [[PLAIN, multi(d)], NFT]],
    [`${name}, in Multicall3`, [[MULTICALL3, agg([PLAIN, d])], NFT]], [`${name}, in another aggregator`, [[OTHER, agg([PLAIN, d])], NFT]],
  ])), {
    'a permitForAll that takes the grant away': [PLAIN, permitForAll(false)],
    'a permitForAll that another account signed': [PLAIN, permitForAll(true, PAYEE)],
    'an ordinary contract call': [PLAIN, '0x12345678'],
  }, capped);
  let r = await run([[PLAIN, permitForAll(true).slice(0, 10 + 64 * 2 + 10)]], capped);
  await check('a permitForAll cut short before its flag is refused', () => refused(r[0], /is an NFT approval or transfer|is truncated/));
  r = await run(Object.values(grants).map((d) => [PLAIN, d]), { env: { AGENTWALLET_MAX_TX_TOKEN: '1000', ...OPEN } });
  await check('control: the operator can let them through', () => r.forEach(went));
  r = await run(Object.values(grants).map((d) => [PLAIN, d]), { env: UNLIMITED });
  await check('control: with no cap they go out', () => r.forEach(went));
}

console.log('\nC. Signed calls and the native cap, on chains whose coin has a token contract\n');
{
  const COIN = /through the coin's token contract.*exceeds AGENTWALLET_MAX_TX_NATIVE \(1\)/;
  const WHY = /AGENTWALLET_TOKEN_DECIMALS/;
  const env = { AGENTWALLET_MAX_TX_NATIVE: '1', ...UNLIMITED };
  const signed = {
    'an EIP-2612 permit': (n, o) => permit(n, o), 'an EIP-2612 permit in bytes form': (n, o) => permitBytes(n, o), 'a DAI-style permit': (n, o) => daiPermit(n > 0n, o),
    transferWithAuthorization: (n, o) => authorization('transfer', n, o), 'transferWithAuthorization in bytes form': (n, o) => authorizationBytes('transfer', n, o),
    receiveWithAuthorization: (n, o) => authorization('receive', n, o), 'receiveWithAuthorization in bytes form': (n, o) => authorizationBytes('receive', n, o),
  };
  const two = 2n * ONE;
  for (const [says, to] of [['18', at(7)], ['77', at(1)], ['nothing', PLAIN]]) {
    await judge(Object.fromEntries(Object.entries(signed).map(([name, f]) => [`${name} where decimals() is ${says}`, [[to, f(two)], COIN, WHY]])),
      Object.fromEntries(Object.entries(signed).map(([name, f]) => [`${name} there that another account signed`, [to, f(two, PAYEE)]])), { env, chain: CELO });
  }
  await judge({
    'one where the node will not say': [[at(4), permit(two)], COIN],
    'one in Multicall3': [[MULTICALL3, agg([at(7), permit(two)])], COIN],
    'one in a multicall of the forwarder': [[at(7), multi(permit(two))], COIN],
    'two forwarders that pass the cap together': [[MULTICALL3, agg([at(7), permit(ONE / 2n)], [at(8), permit(ONE / 2n + 1n)])], COIN],
    'a permit at the contract of the coin': [[CELO_COIN, permit(two)], COIN],
  }, {
    'a permit inside the cap': [at(7), permit(ONE)],
    'a permit of 0 and a DAI-style one that takes the grant away': [MULTICALL3, agg([at(7), permit(0n)], [at(7), daiPermit(false)])],
    'a transfer of another token': [at(7), transfer(1000n * ONE)],
    'an approval of another token': [at(7), approve(1000n * ONE)],
    'an increase of an allowance of another token': [at(7), increase(1000n * ONE)],
  }, { env, chain: CELO });
  const dry = await run([[at(7), permit(two), 'simulate_transaction'], [at(7), permit(ONE), 'simulate_transaction']], { env, chain: CELO });
  await check('simulate_transaction gives the same answer', () => { assert.match(dry[0].text, COIN); assert.match(dry[1].text, /"token_cap": ?"ok"/); });
  let r = await run([[at(7), permit(1000n * ONE)], [at(7), daiPermit(true)], [at(7), authorization('transfer', 1000n * ONE)]], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CELO}:${at(7)}=18` }, chain: CELO });
  await check('control: at a token whose decimals the operator pinned they are not counted', () => r.forEach(went));
  r = await run([[at(7), permit(CAP + 1n)], [at(7), permit(CAP)]], { env, chain: ARC });
  await check('on a chain that shows its coin at 6 decimals the amount is read at 6', () => { refused(r[0], COIN); went(r[1]); });
  r = await run([[at(7), permit(1000n * ONE)]], { env, chain: CHAIN });
  await check('control: on a chain whose coin has no token contract nothing is counted', () => went(r[0]));
  r = await run([[at(7), permit(two)], [PLAIN, permit(two)]], { chain: CELO });
  await check('control: with no cap they go out', () => r.forEach(went));
}

console.log('\nD. A permit the wallet signed and the token cap\n');
{
  const env = { AGENTWALLET_MAX_TX_TOKEN: '1' };
  const WHY = [/EIP-2612 permit/, /AGENTWALLET_TOKEN_DECIMALS/, /AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1/, /approve/];
  await judge({
    'one unit at 18 decimals, where the contract answers 18': [[at(7), permit(ONE)], ...WHY],
    'the same with the signature as bytes': [[at(7), permitBytes(ONE)], ...WHY],
    'a small one': [[at(7), permit(CAP)], ...WHY],
    'one where decimals() is declined': [[PLAIN, permit(1n)], ...WHY],
    'one in a multicall': [[at(7), multi(permit(ONE))], ...WHY],
    'one in Multicall3': [[MULTICALL3, agg([at(7), permit(ONE)])], ...WHY],
    'one in another aggregator': [[OTHER, agg([at(7), permit(ONE)])], /EIP-2612 permit/, /which may run it as the wallet/],
    'two forwarders in one batch': [[MULTICALL3, agg([at(7), permit(ONE)], [at(8), permit(ONE)])], ...WHY],
    'a permit cut short': [[at(7), permit(ONE).slice(0, 10 + 64 * 2 + 20)], /truncated/],
  }, {
    'a permit of 0, which takes the allowance away': [at(7), permit(0n)],
    'a permit that another account signed for this wallet': [at(7), permit(ONE, PAYEE)],
    'the same in bytes form and in Multicall3': [MULTICALL3, agg([at(7), permitBytes(ONE, PAYEE)], [at(8), permit(ONE, PAYEE)])],
    'an approve at a token in no registry': [TOKEN, approve(CAP)],
    'a transfer there': [TOKEN, transfer(CAP)],
  }, { env });
  let r = await run([[at(7), permit(2n * ONE, PAYEE)], [at(7), permit(ONE), 'simulate_transaction'], [at(7), permit(0n), 'simulate_transaction']], { env });
  await check('control: one that another account signed is still held to the cap', () => refused(r[0], OVER));
  await check('simulate_transaction gives the same answer', () => { assert.match(r[1].text, /EIP-2612 permit.*AGENTWALLET_TOKEN_DECIMALS/); assert.match(r[2].text, /"token_cap": ?"ok"/); });
  r = await run([[TOKEN, permit(CAP)], [TOKEN, permitBytes(CAP)], [TOKEN, permit(CAP + 1n)], [MULTICALL3, agg([TOKEN, permit(CAP)], [TOKEN, permit(1n)])]], { env: { ...env, AGENTWALLET_TOKEN_DECIMALS: `${CHAIN}:${TOKEN}=6` } });
  await check('control: at a token whose decimals the operator pinned it is held to the cap', () => { went(r[0]); went(r[1]); refused(r[2], OVER); refused(r[3], /brings what this batch moves or approves/); });
  r = await run([[BASE_USDC, permit(CAP)], [BASE_USDC, permit(CAP + 1n)]], { env, chain: BASE });
  await check('control: and so it is at a token of the registry', () => { went(r[0]); refused(r[1], OVER); });
  r = await run([[at(7), permit(ONE)], [at(7), permit(2n * ONE)]], { env: { ...env, AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS: '1' } });
  await check('control: with unknown token calls allowed it is priced at what the contract answers', () => { went(r[0]); refused(r[1], OVER); });
  r = await run([[at(7), permit(1000n * ONE)], [PLAIN, permit(1000n * ONE)]]);
  await check('control: with no cap it goes out', () => r.forEach(went));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
