/**
 * 1.14.50 regression tests of the local signers, the token risk verdict and
 * the ledger's writes. Each section has controls for the ordinary use.
 *
 * A. A signed grant of a manager inside Multicall3 is judged by the token cap
 *    as the same call sent alone.
 * B. On a chain the operator added, a contract that cannot be told from the
 *    chain's own coin, because the wallet holds too little of both, counts as
 *    the coin.
 * C. A call cancelled while the signer makes its last request to the node is
 *    not broadcast: the spend is voided and the nonce is used by the next send.
 * D. A max_fee below the base fee is refused before a nonce is taken.
 * E. Tokens are not sent to a Solana address that has nothing on chain and
 *    that no key can stand behind, unless it already holds the token.
 * F. The token risk verdict reads a tax on transfers, gas abuse and GoPlus's
 *    own words, and a record with no security data is not read as low.
 * G. A spend line is flushed to the disk before the reservation returns.
 *
 * Every mock is on 127.0.0.1; the keys are throwaways.
 *
 * Run: node test/audit-11450-r2-local.test.mjs
 * (AGW_TEST_BUILD names another build folder to run it against.)
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import fs, { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Keypair, PublicKey, Transaction } from '@solana/web3.js';
import { encodeFunctionData, keccak256, parseAbiItem, parseTransaction, toFunctionSelector } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 8000) => { for (const end = Date.now() + ms; Date.now() < end;) { if (f()) return true; await sleep(20); } return false; };

const BUILD = process.env.AGW_TEST_BUILD ? resolve(process.env.AGW_TEST_BUILD) : fileURLToPath(new URL('../build', import.meta.url));
const load = (name) => import(pathToFileURL(join(BUILD, name)).href);
const dir = mkdtempSync(join(tmpdir(), 'agw-11450-r2-'));
const KEY = '0x' + '42'.repeat(32); // a throwaway test key
const OWN = privateKeyToAddress(KEY);
const CHAIN = 59144; // no L1 fee oracle, no coin contract
const ADDED = 777123; // a chain only the operator knows
const MULTICALL3 = '0xcA11bde05977b3631167028862bE2a173976CA11';
const COMET = '0x00000000000000000000000000000000000000c1'; // answers decimals(), as a Compound III market does
const MORPHO = '0x00000000000000000000000000000000000000c2'; // declines decimals()
const COIN = '0x00000000000000000000000000000000000000d1'; // the added chain's coin, shown at 6 decimals
const COIN18 = '0x00000000000000000000000000000000000000d2'; // the same at 18
const TOKEN = '0x00000000000000000000000000000000000000d3'; // another token of 6 decimals, of which the wallet holds 50
const EMPTY = '0x00000000000000000000000000000000000000d4'; // another token of 6 decimals, of which it holds none
const PAYEE = '0x5555555555555555555555555555555555555555';
const MANAGER = '0x7777777777777777777777777777777777777777';
const B32 = '0x' + '11'.repeat(32);
const SIG = [27, B32, '0x' + '22'.repeat(32)];
const FAR = 9999999999n;
const ONE = 10n ** 18n;
const UNIT = 1000000n; // one coin at 6 decimals

const enc = (sig, ...args) => encodeFunctionData({ abi: [parseAbiItem(`function ${sig}`)], args });
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const agg = (...c) => enc('aggregate3((address,bool,bytes)[])', c.map(([to, data]) => [to, false, data]));
const approve = (n) => enc('approve(address,uint256)', MANAGER, n);
const transfer = (n) => enc('transfer(address,uint256)', PAYEE, n);
const allowBySig = (allowed = true, owner = OWN) => enc('allowBySig(address,address,bool,uint256,uint256,uint8,bytes32,bytes32)', owner, MANAGER, allowed, 0n, FAR, ...SIG);
const authorize = (allowed = true, owner = OWN) => enc('setAuthorizationWithSig((address,address,bool,uint256,uint256),(uint8,bytes32,bytes32))', [owner, MANAGER, allowed, 0n, FAR], SIG);

const DECIMALS = { [COMET]: 6, [COIN]: 6, [COIN18]: 18, [TOKEN]: 6, [EMPTY]: 6 };
/** A node. `native` is the wallet's balance, `baseFee` what the latest block says, `hold` keeps one request waiting. */
async function startNode(chain, { native = 10n ** 21n, baseFee = 1000000n } = {}) {
  const node = { native, baseFee, sent: [], asked: [], hold: null, held: null };
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', async () => {
      const one = async (m) => {
        const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
        const no = (code, message) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
        node.asked.push(m.method);
        if (node.hold?.(m)) { node.hold = null; await new Promise((r) => { node.held = r; }); }
        switch (m.method) {
          case 'eth_chainId': return ok('0x' + chain.toString(16));
          case 'eth_getTransactionCount': return ok('0x' + (3 + node.sent.length).toString(16));
          case 'eth_getBalance': return ok('0x' + node.native.toString(16));
          case 'eth_estimateGas': return ok('0x5208');
          case 'eth_maxPriorityFeePerGas': case 'eth_gasPrice': return ok('0xf4240');
          case 'eth_getBlockByNumber': return ok({ number: '0x1', ...(node.baseFee === null ? {} : { baseFeePerGas: '0x' + node.baseFee.toString(16) }), timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: B32, parentHash: '0x' + '00'.repeat(32), transactions: [] });
          case 'eth_getCode': return ok('0x');
          case 'eth_sendRawTransaction': { node.sent.push(m.params[0]); return ok(keccak256(m.params[0])); }
          case 'eth_call': {
            const to = String(m.params[0]?.to).toLowerCase();
            const data = String(m.params[0]?.data || '');
            if (data.startsWith('0x313ce567')) return to in DECIMALS ? ok('0x' + word(DECIMALS[to])) : { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } };
            if (data.startsWith('0x70a08231')) return ok('0x' + word(to === COIN ? node.native / 10n ** 12n : to === COIN18 ? node.native : to === TOKEN ? 50n * UNIT : 0n));
            if (data.startsWith('0xdd62ed3e')) return ok('0x' + word(0));
            return ok('0x');
          }
          default: return no(-32601, `mock: ${m.method} not served`);
        }
      };
      const msg = JSON.parse(raw);
      const out = Array.isArray(msg) ? await Promise.all(msg.map(one)) : await one(msg);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(out));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  node.url = `http://127.0.0.1:${server.address().port}/`;
  node.close = () => { server.closeAllConnections?.(); server.close(); };
  return node;
}

/** One server on one node. `send` makes a send_transaction (or another tool) and says whether it went out. */
async function open(chain, { env = {}, ...nodeOptions } = {}) {
  const node = await startNode(chain, nodeOptions);
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_API_URL: 'http://127.0.0.1:9', [`AGENTWALLET_RPC_${chain}`]: node.url, ...env });
  const child = spawn(process.execPath, [join(BUILD, 'index.js')], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  const pending = new Map();
  const write = (m) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(line); pending.get(m.id)?.(m); pending.delete(m.id); } catch { /* not a message */ } }
  });
  const gone = new Promise((_, reject) => child.on('exit', () => reject(new Error(`the server stopped: ${stderr.slice(-400)}`))));
  gone.catch(() => {});
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); write({ id: n, method, params }); return Object.assign(Promise.race([p, gone]), { n }); };
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  write({ method: 'notifications/initialized', params: {} });
  const begin = (to, data, more = {}, tool = 'send_transaction') => ask('tools/call', { name: tool, arguments: { wallet_id: 0, to, chain_id: chain, value: '0', ...(data ? { data } : {}), ...more } });
  return {
    node, begin,
    cancel: (n) => write({ method: 'notifications/cancelled', params: { requestId: n, reason: 'the test cancelled it' } }),
    async send(...args) {
      const before = node.sent.length;
      const r = await begin(...args);
      return { sent: node.sent.length > before, text: String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)) };
    },
    close() { child.kill(); node.close(); },
  };
}
const went = (r) => assert.equal(r.sent, true, r.text.slice(0, 500));
const refused = (r, ...why) => { assert.equal(r.sent, false, `it went out: ${r.text.slice(0, 300)}`); for (const w of why) assert.match(r.text, w); };

console.log('\nA. A signed grant of a manager inside Multicall3\n');
{
  await check('the selectors are those of the functions', () => assert.deepEqual(
    [allowBySig().slice(0, 10), authorize().slice(0, 10)],
    [toFunctionSelector('function allowBySig(address,address,bool,uint256,uint256,uint8,bytes32,bytes32)'), '0x8069218f']));
  const s = await open(CHAIN, { env: { AGENTWALLET_MAX_TX_TOKEN: '100' } });
  const UNPRICED = /refused rather than let through uncapped/;
  const alone = await s.send(COMET, allowBySig());
  await check('control: allowBySig sent to the market itself is refused', () => refused(alone, UNPRICED));
  let r = await s.send(MULTICALL3, agg([COMET, allowBySig()]));
  await check('the same inside Multicall3 is refused', () => refused(r, /0xbb24d994/, UNPRICED, /wrapped in an aggregate call/));
  r = await s.send(MULTICALL3, agg([MULTICALL3, agg([COMET, allowBySig()])]));
  await check('the same one level down is refused', () => refused(r, /0xbb24d994/));
  r = await s.send(MULTICALL3, agg([COMET, allowBySig().slice(0, 10 + 64 * 2 + 10)]));
  await check('one cut short before its flag is refused', () => refused(r, UNPRICED));
  r = await s.send(MULTICALL3, agg([COMET, authorize()]));
  await check('a Morpho authorization aimed at a token contract is refused there too', () => refused(r, /0x8069218f/, UNPRICED));
  const direct = await s.send(MORPHO, authorize());
  const wrapped = await s.send(MULTICALL3, agg([MORPHO, authorize()]));
  await check('control: a Morpho authorization at Morpho has the same answer alone and inside Multicall3', () => { went(direct); went(wrapped); });
  r = await s.send(MULTICALL3, agg([COMET, allowBySig(false)], [COMET, allowBySig(true, PAYEE)], [MORPHO, authorize(false)]));
  await check('control: a grant taken away and one that another account signed go out', () => went(r));
  r = await s.send(MULTICALL3, agg([COMET, '0x12345678'], [TOKEN, transfer(1000n * UNIT)]));
  await check('control: what Multicall3 does for itself goes out', () => went(r));
  s.close();
  const free = await open(CHAIN);
  r = await free.send(MULTICALL3, agg([COMET, allowBySig()]));
  free.close();
  await check('control: with no cap it goes out', () => went(r));
}

console.log('\nB. The coin of an added chain at a balance too small to tell\n');
{
  const env = { AGENTWALLET_MAX_TX_NATIVE: '1' };
  const TOLD = /cannot be told/;
  const OVER = /exceeds AGENTWALLET_MAX_TX_NATIVE \(1\)/;
  const s = await open(ADDED, { env, native: 999999999999n });
  let r = await s.send(COIN, approve(5n * UNIT));
  await check('at a dust balance an approval above the cap is refused', () => refused(r, TOLD, OVER));
  r = await s.send(COIN, approve(UNIT));
  await check('control: an approval inside the cap goes out', () => went(r));
  r = await s.send(COIN, approve(0n));
  await check('control: an approval taken away goes out', () => went(r));
  r = await s.send(TOKEN, approve(5000n * UNIT));
  await check('control: an approval of a token the wallet holds goes out', () => went(r));
  r = await s.send(PAYEE, undefined, { value: '5' });
  await check('control: the coin sent as value goes out', () => went(r));
  s.node.native = 0n;
  r = [await s.send(COIN, approve(5n * UNIT)), await s.send(COIN18, approve(5n * ONE))];
  await check('at no balance at all it is refused, at 6 decimals and at 18', () => r.forEach((x) => refused(x, TOLD, OVER)));
  s.node.native = 2000000000000n;
  r = await s.send(EMPTY, approve(5000n * UNIT));
  await check('control: with two units of the coin, a token the wallet holds none of is told apart', () => went(r));
  r = await s.send(COIN, approve(5n * UNIT));
  await check('control: and the coin is recognised as before', () => refused(r, OVER));
  s.close();

  const policy = join(dir, 'b.json');
  writeFileSync(policy, JSON.stringify({ version: 1, native_budget: { [ADDED]: { daily: '1' } } }));
  const p = await open(ADDED, { env: { AGENTWALLET_POLICY: policy, AGENTWALLET_LEDGER: join(dir, 'b.jsonl') }, native: 5n });
  r = await p.send(COIN, approve(5n * UNIT));
  await check('where native_budget is the one limit, it is refused', () => refused(r, TOLD, /native_budget/));
  r = await p.send(TOKEN, approve(5n * UNIT));
  await check('control: an approval of a token the wallet holds goes out', () => went(r));
  p.close();
  const free = await open(ADDED, { native: 5n });
  r = await free.send(COIN, approve(5n * UNIT));
  free.close();
  await check('control: with no limit it goes out', () => went(r));
}

console.log('\nC. A cancellation during the last request before the signature\n');
{
  const policy = join(dir, 'c.json');
  const file = join(dir, 'c.jsonl');
  writeFileSync(policy, JSON.stringify({ version: 1, native_budget: { [CHAIN]: { daily: '1' } } }));
  const lines = () => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
  const s = await open(CHAIN, { env: { AGENTWALLET_POLICY: policy, AGENTWALLET_LEDGER: file } });
  const whole = [PAYEE, undefined, { value: String(ONE) }]; // the whole budget of the day
  // The signer asks for the chain once more after the nonce was read: that request waits, and the call is cancelled meanwhile.
  let nonceRead = false;
  s.node.hold = (m) => { if (m.method === 'eth_getTransactionCount') nonceRead = true; return nonceRead && m.method === 'eth_chainId'; };
  const call = s.begin(...whole);
  call.catch(() => {}); // a cancelled call is never answered
  const reached = await until(() => s.node.held);
  s.cancel(call.n);
  await sleep(150);
  s.node.held?.();
  await until(() => lines().some((l) => l.kind !== 'spend'));
  await sleep(150);
  await check('nothing is broadcast', () => { assert.ok(reached, 'the request never came'); assert.equal(s.node.sent.length, 0); });
  await check('the spend is voided', () => { const l = lines(); assert.deepEqual(l.map((x) => x.kind), ['spend', 'void']); assert.match(l[1].detail, /cancelled by the client before the transaction was broadcast/); });
  const r = await s.send(...whole);
  await check('the next send has its budget and the same nonce', () => { went(r); assert.equal(parseTransaction(s.node.sent.at(-1)).nonce, 3); });
  s.close();
}

console.log('\nD. max_fee and the base fee\n');
{
  const GWEI = 1000000000n;
  const s = await open(CHAIN, { baseFee: GWEI });
  const pay = (more) => s.send(PAYEE, undefined, { value: '1', ...more });
  let r = [await pay({ max_fee: '0' }), await pay({ max_fee: String(GWEI - 1n) }), await pay({ max_fee: '5', priority_fee: '5' })];
  await check('a max_fee of 0 is refused, with both figures', () => refused(r[0], /max_fee is 0 wei/, /base fee of 1000000000 wei/, /Nothing was signed/));
  await check('so is one just below the base fee', () => { refused(r[1], /max_fee is 999999999 wei/); refused(r[2], /max_fee is 5 wei/); });
  r = [await pay({ max_fee: String(GWEI) }), await pay({ max_fee: String(3n * GWEI), priority_fee: '1' }), await pay({ priority_fee: '1' }), await pay({})];
  await check('control: one at the base fee, one above it and one left out go out', () => r.forEach(went));
  await check('control: the nonces follow each other', () => assert.deepEqual(s.node.sent.map((t) => parseTransaction(t).nonce), [3, 4, 5, 6]));
  for (const [name, fee] of [['is 0', 0n], ['is not in the block', null]]) {
    s.node.baseFee = fee;
    r = [await pay({ max_fee: '1' }), await pay({ max_fee: '0' })];
    await check(`control: where the base fee ${name}, the caller's figure stands`, () => r.forEach(went));
  }
  s.close();
}

console.log('\nE. The recipient of a Solana token send\n');
{
  const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
  const ATA_PROGRAM = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
  const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const ataOf = (owner) => PublicKey.findProgramAddressSync([new PublicKey(owner).toBuffer(), TOKEN_PROGRAM.toBuffer(), new PublicKey(MINT).toBuffer()], ATA_PROGRAM)[0].toBase58();
  const vaultOf = (seed) => PublicKey.findProgramAddressSync([Buffer.from(seed)], new PublicKey('SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf'))[0].toBase58();
  const account = (owner, bytes) => ({ data: [Buffer.alloc(bytes).toString('base64'), 'base64'], executable: false, lamports: 2039280, owner, rentEpoch: 0, space: bytes });
  const tokenAccount = account(TOKEN_PROGRAM.toBase58(), 165);
  const wallet = Keypair.generate().publicKey.toBase58();
  const at = { missing: ataOf(wallet), newVault: vaultOf('new'), holder: vaultOf('holder'), elsewhere: vaultOf('elsewhere'), funded: vaultOf('funded'), quiet: vaultOf('quiet') };
  const ACCOUNTS = {
    [MINT]: account(TOKEN_PROGRAM.toBase58(), 82),
    [ataOf(at.holder)]: tokenAccount, [ataOf(at.quiet)]: tokenAccount,
    [at.funded]: account('11111111111111111111111111111111', 0),
  };
  const OWNERS = { [at.holder]: ataOf(at.holder), [at.elsewhere]: Keypair.generate().publicKey.toBase58() }; // the last keeps the token in an account that is not its associated one
  const sends = [];
  let index = true;
  const rpc = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const { id, method, params } = JSON.parse(raw);
      const context = { slot: 1 };
      const answer = {
        getGenesisHash: () => '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
        getAccountInfo: () => ({ context, value: ACCOUNTS[params[0]] ?? null }),
        getTokenAccountsByOwner: () => (index ? { context, value: OWNERS[params[0]] ? [{ pubkey: OWNERS[params[0]], account: tokenAccount }] : [] } : undefined),
        getMinimumBalanceForRentExemption: () => 2039280,
        getLatestBlockhash: () => ({ context, value: { blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 9 } }),
      }[method]?.();
      res.setHeader('content-type', 'application/json');
      if (method === 'sendTransaction') {
        sends.push(Transaction.from(Buffer.from(params[0], 'base64')));
        return res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32002, message: 'Transaction simulation failed: the mock takes none', data: { err: 'AccountNotFound', logs: [] } } }));
      }
      res.end(JSON.stringify({ jsonrpc: '2.0', id, ...(answer === undefined ? { error: { code: -32601, message: `mock: ${method} not served` } } : { result: answer }) }));
    });
  });
  await new Promise((r) => rpc.listen(0, '127.0.0.1', r));
  process.env.AGENTWALLET_SOLANA_KEY = JSON.stringify(Array.from(Keypair.generate().secretKey));
  process.env.AGENTWALLET_SOLANA_RPC_900 = `http://127.0.0.1:${rpc.address().port}`;
  const { localSplTransfer, localSolTransfer, assertSolanaPayee } = await load('local-solana.js');
  /** Did the send reach the node? The mock takes none, so every send ends in an error. */
  const tries = async (f) => { const before = sends.length; const text = await f().then(() => 'sent', (e) => e.message); return { sent: sends.length > before, text }; };
  const spl = (to) => tries(() => localSplTransfer(MINT, to, '1000', 6, 900));
  const WHY = /not the address of a wallet key.*Nothing was signed/;
  let r = await spl(at.missing);
  await check('a token account that does not exist yet is refused', () => refused(r, WHY));
  r = await spl(at.newVault);
  await check('so is a program address with nothing on chain and none of the token', () => refused(r, WHY, /once it holds some SOL/));
  await check('a quote makes the same reading', async () => { await assert.rejects(assertSolanaPayee(at.missing, 900, MINT), WHY); await assertSolanaPayee(at.holder, 900, MINT); await assertSolanaPayee(wallet, 900, MINT); });
  r = [await spl(wallet), await spl(at.funded)];
  await check('control: a fresh wallet and a vault that holds SOL are sent to', () => r.forEach(went));
  r = [await spl(at.holder), await spl(at.elsewhere)];
  await check('control: so is a vault with no SOL that holds the token, in its associated account or another', () => r.forEach(went));
  await check('control: and the tokens go to its associated account', () => assert.equal(sends.at(-2).instructions.at(-1).keys[2].pubkey.toBase58(), ataOf(at.holder)));
  index = false;
  r = [await spl(at.quiet), await spl(at.missing)];
  await check('where the node has no lookup by owner, the associated account is read', () => { went(r[0]); refused(r[1], WHY); });
  r = await tries(() => localSolTransfer(at.newVault, '1000', 900));
  await check('control: SOL goes to a vault that has nothing yet', () => went(r));
  rpc.closeAllConnections?.();
  rpc.close();
}

console.log('\nF. The token risk verdict\n');
{
  const { assessGoPlus, goPlusVerdict } = await load('token-risk.js');
  const clean = { is_open_source: '1', is_honeypot: '0', buy_tax: '0', sell_tax: '0', holder_count: '1000', is_in_dex: '1' };
  await check('a tax on plain transfers above 10% is a warning', () => {
    const r = assessGoPlus({ ...clean, transfer_tax: '1' });
    assert.equal(r.level, 'medium'); assert.ok(r.flags.includes('transfer_tax_high')); assert.equal(r.transfer_tax, 1);
    assert.equal(assessGoPlus({ ...clean, trust_list: '1', transfer_tax: '1' }).level, 'medium');
  });
  await check('gas abuse is a warning', () => { const r = assessGoPlus({ ...clean, gas_abuse: '1' }); assert.equal(r.level, 'medium'); assert.ok(r.flags.includes('gas_abuse')); });
  await check("GoPlus's own words are a warning, printable and bounded", () => {
    const r = assessGoPlus({ ...clean, other_potential_risks: 'The owner can\u001b[2J take \u202eall fees. ' + 'x'.repeat(5000) });
    assert.equal(r.level, 'medium');
    assert.ok(r.flags.includes('other_risks'));
    const note = r.notes.find((n) => n.includes('in its words'));
    assert.match(note, /The owner can/);
    assert.ok(note.length < 400 && !/[\u0000-\u001f\u202e]/.test(note));
  });
  await check('control: the same fields with nothing to say leave a clean record low', () => {
    for (const more of [{}, { transfer_tax: '' }, { transfer_tax: '0' }, { transfer_tax: '0.05' }, { gas_abuse: '0' }, { other_potential_risks: '' }, { other_potential_risks: ' ' }, { other_potential_risks: null }]) {
      const r = assessGoPlus({ ...clean, ...more });
      assert.equal(r.level, 'low', JSON.stringify(more)); assert.deepEqual(r.flags, []); assert.deepEqual(r.notes, []);
    }
  });
  await check('a record with no security data is no verdict', () => {
    for (const rec of [{}, { token_name: 'NewToken' }, { token_name: 'NewToken', token_symbol: 'NEW', buy_tax: '', sell_tax: '', holder_count: null }, { token_name: 'x', trust_list: '1' }]) assert.equal(goPlusVerdict(rec), null, JSON.stringify(rec));
  });
  await check('one with a flag and no core field keeps the flag and is not low', () => {
    assert.equal(goPlusVerdict({ token_name: 'x', fake_token: { value: 1 } }).level, 'high');
    const r = goPlusVerdict({ token_name: 'x', is_in_dex: '0' });
    assert.equal(r.level, 'unknown'); assert.equal(r.score, 50); assert.deepEqual(r.flags, ['no_security_data', 'no_dex_liquidity']);
  });
  await check('control: one core field is enough, and its verdict is unchanged', () => {
    for (const rec of [clean, { is_open_source: '1' }, { is_open_source: '0' }, { holder_count: '900' }, { sell_tax: '0' }, { is_honeypot: '1' }]) assert.deepEqual(goPlusVerdict(rec), assessGoPlus(rec));
  });
}

console.log('\nG. A spend line is flushed before the reservation returns\n');
{
  const { Ledger } = await load('ledger.js');
  const real = fs.fsyncSync;
  const file = join(dir, 'g.jsonl');
  const input = (raw) => ({ tool: 'transfer', mode: 'local', wallet: OWN, chainId: CHAIN, asset: '', assetLabel: 'ETH', raw: String(raw), decimals: 18, usd: null, to: PAYEE, host: null, resource: null, method: 'native' });
  const limits = { native: { daily: '1' }, unpriced: 'allow' };
  const ledger = new Ledger(file);
  const flushed = [];
  try {
    fs.fsyncSync = (fd) => { flushed.push(readFileSync(file, 'utf8').split('\n').length - 1); return real(fd); };
    syncBuiltinESMExports();
    const seq = ledger.reserve(input(ONE / 2n), limits);
    await check('the line is written and then flushed, once', () => assert.deepEqual(flushed, [1]));
    ledger.settle(seq, 'broadcast', null);
    await check('control: the line that follows it is written without a flush', () => { assert.equal(ledger.size(), 2); assert.equal(flushed.length, 1); });
    fs.fsyncSync = () => { flushed.push('refused'); throw Object.assign(new Error('EINVAL: invalid argument, fsync'), { code: 'EINVAL' }); };
    syncBuiltinESMExports();
    await check('a file system that refuses the flush does not stop the spend', () => { assert.equal(ledger.reserve(input(ONE / 2n), limits), 3); assert.equal(flushed.at(-1), 'refused'); });
  } finally {
    fs.fsyncSync = real;
    syncBuiltinESMExports();
  }
  await check('control: the budget still counts both, and the file verifies', () => {
    assert.throws(() => ledger.reserve(input(1n), limits), /native_budget/);
    const again = new Ledger(file);
    assert.equal(again.size(), 3);
    assert.equal(again.integrity, null);
  });
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
