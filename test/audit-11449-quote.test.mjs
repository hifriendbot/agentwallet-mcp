/**
 * 1.14.49 regression tests: quote_x402 refuses what pay_x402 refuses, asked
 * about the same URL in the same server.
 *
 * K. Local mode with no key for the chain family the endpoint asks for.
 * R. The rent of a recipient's token account above AGENTWALLET_MAX_TX_SOL.
 * L. A live authorization or transfer for the resource under another
 *    requirement, and an earlier transfer whose outcome is unknown.
 * P. A Solana recipient that is not a wallet.
 * E. A payment the policy puts to a human, at a client nobody can be asked
 *    through.
 *
 * Every mock is on 127.0.0.1; the keys are throwaways and nothing leaves the
 * machine.
 *
 * Run: node test/audit-11449-quote.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair, PublicKey } from '@solana/web3.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 6).join('\n        ').slice(0, 900)}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const dir = mkdtempSync(join(tmpdir(), 'agw-11449-quote-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // Base USDC
const SOL_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SELLER = '0x5555555555555555555555555555555555555555';
const FACILITATOR = '0x7777777777777777777777777777777777777777';
const HOSTED_WALLET = '0x1111111111111111111111111111111111111111';
const EVM_KEY = '0x' + '42'.repeat(32); // throwaway test keys
const SOL_KEY = JSON.stringify([...Keypair.fromSeed(new Uint8Array(32).fill(7)).secretKey]);

const listen = (handler) => new Promise((resolve) => { const s = createServer((req, res) => { let raw = ''; req.on('data', (c) => { raw += c; }); req.on('end', () => handler(req, res, raw)); }); s.listen(0, '127.0.0.1', () => resolve(s)); });
const at = (s) => `http://127.0.0.1:${s.address().port}`;
const reply = (res, body, status = 200) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
const word = (v) => BigInt(v).toString(16).padStart(64, '0');

/* An EVM node on Base. */
const evm = await listen((req, res, raw) => {
  const one = (m) => {
    const result = { eth_chainId: '0x2105', eth_getCode: '0x', eth_getBalance: '0x' + word(10n ** 21n), eth_call: '0x' + word(0) }[m.method];
    return result === undefined ? { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `mock: ${m.method} not served` } } : { jsonrpc: '2.0', id: m.id, result };
  };
  const m = json(raw);
  reply(res, Array.isArray(m) ? m.map(one) : one(m));
});

/* A Solana node. `node.send` is how it takes a transaction, `node.down` the accounts it does not answer for. */
const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SYSTEM = '11111111111111111111111111111111';
const RENT = (128 + 165) * 6960; // 2,039,280 lamports
const wallet = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n)).publicKey.toBase58();
const ataOf = (owner) => PublicKey.findProgramAddressSync([new PublicKey(owner).toBuffer(), new PublicKey(TOKEN_PROGRAM).toBuffer(), new PublicKey(SOL_USDC).toBuffer()], new PublicKey(ATA_PROGRAM))[0].toBase58();
const FRESH = wallet(20);      // no account of any kind
const HAS = wallet(21);        // a wallet with a token account
const TOKEN_ACCOUNT = wallet(22);
const PROGRAM = wallet(23);
const STAKE = wallet(24);      // owned by another program
const DOWN = wallet(25);       // the node does not answer for it
const account = (owner, size, extra = {}) => ({ data: [Buffer.alloc(size).toString('base64'), 'base64'], executable: false, lamports: 1e9, owner, rentEpoch: 0, space: size, ...extra });
const accounts = {
  [SOL_USDC]: account(TOKEN_PROGRAM, 82), [HAS]: account(SYSTEM, 0), [ataOf(HAS)]: account(TOKEN_PROGRAM, 165),
  [TOKEN_ACCOUNT]: account(TOKEN_PROGRAM, 165), [PROGRAM]: account('BPFLoaderUpgradeab1e11111111111111111111111', 36, { executable: true }),
  [STAKE]: account('Stake11111111111111111111111111111111111111', 200),
};
const node = { gone: false, reached: 0 };
const sol = await listen((req, res, raw) => {
  const { id, method, params = [] } = json(raw);
  const ok = (result) => reply(res, { jsonrpc: '2.0', id, result });
  const context = { slot: 1 };
  if (method === 'getGenesisHash') return ok('5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d');
  if (method === 'getAccountInfo') return params[0] === DOWN || node.deaf ? reply(res, 'unavailable', 503) : ok({ context, value: accounts[params[0]] ?? null });
  if (method === 'getMinimumBalanceForRentExemption') return ok(RENT);
  if (method === 'getLatestBlockhash') return ok({ context, value: { blockhash: SYSTEM, lastValidBlockHeight: 100 } });
  if (method === 'sendTransaction') {
    node.reached++;
    if (node.gone) return reply(res, 'bad gateway', 502); // may have been forwarded
    return reply(res, { jsonrpc: '2.0', id, error: { code: -32002, message: 'Transaction simulation failed: mock node takes nothing' } });
  }
  return reply(res, { jsonrpc: '2.0', id, error: { code: -32601, message: `mock: ${method} not served` } });
});

/* The hosted API. */
const host = { sendStatus: 200, sendBody: null };
const api = await listen((req, res, raw) => {
  const path = req.url.split('?')[0];
  if (/^\/wallets\/\d+\/send$/.test(path)) return host.sendBody ? reply(res, host.sendBody, host.sendStatus) : reply(res, { success: true, tx_hash: '0x' + 'aa'.repeat(32), chain_id: 8453 });
  if (/^\/wallets\/\d+\/x402\/(authorize|permit2)$/.test(path)) return reply(res, { signature: '0x' + 'ab'.repeat(65) });
  if (req.method === 'POST') return reply(res, { success: true, result: '0x', chain_id: 8453 });
  return reply(res, { id: 1, address: HOSTED_WALLET });
});

/* The endpoint. The path names what it asks for; `price` is changed between calls. */
const base = (raw, extra = {}) => ({ scheme: 'exact', network: 'base', maxAmountRequired: raw, asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' }, ...extra });
const spl = (payTo, raw = '10000') => ({ scheme: 'exact', network: 'solana', maxAmountRequired: raw, asset: SOL_USDC, payTo, maxTimeoutSeconds: 300 });
const lamports = (payTo) => ({ scheme: 'exact', network: 'solana', maxAmountRequired: '10000', payTo, maxTimeoutSeconds: 300 });
let price = '10000';
const offers = {
  '/base': () => base(price), '/upto': () => base(price, { scheme: 'upto', extra: { name: 'USD Coin', version: '2', facilitatorAddress: FACILITATOR } }),
  '/native': () => ({ scheme: 'exact', network: 'base', maxAmountRequired: price, payTo: SELLER, maxTimeoutSeconds: 300 }),
  '/spl-fresh': () => spl(FRESH), '/spl-has': () => spl(HAS, price), '/spl-token-account': () => spl(TOKEN_ACCOUNT), '/spl-mint': () => spl(SOL_USDC),
  '/spl-program': () => spl(PROGRAM), '/spl-stake': () => spl(STAKE),
  '/sol-has': () => lamports(HAS), '/sol-fresh': () => lamports(FRESH), '/sol-token-account': () => lamports(TOKEN_ACCOUNT), '/sol-down': () => lamports(DOWN),
};
const seller = await listen((req, res) => {
  const path = req.url.split('?')[0];
  const paid = req.headers['x-payment'] || req.headers['payment-signature'];
  if (paid && !req.url.includes('never')) return reply(res, { delivered: true });
  reply(res, { x402Version: 1, error: 'payment required', accepts: [offers[path]()] }, 402);
});

/** One server. `elicit` makes the client declare elicitation and answer with what it returns. */
async function open(env, { policy, elicit } = {}) {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  const ledger = join(mkdtempSync(join(dir, 's-')), 'ledger.jsonl');
  Object.assign(e, { AGENTWALLET_TOKEN_RISK: '0', AGENTWALLET_API_URL: at(api), AGENTWALLET_LEDGER: ledger, ...env });
  if (policy) { e.AGENTWALLET_POLICY = ledger + '.policy.json'; writeFileSync(e.AGENTWALLET_POLICY, JSON.stringify({ version: 1, ...policy })); }
  const child = spawn(process.execPath, ['--import', PRELOAD, INDEX], { env: e, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let stderr = '';
  let id = 0;
  let asked = 0;
  const pending = new Map();
  const write = (m) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  child.stdin.on('error', () => {});
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = json(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (m?.method === 'elicitation/create') { asked++; write({ id: m.id, result: elicit() }); } else { pending.get(m?.id)?.(m); pending.delete(m?.id); }
    }
  });
  const exited = new Promise((r) => child.on('exit', r));
  const ask = (method, params) => { const n = ++id; const p = new Promise((r) => pending.set(n, r)); write({ id: n, method, params }); return Promise.race([p, exited.then(() => { throw new Error(`the server stopped: ${stderr.slice(-400)}`); })]); };
  await ask('initialize', { protocolVersion: '2025-06-18', capabilities: elicit ? { elicitation: {} } : {}, clientInfo: { name: 't', version: '1' } });
  write({ method: 'notifications/initialized', params: {} });
  const call = async (name, args) => { const r = await ask('tools/call', { name, arguments: args }); const text = String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error ?? r)); return { text, ...(json(text) ?? {}) }; };
  return {
    quote: (p, extra = {}) => call('quote_x402', { url: at(seller) + p, ...extra }),
    pay: (p, extra = {}) => call('pay_x402', { url: at(seller) + p, wallet_id: 1, ...extra }),
    asked: () => asked,
    ledger: () => (existsSync(ledger) ? readFileSync(ledger, 'utf8').trim().split('\n').filter(Boolean).map(json) : []),
    close: async () => { child.kill(); await exited; },
  };
}
const evmOnly = { AGENTWALLET_PRIVATE_KEY: EVM_KEY, AGENTWALLET_RPC_8453: at(evm) };
const solOnly = { AGENTWALLET_SOLANA_KEY: SOL_KEY, AGENTWALLET_SOLANA_RPC: at(sol) };
const hosted = { AGENTWALLET_USER: 'test', AGENTWALLET_PASS: 'test' };

const refuses = (q, why) => { assert.equal(q.would_pay, false, q.text); assert.match(q.refusals.join('\n'), why, q.text); };
const wouldPay = (q) => { assert.equal(q.would_pay, true, q.text); assert.deepEqual(q.refusals, []); };
/** pay_x402 got past every guard: the mock node was handed the transaction, and takes none. */
const reachesNode = async (s, path) => { const n = node.reached; const p = await s.pay(path); assert.match(p.text, /mock node takes nothing/, p.text); assert.equal(node.reached, n + 1); };

console.log('\nK. Local mode with no key for the chain the endpoint asks for\n');
{
  const s = await open(evmOnly, { policy: { budget: { daily: '10' }, approval: { above: '0.001' } }, elicit: () => ({ action: 'accept', content: { approve: true } }) });
  const q = await s.quote('/spl-has');
  const p = await s.pay('/spl-has');
  await check('an EVM key alone, asked for USDC on Solana: the quote refuses and names the setting, as the payment does', () => {
    assert.match(p.text, /no local Solana key is configured.*Set AGENTWALLET_SOLANA_KEY/, p.text);
    refuses(q, /no local Solana key is configured.*Set AGENTWALLET_SOLANA_KEY/);
  });
  await check('the payment is refused before the human is asked and before the ledger has a line for it', () => {
    assert.equal(s.asked(), 0);
    assert.deepEqual(s.ledger().filter((l) => l?.kind === 'spend'), []);
  });
  await s.close();

  const only = await open(solOnly);
  for (const path of ['/base', '/upto']) {
    const q2 = await only.quote(path);
    const p2 = await only.pay(path);
    await check(`a Solana key alone, asked for USDC on Base (${path}): the quote refuses, and the payment names the setting too`, () => {
      refuses(q2, /no local EVM key is configured.*Set AGENTWALLET_PRIVATE_KEY/);
      assert.match(p2.text, /no local EVM key is configured.*Set AGENTWALLET_PRIVATE_KEY/, p2.text);
    });
  }
  await only.close();

  const both = await open({ ...evmOnly, ...solOnly });
  const answers = [await both.quote('/base'), await both.quote('/spl-has')];
  const paid = await both.pay('/base');
  await check('control: with both keys both are quoted as payable, and the one on Base is paid', () => { answers.forEach(wouldPay); assert.equal(paid.payment_made, true, paid.text); });
  await check('control: and the one on Solana reaches the node', () => reachesNode(both, '/spl-has'));
  await both.close();

  const h = await open(hosted);
  const hq = [await h.quote('/base'), await h.quote('/spl-fresh'), await h.quote('/upto')];
  await check('control: a hosted wallet is quoted on both families', () => hq.forEach(wouldPay));
  await h.close();
}

console.log('\nR. The rent of a recipient token account and AGENTWALLET_MAX_TX_SOL\n');
for (const cap of ['0.001', '0', '0.00203927']) {
  const s = await open({ ...solOnly, AGENTWALLET_MAX_TX_SOL: cap });
  const q = await s.quote('/spl-fresh');
  const p = await s.pay('/spl-fresh');
  await check(`cap ${cap} SOL, 0.00203928 SOL of rent: the quote refuses and says what the amount is, as the payment refuses`, () => {
    assert.match(p.text, /exceeds AGENTWALLET_MAX_TX_SOL/, p.text);
    refuses(q, /exceeds AGENTWALLET_MAX_TX_SOL \(.* SOL\)\. The amount is the 0\.00203928 SOL of rent to create the recipient's token account\./);
  });
  const has = await s.quote('/spl-has');
  await check('control: under the same cap a recipient that has a token account is quoted as payable and reaches the node', async () => { wouldPay(has); await reachesNode(s, '/spl-has'); });
  await s.close();
}
{
  for (const env of [{ AGENTWALLET_MAX_TX_SOL: '0.00203928' }, {}]) {
    const s = await open({ ...solOnly, ...env });
    const q = await s.quote('/spl-fresh');
    await check(`control: ${env.AGENTWALLET_MAX_TX_SOL ? 'a cap of exactly the rent' : 'no cap'}: quoted as payable with the rent named, and the payment reaches the node`, async () => {
      wouldPay(q);
      assert.match(q.token_account_rent, /0\.00203928 SOL of rent/);
      await reachesNode(s, '/spl-fresh');
    });
    await s.close();
  }
  const h = await open({ ...hosted, AGENTWALLET_SOLANA_RPC: at(sol), AGENTWALLET_MAX_TX_SOL: '0.001' }, { policy: { budget: { daily: '10' }, native_budget: { 900: { daily: '1' } } } });
  const hq = await h.quote('/spl-fresh');
  const hp = await h.pay('/spl-fresh');
  await check('control: the cap binds the local signer; a hosted wallet with it set is quoted as payable and pays', () => { wouldPay(hq); assert.equal(hp.payment_made, true, hp.text); });
  await h.close();
}

console.log('\nL. A live authorization or transfer for the same resource\n');
{
  const s = await open({ ...solOnly, AGENTWALLET_AUTOPAY_ASSETS: 'native' });
  node.gone = true;
  const first = await s.pay('/sol-has?never');
  Object.assign(node, { gone: false, deaf: true });
  const [held, other] = [await s.quote('/sol-has?never'), await s.quote('/sol-has?never&id=2')];
  node.deaf = false;
  await s.close();
  await check('a SOL payment whose hash is kept is quoted as payable while the node does not answer for the recipient, since the payment does not ask', () => { assert.match(first.text, /keeps \w+ as the receipt/, first.text); wouldPay(held); });
  await check('and a new one is refused then', () => refuses(other, /503|failed to get info/));
}
for (const path of ['/base', '/spl-has?never']) {
  const s = await open({ ...evmOnly, ...solOnly });
  const broadcast = path !== '/base';
  price = '10000';
  node.gone = broadcast; // the node takes the transfer and its answer proves nothing: the hash is kept as the receipt
  const first = await s.pay(path);
  node.gone = false;
  const same = await s.quote(path);
  await check(`${path}: after a payment the same requirement is quoted as payable, since the payment sends what it holds again`, () => {
    assert.match(first.text, broadcast ? /keeps \w+ as the receipt/ : /"payment_made": ?true/, first.text);
    wouldPay(same);
  });
  price = '20000';
  const q = await s.quote(path);
  const p = await s.pay(path);
  await check(`${path}: the endpoint now asks another amount, and the quote refuses as the payment does`, () => {
    assert.equal(p.payment_made, false, p.text);
    assert.match(p.error, /live authorization|was broadcast for this resource/);
    refuses(q, broadcast ? /A transfer of 0\.01 on chain 900 was broadcast for this resource \(tx \w+\) under another requirement/ : /already holds a live authorization for 0\.01 on chain 8453 under another requirement .* until that authorization expires \(20\d\d-/);
  });
  const others = [await s.quote(path + (broadcast ? '&' : '?') + 'id=2'), await s.quote(path, { headers: '{"X-Item":"2"}' }), await s.quote(path, { method: 'POST', body: '{"item":2}' })];
  await check('control: another query, header or body is another purchase and is quoted as payable', () => others.forEach(wouldPay));
  price = '10000';
  await s.close();
}
{
  const s = await open({ ...hosted, AGENTWALLET_AUTOPAY_ASSETS: 'native' });
  await s.pay('/base', { wallet_id: 7 });
  price = '20000';
  const q = await s.quote('/base');
  const p = await s.pay('/base', { wallet_id: 7 });
  const other = await s.pay('/base', { wallet_id: 8 });
  await check('hosted: the quote names the wallet that would be refused, and another wallet pays', () => {
    assert.match(p.error, /already holds a live authorization/, p.text);
    assert.equal(other.payment_made, true, other.text);
    wouldPay(q);
    assert.equal(q.live_authorizations?.length, 1, q.text);
    assert.match(q.live_authorizations[0], /^Wallet 7: This resource already holds a live authorization for 0\.01 on chain 8453/);
  });
  price = '10000';
  host.sendStatus = 500; host.sendBody = { error: 'boom' };
  await s.pay('/native');
  host.sendBody = null;
  const unknown = await s.quote('/native');
  const again = await s.pay('/native');
  const untouched = await s.quote('/upto');
  await check('hosted: a transfer whose outcome is unknown is named for the same requirement too', () => {
    assert.equal(again.earlier_payment_outcome, 'unknown', again.text);
    assert.match(String(unknown.live_authorizations), /^Wallet 1: A transfer of 0\.\d+ on chain 8453 was sent to the signer for this resource and whether it is on chain is unknown/, unknown.text);
  });
  await check('control: a resource nothing was paid for carries no such line', () => { wouldPay(untouched); assert.equal(untouched.live_authorizations, undefined); });
  await s.close();
}

console.log('\nP. A Solana recipient that is not a wallet\n');
{
  const s = await open({ ...solOnly, AGENTWALLET_AUTOPAY_ASSETS: 'native' });
  for (const [path, why] of [['/spl-token-account', /it is a token account, not a wallet/], ['/spl-mint', /it is a token mint, not a wallet/], ['/spl-program', /it is a program, not a wallet/], ['/spl-stake', /it is owned by program Stake1+, not a wallet/], ['/sol-token-account', /it is a token account, not a wallet/]]) {
    const q = await s.quote(path);
    const p = await s.pay(path);
    await check(`${path}: the quote refuses, as the payment does`, () => { assert.match(p.text, why, p.text); refuses(q, why); });
  }
  const down = await s.quote('/sol-down');
  const downPay = await s.pay('/sol-down');
  await check('a recipient the node does not answer for is not quoted as payable, and the payment fails on the same reading', () => {
    assert.notEqual(downPay.payment_made, true, downPay.text);
    refuses(down, /503/);
  });
  for (const path of ['/spl-has', '/spl-fresh', '/sol-has', '/sol-fresh']) {
    const q = await s.quote(path);
    await check(`control: ${path}, a wallet, is quoted as payable and the payment reaches the node`, async () => { wouldPay(q); await reachesNode(s, path); });
  }
  await s.close();
}

console.log('\nE. A payment the policy puts to a human\n');
{
  const above = { approval: { above: '0.001' } };
  const lift = { approval: { max: '5' } };
  const yes = () => ({ action: 'accept', content: { approve: true } });
  for (const [name, env, policy, amount, why] of [
    ['above approval.above', evmOnly, above, '10000', /above the policy's confirmation threshold of 0\.001/],
    ['above approval.above, hosted', hosted, above, '10000', /above the policy's confirmation threshold of 0\.001/],
    ['above the cap, within approval.max', evmOnly, lift, '2000000', /above the cap of 1 USDC/],
  ]) {
    price = amount;
    const mute = await open(env, { policy });
    const q = await mute.quote('/base');
    const p = await mute.pay('/base');
    await mute.close();
    await check(`${name}: at a client without elicitation the quote refuses and says nobody can be asked, as the payment refuses`, () => {
      assert.equal(p.human_approval, 'unsupported', p.text);
      refuses(q, /did not declare elicitation support, so nobody can be asked and pay_x402 would sign nothing/);
      assert.match(q.requires_human_approval, why);
      assert.doesNotMatch(q.requires_human_approval, /will be asked|lets the human/);
    });
    const s = await open(env, { policy, elicit: yes });
    const q2 = await s.quote('/base');
    const p2 = await s.pay('/base');
    await s.close();
    await check(`control: ${name}: at a client with elicitation the quote says the human is asked, and a yes pays`, () => {
      wouldPay(q2);
      assert.match(q2.requires_human_approval, why);
      assert.match(q2.requires_human_approval, /through elicitation$/);
      assert.equal(s.asked(), 1);
      assert.equal(p2.payment_made, true, p2.text);
    });
  }
  price = '500';
  const s = await open(evmOnly, { policy: above });
  const q = await s.quote('/base');
  const p = await s.pay('/base');
  await s.close();
  await check('control: below the threshold no human is needed, and a client without elicitation is quoted as payable and pays', () => { wouldPay(q); assert.equal(q.requires_human_approval, null); assert.equal(p.payment_made, true, p.text); });
  price = '2000000';
  const h = await open(hosted, { policy: lift });
  const hq = await h.quote('/base');
  await h.close();
  await check('control: above the cap a hosted wallet still has the emailed approval, whatever the client declares', () => { wouldPay(hq); assert.match(hq.requires_human_approval, /email its owner/); });
  price = '10000';
}

for (const x of [evm, sol, api, seller]) { x.closeAllConnections?.(); x.close(); }
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
