/**
 * 1.14.34 regression tests. Each section has a control that held before
 * 1.14.34 and checks that 1.14.33 does not pass.
 *
 * P. A policy entry that could never match stops the server: a chain prefix
 *    of 0 or one too large to be a chain id, an address of the wrong kind for
 *    the chain it is put on, base58 text that is not a Solana address, a
 *    Solana address in contracts.allow, and an approval block with neither
 *    figure. A Solana mint in contracts.deny still loads and still binds.
 * R. A provider key is scrubbed from a tool error when the node repeats it
 *    on its own, whether it sits in a path segment or in a query value.
 * H. The caller's headers are keyed as fetch sends them: space around a
 *    value, the case of a name and an Accept written out do not make a
 *    second purchase. A different value still does.
 * S. A hosted SPL send or sign to a recipient with no token account reserves
 *    the rent against native_budget, from this process's own reading.
 * B. A broadcast transfer the endpoint never answered with the resource is
 *    re-sent as its hash after the window, not paid again. One the endpoint
 *    did deliver is a finished purchase and a later call pays anew.
 *
 * R, H, S and B drive build/index.js in child processes that carry none of
 * this process's AGENTWALLET_* variables. Every mock is on 127.0.0.1; the
 * keys are throwaway and what they sign goes to the loopback mocks only.
 * B waits out a 60 second window once, so the file takes about 75 seconds.
 *
 * Run: node test/audit-11434.test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import bs58 from 'bs58';
import { Keypair, PublicKey } from '@solana/web3.js';

let passed = 0;
let failed = 0;
const check = async (name, fn) => { try { await fn(); passed++; console.log(`  PASS  ${name}`); } catch (e) { failed++; console.log(`  FAIL  ${name}\n        ${String(e.message).split('\n').slice(0, 8).join('\n        ')}`); } };

const INDEX = fileURLToPath(new URL('../build/index.js', import.meta.url));
const PRELOAD = new URL('./helpers/open-fetch-preload.mjs', import.meta.url).href;
const { parsePolicy, targetAllowed, contractDenied } = await import('../build/policy.js');
const dir = mkdtempSync(join(tmpdir(), 'agw-11434-'));
const json = (text) => { try { return JSON.parse(text); } catch { return null; } };

const KEY = '0x' + '1'.repeat(64); // throwaway
const SELLER = '0x000000000000000000000000000000000000dEaD';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // Base USDC
const POOL = '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5';
const SOL_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'; // a real mint: 32 bytes

/** An environment for a child that carries none of this process's AGENTWALLET_* variables. */
const cleanEnv = (extra = {}) => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (k.startsWith('AGENTWALLET_')) delete e[k];
  return { ...e, AGENTWALLET_TOKEN_RISK: '0', ...extra };
};

/** One server process; the calls are made one after another. { sleep: ms } waits between two calls. */
async function session(env, calls, { preload = false } = {}) {
  const child = spawn(process.execPath, preload ? ['--import', PRELOAD, INDEX] : [INDEX], { env, stdio: ['pipe', 'pipe', 'pipe'] });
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
  for (const c of calls) {
    if (c.sleep) { await new Promise((r) => setTimeout(r, c.sleep)); continue; }
    out.push(text(await call('tools/call', c)));
  }
  child.kill();
  await exited;
  return { out, stderr };
}

/* P. policy entries */
console.log('\nP. A policy entry that could never match stops the server\n');

const loads = (policy) => parsePolicy(JSON.stringify({ version: 1, ...policy }));
const refuses = (policy, pattern) => assert.throws(() => loads(policy), pattern);

await check('a chain prefix of 0 is refused in contracts.deny, contracts.allow and assets.allow', () => {
  refuses({ contracts: { deny: [`0:${POOL}`] } }, /contracts\.deny.*not a chain id/);
  refuses({ contracts: { allow: [`0:${POOL}`] } }, /contracts\.allow.*not a chain id/);
  refuses({ assets: { allow: ['0:native'] } }, /assets\.allow.*not a chain id/);
  refuses({ assets: { allow: [`00:${USDC}`] } }, /assets\.allow.*not a chain id/);
});
await check('a chain prefix too large to be a chain id is refused', () => {
  refuses({ contracts: { deny: [`99999999999999999999:${POOL}`] } }, /contracts\.deny.*not a chain id/);
});
await check('an address of the wrong kind for its chain is refused: EVM under a Solana chain id, Solana under any other', () => {
  refuses({ contracts: { deny: [`900:${POOL}`] } }, /EVM address on Solana chain 900/);
  refuses({ contracts: { deny: [`8453:${SOL_USDC}`] } }, /Solana address on chain 8453/);
  refuses({ assets: { allow: [`1:${SOL_USDC}`] } }, /Solana address on chain 1/);
});
await check('base58 text that is not a Solana address is refused in recipients, assets and contracts', () => {
  refuses({ recipients: { deny: ['1'.repeat(44)] } }, /recipients\.deny.*not a Solana address/);
  refuses({ recipients: { allow: ['2'.repeat(32)] } }, /recipients\.allow.*not a Solana address/);
  refuses({ assets: { allow: ['900:' + '1'.repeat(44)] } }, /assets\.allow.*not a Solana address/);
  refuses({ contracts: { deny: ['z'.repeat(40)] } }, /contracts\.deny.*not a Solana address/);
});
await check('a Solana address in contracts.allow is refused: it could allow nothing', () => {
  refuses({ contracts: { allow: [SOL_USDC] } }, /contracts\.allow.*Solana address/);
  refuses({ contracts: { allow: [`900:${SOL_USDC}`] } }, /contracts\.allow.*Solana address/);
});
await check('an approval block with neither above nor max is refused', () => {
  refuses({ approval: {} }, /approval: set above or max/);
  refuses({ approval: { timeout_seconds: 60 } }, /approval: set above or max/);
});
await check('control: a Solana mint in contracts.deny loads and binds, bare and under its chain id', () => {
  const bare = loads({ contracts: { deny: [SOL_USDC] } });
  assert.equal(targetAllowed(bare, SOL_USDC, 900).ok, false);
  assert.equal(contractDenied(bare, SOL_USDC, 900), true);
  const scoped = loads({ contracts: { deny: [`900:${SOL_USDC}`] } });
  assert.equal(targetAllowed(scoped, SOL_USDC, 900).ok, false);
  assert.equal(targetAllowed(scoped, SOL_USDC, 901).ok, true);
});
await check('control: entries that can match load as before', () => {
  const p = loads({
    contracts: { allow: [POOL, `8453:${POOL}`], deny: [`8453:${USDC}`, `08453:${POOL}`] },
    assets: { allow: ['native', '900:native', `900:${SOL_USDC}`, SOL_USDC, `8453:${USDC}`, USDC] },
    recipients: { allow: [SELLER, SOL_USDC, '1'.repeat(32)], deny: [POOL] },
    approval: { above: '1' },
  });
  assert.equal(contractDenied(p, POOL, 8453), true, 'a chain id with a leading zero still names the chain');
  loads({ approval: { max: '5' } });
  loads({ approval: { above: '1', max: '5', timeout_seconds: 60 } });
});

/* R. a provider key on its own */
console.log('\nR. A provider key is scrubbed when the node repeats it on its own\n');

const SEG_KEY = 'SegKey0123456789abcdef'; // a path segment
const QRY_KEY = 'QryKey9876543210fedcba'; // a query value
const evmNode = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const msg = JSON.parse(body);
    const one = (m) => {
      const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
      if (m.method === 'eth_chainId') return ok('0x2105');
      if (m.method === 'eth_getTransactionCount') return ok('0x0');
      if (m.method === 'eth_getCode') return ok('0x');
      if (m.method === 'eth_getBalance') return ok('0x' + (10n ** 19n).toString(16));
      if (m.method === 'eth_maxPriorityFeePerGas' || m.method === 'eth_gasPrice') return ok('0x3b9aca00');
      if (m.method === 'eth_getBlockByNumber') return ok({ number: '0x1', baseFeePerGas: '0x3b9aca00', timestamp: '0x1', gasLimit: '0x1c9c380', gasUsed: '0x0', hash: '0x' + '11'.repeat(32), parentHash: '0x' + '00'.repeat(32), transactions: [] });
      if (m.method === 'eth_call') {
        // decimals() is declined (an ordinary contract); everything else answers empty.
        return String(m.params?.[0]?.data || '').startsWith('0x313ce567') && req.url.startsWith('/v3/')
          ? { jsonrpc: '2.0', id: m.id, error: { code: 3, message: 'execution reverted', data: '0x' } } : ok('0x');
      }
      if (m.method === 'eth_estimateGas' && req.url.startsWith('/v3/')) {
        return { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: `invalid API key: ${SEG_KEY}; query key ${QRY_KEY}; path /v3/${SEG_KEY} was asked; v3 end` } };
      }
      return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'mock: ' + m.method + ' not served' } };
    };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)));
  });
});
await new Promise((r) => evmNode.listen(0, '127.0.0.1', r));
const NODE = `http://127.0.0.1:${evmNode.address().port}`;

await check('a key the node repeats alone, from the path or from the query, never reaches the tool error', async () => {
  const env = cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `${NODE}/v3/${SEG_KEY}?api-key=${QRY_KEY}&x=1`, AGENTWALLET_MAX_TX_TOKEN: '10' });
  const r = await session(env, [{ name: 'send_transaction', arguments: { wallet_id: 0, to: '0x2222222222222222222222222222222222222222', chain_id: 8453, value: '0', data: '0x12345678' + '00'.repeat(64) } }]);
  assert.match(r.out[0], /invalid API key/, r.out[0].slice(0, 400) + r.stderr.slice(-300));
  assert.equal(r.out[0].includes(SEG_KEY), false, 'the path key is in the error: ' + r.out[0].slice(0, 400));
  assert.equal(r.out[0].includes(QRY_KEY), false, 'the query key is in the error: ' + r.out[0].slice(0, 400));
  assert.match(r.out[0], /v3 end/, 'a short path word is left alone');
});

/* H. headers as fetch sends them */
console.log('\nH. The caller\'s headers are keyed as fetch sends them\n');

const paidHits = [];
let drift = 0;
const paywall = createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const path = req.url.split('?')[0];
    const header = req.headers['x-payment'];
    if (!header) {
      res.statusCode = 402;
      const native = (amount) => ({ scheme: 'exact', network: 'base', maxAmountRequired: String(amount), payTo: SELLER, maxTimeoutSeconds: 300 });
      const accept = path === '/usdc'
        ? { scheme: 'exact', network: 'base', maxAmountRequired: '10000', asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } }
        : native(path === '/drift' ? 10000 + drift++ : 10000);
      return res.end(JSON.stringify({ x402Version: 1, error: 'payment required', accepts: [accept] }));
    }
    let payload = null;
    try { payload = JSON.parse(Buffer.from(String(header), 'base64').toString('utf8')).payload; } catch { payload = null; }
    paidHits.push({ path, account: req.headers['x-account'] ?? null, nonce: payload?.authorization?.nonce ?? null, txHash: payload?.txHash ?? null });
    // /usdc and /delivered hand over the resource; the others take the payment and keep asking.
    if (path === '/usdc' || path === '/delivered') return res.end(JSON.stringify({ delivered: true }));
    res.statusCode = 402;
    res.end(JSON.stringify({ x402Version: 1, error: 'payment not received', accepts: [] }));
  });
});
await new Promise((r) => paywall.listen(0, '127.0.0.1', r));
const at = (p) => `http://127.0.0.1:${paywall.address().port}${p}`;
const pay = (url, extra = {}) => ({ name: 'pay_x402', arguments: { url, wallet_id: 1, ...extra } });
const withHeaders = (h) => ({ headers: JSON.stringify(h) });

{
  const env = cleanEnv({ AGENTWALLET_PRIVATE_KEY: KEY, AGENTWALLET_RPC_8453: `${NODE}/`, AGENTWALLET_API_URL: 'http://127.0.0.1:9' });
  const start = paidHits.length;
  const r = await session(env, [
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': ' alice ' })),
    pay(at('/usdc'), withHeaders({ 'x-account': 'alice' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'alice', Accept: 'application/json' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'bob' })),
    pay(at('/usdc'), withHeaders({ 'X-Account': 'a\nb' })),
  ], { preload: true });
  const rows = r.out.map(json);
  const hits = paidHits.slice(start);
  const dump = () => JSON.stringify({ hits, out: r.out.map((x) => x.slice(0, 200)), stderr: r.stderr.slice(-300) });

  await check('control: the first call signs one authorization and the endpoint is paid', () => {
    assert.equal(rows[0]?.payment_made, true, dump());
    assert.equal(rows[0]?.authorization_reused, false, dump());
    assert.match(String(hits[0]?.nonce), /^0x[0-9a-f]{64}$/, dump());
  });
  await check('space around a header value is the same purchase: the first authorization is re-sent', () => {
    assert.equal(hits[1]?.account, 'alice', 'the wire carries the value without the space: ' + dump());
    assert.equal(rows[1]?.authorization_reused, true, dump());
    assert.equal(hits[1]?.nonce, hits[0]?.nonce, dump());
  });
  await check('control: the name in another case is the same purchase (held since 1.14.32)', () => {
    assert.equal(rows[2]?.authorization_reused, true, dump());
    assert.equal(hits[2]?.nonce, hits[0]?.nonce, dump());
  });
  await check('an Accept written out as the one this tool sends anyway is the same purchase', () => {
    assert.equal(rows[3]?.authorization_reused, true, dump());
    assert.equal(hits[3]?.nonce, hits[0]?.nonce, dump());
  });
  await check('control: a different header value is a different purchase and signs its own authorization', () => {
    assert.equal(rows[4]?.authorization_reused, false, dump());
    assert.notEqual(hits[4]?.nonce, hits[0]?.nonce, dump());
    assert.equal(hits[4]?.account, 'bob', dump());
  });
  await check('a header value fetch cannot send is refused by name before the endpoint is contacted', () => {
    assert.match(r.out[5], /Invalid headers/, r.out[5].slice(0, 300));
    assert.equal(hits.length, 5, 'the sixth call must not reach the paywall: ' + dump());
  });
}

/* S. hosted SPL rent */
console.log('\nS. A hosted SPL send to a recipient with no token account reserves the rent\n');

const SOL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SOL_ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SOL_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const ATA_RENT = (128 + 165) * 6960; // 2,039,280 lamports for a classic token account
const mint = Keypair.generate().publicKey.toBase58();
const [R1, R2, R3, R4, R5] = [1, 2, 3, 4, 5].map(() => Keypair.generate().publicKey.toBase58());
const ataOf = (owner) => PublicKey.findProgramAddressSync(
  [new PublicKey(owner).toBuffer(), new PublicKey(SOL_TOKEN_PROGRAM).toBuffer(), new PublicKey(mint).toBuffer()],
  new PublicKey(SOL_ATA_PROGRAM),
)[0].toBase58();
const existing = new Set([ataOf(R3)]);
const ataReads = [];
const solRpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const { id, method, params = [] } = JSON.parse(raw);
    const reply = (p) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...p })); };
    const slot = { context: { slot: 1 } };
    if (method === 'getGenesisHash') return reply({ result: SOL_GENESIS });
    if (method === 'getAccountInfo') {
      if (params[0] === mint) {
        const parsed = params[1]?.encoding === 'jsonParsed';
        return reply({ result: { ...slot, value: {
          data: parsed ? { program: 'spl-token', parsed: { type: 'mint', info: { decimals: 0, supply: '1000', isInitialized: true, mintAuthority: null, freezeAuthority: null } }, space: 82 } : [Buffer.alloc(82).toString('base64'), 'base64'],
          executable: false, lamports: 1461600, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 82,
        } } });
      }
      ataReads.push(params[0]);
      if (params[0] === ataOf(R5)) return reply({ error: { code: -32005, message: 'node is behind' } });
      if (existing.has(params[0])) return reply({ result: { ...slot, value: { data: [Buffer.alloc(165).toString('base64'), 'base64'], executable: false, lamports: ATA_RENT, owner: SOL_TOKEN_PROGRAM, rentEpoch: 0, space: 165 } } });
      return reply({ result: { ...slot, value: null } });
    }
    if (method === 'getMinimumBalanceForRentExemption') return reply({ result: ATA_RENT });
    return reply({ error: { code: -32601, message: `mock: ${method} not served` } });
  });
});
await new Promise((r) => solRpc.listen(0, '127.0.0.1', r));

/* The hosted API: records every send and sign it is asked for. */
const custodian = [];
let broadcasts = 0;
const api = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    const m = /^\/wallets\/1\/(send|sign)/.exec(req.url);
    if (req.method === 'POST' && m) {
      const body = json(raw) || {};
      custodian.push({ op: m[1], body });
      if (body.token_mint) return res.end(JSON.stringify({ signed_tx: 'AQID', signature: bs58.encode(Buffer.alloc(64, custodian.length)), chain_id: 900 }));
      broadcasts++;
      return res.end(JSON.stringify({ success: true, tx_hash: '0x' + broadcasts.toString(16).padStart(64, '0'), chain_id: 8453 }));
    }
    if (req.method === 'POST') return res.end(JSON.stringify({ success: true, result: '0x', chain_id: 8453 }));
    res.end(JSON.stringify({ id: 1, address: '0x1111111111111111111111111111111111111111' }));
  });
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const HOSTED = { AGENTWALLET_API_URL: `http://127.0.0.1:${api.address().port}`, AGENTWALLET_USER: 'u', AGENTWALLET_PASS: 'p' };
const policyEnv = (name, policy) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify(policy));
  return cleanEnv({ ...HOSTED, AGENTWALLET_POLICY: file, AGENTWALLET_LEDGER: join(dir, `${name}-ledger.jsonl`), AGENTWALLET_SOLANA_RPC_900: `http://127.0.0.1:${solRpc.address().port}` });
};
const signSpl = (to) => ({ name: 'sign_transaction', arguments: { wallet_id: 1, to, chain_id: 900, value: '1', token_mint: mint } });

{
  // 0.003 SOL a day holds one token-account rent (0.00203928) and not two.
  const env = policyEnv('rent', { version: 1, native_budget: { 900: { daily: '0.003' } }, assets: { allow: ['900:' + mint] } });
  const r = await session(env, [signSpl(R1), signSpl(R2), signSpl(R3), signSpl(R5), { name: 'list_payments', arguments: { limit: 20 } }, { name: 'spend_policy', arguments: {} }]);
  const asked = custodian.map((c) => c.body.to);
  const lp = json(r.out[4]);
  const dump = () => JSON.stringify({ out: r.out.slice(0, 4).map((x) => x.slice(0, 260)), asked, stderr: r.stderr.slice(-300) });

  await check('the first sign to a recipient with no token account goes to the custodian, and the ledger holds the rent as its own line', () => {
    assert.match(r.out[0], /signed_tx/, dump());
    const rent = (lp?.payments || []).filter((p) => p.method === 'rent');
    assert.equal(rent.length, 1, JSON.stringify(lp?.payments));
    assert.equal(rent[0].raw, String(ATA_RENT));
    assert.equal(rent[0].to, R1);
    assert.equal(rent[0].asset, '');
    assert.equal(rent[0].outcome, 'signed', JSON.stringify(rent[0]));
  });
  await check('a second fresh recipient is refused by native_budget and never reaches the custodian', () => {
    assert.match(r.out[1], /native_budget\.900.*daily budget of 0\.003 would be exceeded/, dump());
    assert.equal(asked.includes(R2), false, dump());
  });
  await check('control: a recipient whose token account exists pays no rent and is signed under the same budget', () => {
    assert.match(r.out[2], /signed_tx/, dump());
    assert.equal(asked.includes(R3), true, dump());
    assert.equal((lp?.payments || []).filter((p) => p.method === 'rent' && p.to === R3).length, 0, 'no rent line for a recipient whose account exists');
  });
  await check('when the recipient\'s token account cannot be read the sign is refused, and the custodian is not asked', () => {
    assert.match(r.out[3], /could not be read/, dump());
    assert.match(r.out[3], /Nothing was signed/, dump());
    assert.equal(asked.includes(R5), false, dump());
  });
  await check('spend_policy shows the rent as native spend on chain 900', () => {
    const sp = json(r.out[5]);
    assert.equal(sp?.budgets?.native?.['900']?.daily?.spent, '0.00203928', r.out[5].slice(0, 400));
  });
}
{
  const env = policyEnv('norent', { version: 1, assets: { allow: ['900:' + mint] } });
  const before = custodian.length;
  const r = await session(env, [signSpl(R4)]);
  await check('control: a policy that neither counts nor refuses SOL makes no reading, and the sign goes out as before', () => {
    assert.match(r.out[0], /signed_tx/, r.out[0].slice(0, 300) + r.stderr.slice(-300));
    assert.equal(custodian.length, before + 1);
    assert.equal(ataReads.includes(ataOf(R4)), false, 'the recipient\'s token account was read');
  });
}

/* B. a broadcast receipt outlives the window until it is delivered */
console.log('\nB. A broadcast transfer the endpoint never delivered is not paid twice (waits 62 seconds)\n');

{
  const env = cleanEnv({ ...HOSTED, AGENTWALLET_AUTOPAY_ASSETS: 'native', AGENTWALLET_X402_MAX_TIMEOUT: '60' });
  const startHits = paidHits.length;
  const startSends = broadcasts;
  const r = await session(env, [
    pay(at('/withheld')), pay(at('/delivered')), pay(at('/drift')),
    { sleep: 62000 },
    pay(at('/withheld')), pay(at('/delivered')), pay(at('/drift')),
  ], { preload: true });
  const rows = r.out.map(json);
  const hits = paidHits.slice(startHits);
  const dump = () => JSON.stringify({ sends: broadcasts - startSends, rows: rows.map((x) => x && { made: x.payment_made, reused: x.authorization_reused, tx: String(x.tx_hash).slice(-4), error: String(x.error ?? '').slice(0, 120) }), stderr: r.stderr.slice(-300) });

  await check('control: three purchases, three transfers; the one answered with a refusal reads payment_made null', () => {
    assert.equal(rows[0]?.payment_made, null, dump());
    assert.equal(rows[1]?.payment_made, true, dump());
    assert.match(String(rows[0]?.tx_hash), /^0x[0-9a-f]{64}$/, dump());
    assert.equal(broadcasts - startSends >= 3, true, dump());
  });
  await check('the refusal says a repeat call re-sends the hash and pays nothing more', () => {
    assert.match(String(rows[0]?.payment_note), /re-sends this hash/, dump());
  });
  await check('after the window, an identical call for the purchase that was never delivered re-sends the first hash and broadcasts nothing', () => {
    assert.equal(rows[3]?.authorization_reused, true, dump());
    assert.equal(rows[3]?.tx_hash, rows[0]?.tx_hash, dump());
    assert.equal(hits.filter((h) => h.path === '/withheld').map((h) => h.txHash).every((h) => h === rows[0]?.tx_hash), true, dump());
  });
  await check('control: a purchase the endpoint delivered is finished, and the same call after the window pays anew', () => {
    assert.equal(rows[4]?.authorization_reused, false, dump());
    assert.equal(rows[4]?.payment_made, true, dump());
    assert.notEqual(rows[4]?.tx_hash, rows[1]?.tx_hash, dump());
  });
  await check('after the window, a changed requirement for the undelivered purchase is refused and names the transfer already made', () => {
    assert.equal(rows[5]?.payment_made, false, dump());
    assert.match(String(rows[5]?.error), /does not expire/, dump());
    assert.equal(rows[5]?.live_authorization?.tx_hash, rows[2]?.tx_hash, dump());
    assert.equal(rows[5]?.live_authorization?.valid_until, null, dump());
  });
  await check('four transfers in all: nothing was paid twice for an undelivered purchase', () => {
    assert.equal(broadcasts - startSends, 4, dump());
  });
}

evmNode.close();
paywall.close();
solRpc.close();
api.close();

console.log(`\n${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
