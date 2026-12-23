/**
 * Tests for check_token_risk on Solana (src/solana-token-risk.ts).
 *
 * Part 1 scores eight real mints from their raw mainnet bytes (recorded
 * 2026-12-22, test/fixtures). Part 2 builds the traps no well-known token
 * carries (non-transferable, paused, frozen by default, a high fee, frozen
 * holders, one wallet holding most of the supply) byte by byte, the way
 * ata-rent-size.test.mjs builds its mints. Part 3 drives assessTokenRisk
 * through a mock cluster: the genesis check, a missing account, an RPC that
 * refuses the holder read, and holders that are not this mint's accounts.
 * Nothing is fetched from the network.
 *
 * Run with: node test/solana-token-risk.test.mjs
 */
import assert from 'node:assert';
import http from 'node:http';
import fs from 'node:fs';
import { Keypair, PublicKey } from '@solana/web3.js';

const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022 = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';

const { assessSplMint, decodeTokenAccount } = await import('../build/solana-token-risk.js');

let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  ok  ${name}`); };
const fresh = () => Keypair.generate().publicKey;
const has = (r, f) => r.flags.includes(f);

/* ── Part 1: real mainnet mints ─────────────────────────────────── */
console.log('Part 1: real mints (mainnet bytes, 2026-12-22)');
const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/solana-mints-2026-12-22.json', import.meta.url)));
const real = Object.fromEntries(fixture.mints.map(m => [m.symbol, assessSplMint(m.mint, m.owner, Buffer.from(m.data_base64, 'base64'))]));

check('JUP: no mint or freeze authority, nothing flagged', () => {
  assert.equal(real.JUP.level, 'low'); assert.equal(real.JUP.score, 0); assert.deepEqual(real.JUP.flags, []);
});
check('USDC: mint and freeze authority found, capped as a known stablecoin', () => {
  assert.ok(has(real.USDC, 'mintable') && has(real.USDC, 'freezable'));
  assert.equal(real.USDC.score, 5); assert.equal(real.USDC.level, 'low');
  assert.ok(real.USDC.notes.some(n => /USDC: a known stablecoin/.test(n)));
});
check('JupUSD: mint + freeze, not in the registry, so medium', () => {
  assert.equal(real.JupUSD.level, 'medium'); assert.equal(real.JupUSD.score, 45);
});
check("NVDAx: xStocks' delegate is named as the issuer's, not as an unknown taker", () => {
  assert.ok(has(real.NVDAx, 'permanent_delegate_issuer')); assert.ok(!has(real.NVDAx, 'permanent_delegate'));
  assert.ok(real.NVDAx.notes.some(n => /xStocks/.test(n) && /does not show that/.test(n)), 'names the holder, never vouches for the token');
  assert.ok(has(real.NVDAx, 'transfer_pausable'));
});
check("PYUSD: Paxos' delegate, the fee authority and the close authority are all read from Token-2022", () => {
  for (const f of ['permanent_delegate_issuer', 'fee_modifiable', 'mint_close_authority', 'mintable', 'freezable']) assert.ok(has(real.PYUSD, f), f);
  assert.ok(real.PYUSD.notes.some(n => /Paxos/.test(n)));
});
check('CASH: a delegate not on the issuer list scores in full', () => {
  assert.ok(has(real.CASH, 'permanent_delegate')); assert.equal(real.CASH.level, 'high');
});
check('SAFEMARS: a transfer fee with an authority that can raise it', () => {
  assert.ok(has(real.SAFEMARS, 'transfer_fee') && has(real.SAFEMARS, 'fee_modifiable'));
  assert.equal(real.SAFEMARS.level, 'medium');
});
check('SNGLRTY: a Token-2022 mint with only harmless extensions', () => {
  assert.deepEqual(real.SNGLRTY.flags, []); assert.equal(real.SNGLRTY.level, 'low');
});
check('every real answer says what it did not check', () => {
  for (const r of Object.values(real)) assert.ok(r.notes.some(n => /Holder count needs an indexer/.test(n)) && r.notes.some(n => /Liquidity was not checked/.test(n)));
});

/* ── Part 2: traps built byte by byte ───────────────────────────── */
console.log('Part 2: traps built by the test');
const NONE = new Uint8Array(4);
const SOME = Uint8Array.from([1, 0, 0, 0]);
const u64le = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
/** A classic 82-byte mint. */
function mint({ mintAuth = null, freezeAuth = null, supply = 1_000_000n, decimals = 6 } = {}) {
  return Uint8Array.from([
    ...(mintAuth ? SOME : NONE), ...(mintAuth ? mintAuth.toBytes() : new Uint8Array(32)),
    ...u64le(supply), decimals, 1,
    ...(freezeAuth ? SOME : NONE), ...(freezeAuth ? freezeAuth.toBytes() : new Uint8Array(32)),
  ]);
}
/** A Token-2022 mint: the classic layout padded to 165, type byte 1, then [type, value bytes] entries. */
function mint2022(entries, base = {}) {
  const bytes = [...mint(base), ...new Uint8Array(165 - 82), 1];
  for (const [type, value] of entries) bytes.push(type & 0xff, type >> 8, value.length & 0xff, value.length >> 8, ...value);
  return Uint8Array.from(bytes);
}
const M = fresh().toBase58();
const score2022 = (entries, holders) => assessSplMint(M, TOKEN_2022, mint2022(entries), holders);
function feeConfig(bps, authority = null) {
  const v = new Uint8Array(108);
  if (authority) v.set(authority.toBytes(), 0);
  v[88] = bps & 0xff; v[89] = bps >> 8;   // older fee
  v[106] = bps & 0xff; v[107] = bps >> 8; // newer fee
  return v;
}

check('non-transferable: high', () => { const r = score2022([[9, []]]); assert.ok(has(r, 'non_transferable')); assert.equal(r.level, 'high'); });
check('paused right now: 100', () => {
  const v = new Uint8Array(33); v.set(fresh().toBytes(), 0); v[32] = 1;
  const r = score2022([[26, v]]); assert.ok(has(r, 'paused')); assert.equal(r.score, 100);
});
check('pausable but running: medium', () => {
  const v = new Uint8Array(33); v.set(fresh().toBytes(), 0);
  const r = score2022([[26, v]]); assert.ok(has(r, 'transfer_pausable')); assert.equal(r.level, 'medium');
});
check('accounts frozen by default: high', () => { const r = score2022([[6, [2]]]); assert.ok(has(r, 'default_frozen')); assert.equal(r.level, 'high'); });
check('accounts initialized by default: nothing flagged', () => assert.deepEqual(score2022([[6, [1]]]).flags, []));
check('a fee of half or more is high on its own', () => {
  const r = score2022([[1, feeConfig(5000)]]); assert.ok(has(r, 'transfer_fee_high')); assert.equal(r.level, 'high');
});
check('a 15% fee is a high fee; a 1% fee is only noted', () => {
  assert.ok(has(score2022([[1, feeConfig(1500)]]), 'transfer_fee_high'));
  const low = score2022([[1, feeConfig(100)]]); assert.ok(has(low, 'transfer_fee')); assert.equal(low.level, 'low');
});
check('a transfer hook: a program is flagged; an authority that can install one later is flagged too; neither is nothing', () => {
  const v = new Uint8Array(64); v.set(fresh().toBytes(), 32);
  assert.ok(has(score2022([[14, v]]), 'transfer_hook'));
  const dormant = new Uint8Array(64); dormant.set(fresh().toBytes(), 0); // authority set, program not (yet)
  const r = score2022([[14, dormant]]);
  assert.ok(has(r, 'transfer_hook_modifiable')); assert.equal(r.level, 'medium');
  assert.deepEqual(score2022([[14, new Uint8Array(64)]]).flags, []);
});
check('an all-zero permanent delegate is no delegate', () => assert.deepEqual(score2022([[12, new Uint8Array(32)]]).flags, []));
check('a truncated extension entry is not read past the data', () => {
  const bytes = [...mint2022([]), 12, 0, 32, 0, 1, 2, 3]; // says 32 bytes, has 3
  assert.deepEqual(assessSplMint(M, TOKEN_2022, Uint8Array.from(bytes)).flags, []);
});
check('a wallet or a token account is not a mint', () => {
  assert.ok(has(assessSplMint(M, '11111111111111111111111111111111', new Uint8Array(0)), 'not_a_mint'));
  assert.ok(has(assessSplMint(M, TOKEN_PROGRAM, new Uint8Array(165)), 'not_a_mint'));
  const uninitialized = mint(); uninitialized[45] = 0;
  assert.ok(has(assessSplMint(M, TOKEN_PROGRAM, uninitialized), 'not_a_mint'));
});
check('a mint owned by some other program is not a mint', () => {
  assert.ok(has(assessSplMint(M, fresh().toBase58(), mint()), 'not_a_mint'));
});

const wallet = () => fresh().toBase58();
const pda = PublicKey.findProgramAddressSync([Buffer.from('pool')], new PublicKey(TOKEN_PROGRAM))[0].toBase58();
const classic = (holders) => assessSplMint(M, TOKEN_PROGRAM, mint({ supply: 1_000_000n }), holders);
check('frozen holder accounts: high, and counted', () => {
  const r = classic([{ amount: 10n, owner: wallet(), frozen: true }, { amount: 10n, owner: wallet(), frozen: false }]);
  assert.ok(has(r, 'holders_frozen')); assert.equal(r.level, 'high');
  assert.ok(r.notes.some(n => /1 of the 2 largest/.test(n)));
});
check('one wallet with 60% of the supply: flagged with its share', () => {
  const r = classic([{ amount: 600_000n, owner: wallet(), frozen: false }]);
  assert.ok(has(r, 'top_holder_over_50pct')); assert.equal(r.top_holder_percent, 60);
});
check('one wallet spread over three token accounts is added up', () => {
  const w = wallet();
  const r = classic([200_000n, 200_000n, 200_000n].map(amount => ({ amount, owner: w, frozen: false })));
  assert.ok(has(r, 'top_holder_over_50pct')); assert.equal(r.top_holder_percent, 60);
});
check('a pool (off-curve owner) holding 90% is not a wallet', () => {
  const r = classic([{ amount: 900_000n, owner: pda, frozen: false }, { amount: 100_000n, owner: wallet(), frozen: false }]);
  assert.deepEqual(r.flags, []); assert.equal(r.top_holder_percent, 10);
});
check('burned tokens (incinerator) are not a holder, and shares are of what is left', () => {
  assert.deepEqual(classic([{ amount: 900_000n, owner: '1nc1nerator11111111111111111111111111111111', frozen: false }]).flags, []);
  const r = classic([{ amount: 500_000n, owner: '1nc1nerator11111111111111111111111111111111', frozen: false }, { amount: 300_000n, owner: wallet(), frozen: false }]);
  assert.ok(has(r, 'top_holder_over_50pct')); assert.equal(r.top_holder_percent, 60, '300k of the 500k left, not of the 1M supply');
});
check('a pool or vault holding most of the supply is shown in the notes, not scored', () => {
  const r = classic([{ amount: 900_000n, owner: pda, frozen: false }]);
  assert.deepEqual(r.flags, []); assert.ok(r.notes.some(n => /program-derived account .* holds 90%/.test(n)));
});
check('no holder data: says so instead of guessing', () => {
  assert.ok(classic(undefined).notes.some(n => /could not be read/.test(n)));
});
check('the trust cap does not hide a token that cannot move', () => {
  const usdc = fixture.mints.find(m => m.symbol === 'USDC');
  const r = assessSplMint(usdc.mint, TOKEN_2022, mint2022([[9, []]]));
  assert.ok(r.score >= 60);
});

/* ── Part 3: through a mock cluster ─────────────────────────────── */
console.log('Part 3: assessTokenRisk through a mock cluster');
const MINT = fresh();
const OWNER_A = fresh(), OWNER_B = fresh();
const tokenAccount = (mintKey, owner, amount, frozen = false) => {
  const b = new Uint8Array(165);
  b.set(mintKey.toBytes(), 0); b.set(owner.toBytes(), 32); b.set(u64le(amount), 64); b[108] = frozen ? 2 : 1;
  return b;
};
const acct = (owner, bytes) => ({ data: [Buffer.from(bytes).toString('base64'), 'base64'], executable: false, lamports: 2039280, owner, rentEpoch: 0, space: bytes.length });
const TA = fresh().toBase58(), TB = fresh().toBase58(), FOREIGN = fresh().toBase58();
const ACCOUNTS = {
  [MINT.toBase58()]: acct(TOKEN_PROGRAM, mint({ supply: 1_000_000n, freezeAuth: fresh() })),
  [TA]: acct(TOKEN_PROGRAM, tokenAccount(MINT, OWNER_A, 700_000n, true)),
  [TB]: acct(TOKEN_PROGRAM, tokenAccount(MINT, OWNER_B, 300_000n)),
  [FOREIGN]: acct(TOKEN_PROGRAM, tokenAccount(fresh(), OWNER_A, 1n, true)), // another mint's account: must be ignored
};
const calls = [];
function cluster(genesis, { refuseLargest = false, largest = [TA, TB, FOREIGN] } = {}) {
  const server = http.createServer((req, res) => {
    let body = ''; req.on('data', c => (body += c)); req.on('end', () => {
      const { id, method, params } = JSON.parse(body);
      calls.push(method);
      const send = (o) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ jsonrpc: '2.0', id, ...o })); };
      if (method === 'getGenesisHash') return send({ result: genesis });
      if (method === 'getAccountInfo') return send({ result: { context: { slot: 1 }, value: ACCOUNTS[params[0]] ?? null } });
      if (method === 'getTokenLargestAccounts') {
        if (refuseLargest) return send({ error: { code: 429, message: 'Too many requests for a specific RPC call' } });
        return send({ result: { context: { slot: 1 }, value: largest.map(address => ({ address, amount: '1', decimals: 6, uiAmount: 0, uiAmountString: '0' })) } });
      }
      if (method === 'getMultipleAccounts') return send({ result: { context: { slot: 1 }, value: params[0].map(a => ACCOUNTS[a] ?? null) } });
      if (method === 'getSignaturesForAddress') return send({ result: [] }); // no trades: no pool found
      send({ error: { code: -32601, message: `unexpected ${method}` } });
    });
  });
  return new Promise(r => server.listen(0, '127.0.0.1', () => r(server)));
}
const { assessTokenRisk } = await import('../build/token-risk.js');
async function withCluster(genesis, opts, fn) {
  const server = await cluster(genesis, opts);
  process.env.AGENTWALLET_SOLANA_RPC_900 = `http://127.0.0.1:${server.address().port}`;
  try { await fn(); } finally { server.close(); }
}
const checkAsync = async (name, fn) => { await fn(); passed++; console.log(`  ok  ${name}`); };

await withCluster(MAINNET_GENESIS, {}, async () => {
  await checkAsync('reads the mint and its holders; another mint\'s account in the answer is ignored', async () => {
    calls.length = 0;
    const r = await assessTokenRisk(900, MINT.toBase58());
    assert.equal(r.source, 'onchain');
    assert.ok(has(r, 'freezable') && has(r, 'holders_frozen') && has(r, 'top_holder_over_50pct'));
    assert.ok(r.notes.some(n => /1 of the 2 largest/.test(n)), 'the foreign frozen account was not counted');
    assert.equal(r.top_holder_percent, 70);
    assert.deepEqual([...new Set(calls)].sort(), ['getAccountInfo', 'getGenesisHash', 'getMultipleAccounts', 'getSignaturesForAddress', 'getTokenLargestAccounts']);
    assert.ok(r.notes.some(n => /No pool found/.test(n)), 'no trades: liquidity unknown, never guessed');
  });
  await checkAsync('no account at the address: unknown, never low', async () => {
    const r = await assessTokenRisk(900, fresh().toBase58());
    assert.equal(r.level, 'unknown'); assert.ok(has(r, 'not_found'));
  });
});
await withCluster(MAINNET_GENESIS, { refuseLargest: true }, async () => {
  await checkAsync('an RPC that refuses the holder read still scores the mint, and says what it skipped', async () => {
    const r = await assessTokenRisk(900, MINT.toBase58());
    assert.ok(has(r, 'freezable')); assert.ok(!has(r, 'holders_frozen'));
    assert.ok(r.notes.some(n => /could not be read/.test(n)));
  });
});
await withCluster(DEVNET_GENESIS, {}, async () => {
  await checkAsync('an RPC serving another cluster is refused before anything is read', async () => {
    await assert.rejects(assessTokenRisk(900, MINT.toBase58()), /genesis|cluster/i);
  });
});
await checkAsync('check_token_risk on Solana honours AGENTWALLET_TOKEN_RISK=0: the RPC is not asked about the token', async () => {
  const { spawn } = await import('node:child_process');
  const server = await cluster(MAINNET_GENESIS);
  calls.length = 0;
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('AGENTWALLET_')) delete env[k];
  Object.assign(env, { AGENTWALLET_SOLANA_KEY: JSON.stringify(Array.from(Keypair.generate().secretKey)), AGENTWALLET_SOLANA_RPC_900: `http://127.0.0.1:${server.address().port}`, AGENTWALLET_TOKEN_RISK: '0' });
  const child = spawn(process.execPath, ['build/index.js'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', d => { out += d; });
  const send = (m) => child.stdin.write(JSON.stringify(m) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
  send({ jsonrpc: '2.0', id: 100, method: 'tools/call', params: { name: 'check_token_risk', arguments: { token: MINT.toBase58(), chain_id: 900 } } });
  const text = await new Promise((resolve) => {
    const limit = setTimeout(() => resolve('TIMEOUT'), 60_000);
    const timer = setInterval(() => {
      const r = out.split('\n').filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).find(x => x && x.id === 100);
      if (r) { clearInterval(timer); clearTimeout(limit); resolve(r.result?.content?.[0]?.text ?? JSON.stringify(r)); }
    }, 50);
  });
  child.kill(); server.close();
  assert.match(text, /"source": "none"/); assert.match(text, /disabled by AGENTWALLET_TOKEN_RISK=0/);
  assert.ok(!calls.includes('getAccountInfo') && !calls.includes('getTokenLargestAccounts'), `asked: ${calls.join(',')}`);
});
check('decodeTokenAccount: owner, amount and frozen state', () => {
  const t = decodeTokenAccount(tokenAccount(MINT, OWNER_A, 5n, true));
  assert.equal(t.owner, OWNER_A.toBase58()); assert.equal(t.amount, 5n); assert.equal(t.frozen, true);
  assert.equal(decodeTokenAccount(new Uint8Array(82)), null);
});

/* ── Part 4: liquidity (real pool bytes, 2026-12-23) ───────────── */
console.log('Part 4: liquidity');
const { decodePool, decodePumpCurve, solUsdFromPyth } = await import('../build/solana-liquidity.js');
const pools = JSON.parse(fs.readFileSync(new URL('./fixtures/solana-pools-2026-12-23.json', import.meta.url))).accounts;
const bytes = (n) => Buffer.from(pools[n].data_base64, 'base64');
const WSOL = 'So11111111111111111111111111111111111111112';
check('PumpSwap pool: SOLC against SOL, its SOL vault and LP mint', () => {
  const p = decodePool(pools.pumpswap_SOLC.owner, bytes('pumpswap_SOLC'), '9Dhqtqn6CbMobNBcEZVDD6MUNJjsxdx4RNrtKWAUSoLC');
  assert.equal(p.venue, 'PumpSwap'); assert.equal(p.quote, WSOL); assert.ok(p.quoteVault && p.lpMint && p.lpSupply > 0n);
});
check('Raydium CPMM pool: USELESS against SOL (mint on the other side)', () => {
  const p = decodePool(pools.cpmm_USELESS.owner, bytes('cpmm_USELESS'), 'Dz9mQ9NzkBcCsuGPFJ3r1bS4wgqKMHBPiVuniW8Mbonk');
  assert.equal(p.venue, 'Raydium CPMM'); assert.equal(p.quote, WSOL); assert.ok(p.lpSupply > 0n);
});
check('Meteora DAMM v2 pool: Rings against SOL, no LP token', () => {
  const p = decodePool(pools.dammv2_Rings.owner, bytes('dammv2_Rings'), '65iH8k736QNhuUHm1tt8X7yJXpJ517HPPq8BrVdwring');
  assert.equal(p.venue, 'Meteora DAMM v2'); assert.equal(p.quote, WSOL); assert.equal(p.lpMint, null);
});
check('concentrated-liquidity pools decoded from their own mint and vault fields: Orca, Raydium CLMM, Meteora DLMM', () => {
  const JUP = 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN';
  for (const [n, venue] of [['orca_JUP_SOL', 'Orca Whirlpool'], ['dlmm_JUP_SOL', 'Meteora DLMM']]) {
    const p = decodePool(pools[n].owner, bytes(n), JUP);
    assert.equal(p.venue, venue); assert.equal(p.quote, WSOL); assert.ok(p.quoteVault && p.tokenVault && p.quoteVault !== p.tokenVault); assert.equal(p.lpMint, null);
  }
  const clmm = bytes('clmm_RAY_SOL'), other = new PublicKey(clmm.subarray(105, 137)).toBase58();
  assert.equal(decodePool(pools.clmm_RAY_SOL.owner, clmm, other).venue, 'Raydium CLMM');
  assert.equal(decodePool(pools.orca_JUP_SOL.owner, bytes('orca_JUP_SOL'), 'DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263'), null, 'a pool of other tokens');
});
check("a pool that doesn't name the token is not its pool (trades route through many)", () => {
  assert.equal(decodePool(pools.cpmm_USELESS.owner, bytes('cpmm_USELESS'), '65iH8k736QNhuUHm1tt8X7yJXpJ517HPPq8BrVdwring'), null);
  assert.equal(decodePool(fresh().toBase58(), bytes('cpmm_USELESS'), 'Dz9mQ9NzkBcCsuGPFJ3r1bS4wgqKMHBPiVuniW8Mbonk'), null, 'unknown owner program');
});
check('pump.fun curve: SOL drawable and not complete', () => {
  const c = decodePumpCurve(bytes('pump_curve_CK6J')); assert.equal(c.complete, false); assert.ok(c.realSol >= 0);
});
check("Pyth SOL/USD: priced when fresh, refused when stale, from another program, or another feed", () => {
  const d = bytes('pyth_sol_usd'), published = Number(d.readBigInt64LE(93));
  const price = solUsdFromPyth(pools.pyth_sol_usd.owner, d, published + 10);
  assert.ok(price > 1 && price < 10_000, String(price));
  assert.equal(solUsdFromPyth(pools.pyth_sol_usd.owner, d, published + 301), null, 'over 5 minutes old');
  assert.equal(solUsdFromPyth(fresh().toBase58(), d, published + 10), null, 'not the Pyth receiver');
  const other = Buffer.from(d); other[41] ^= 1; assert.equal(solUsdFromPyth(pools.pyth_sol_usd.owner, other, published + 10), null, 'another feed');
});
const plain = fixture.mints.find(m => m.symbol === 'JUP');
const withMarket = (market, searched = 'test') => assessSplMint(plain.mint, plain.owner, Buffer.from(plain.data_base64, 'base64'), undefined, { market, searched });
const mk = (o) => ({ venue: 'PumpSwap', pool: fresh().toBase58(), quote: WSOL, quoteAmount: 1, quoteUsd: 100, lpBurnedPct: 100, byAddress: true, ...o });
check('under $5,000 to sell into: liquidity_low; under $50,000: thin; more: no flag', () => {
  assert.ok(has(withMarket(mk({ quoteUsd: 646 })), 'liquidity_low')); assert.equal(withMarket(mk({ quoteUsd: 646 })).level, 'medium');
  assert.ok(has(withMarket(mk({ quoteUsd: 20_000 })), 'liquidity_thin'));
  assert.deepEqual(withMarket(mk({ quoteUsd: 500_000 })).flags, []);
});
check('a wallet holding most of the remaining LP: pullable; burned LP: said, not flagged', () => {
  const r = withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 0, lpTopHolder: { owner: fresh().toBase58(), pct: 90, wallet: true }, lpWallets: { top3Pct: 90, allPct: 90, top3: [fresh().toBase58()] } }));
  assert.ok(has(r, 'liquidity_pullable'));
  const split = withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 0, lpTopHolder: { owner: fresh().toBase58(), pct: 20, wallet: true }, lpWallets: { top3Pct: 60, allPct: 70, top3: [fresh().toBase58(), fresh().toBase58(), fresh().toBase58()] } }));
  assert.ok(has(split, 'liquidity_pullable'), 'LP split over 3 wallets is counted together');
  const many = withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 0, lpTopHolder: { owner: fresh().toBase58(), pct: 10, wallet: true }, lpWallets: { top3Pct: 30, allPct: 80, top3: [] } }));
  assert.ok(!has(many, 'liquidity_pullable') && many.unchecked.includes('lp_withdrawal') && !many.notes.some(n => /spread out/.test(n)));
  assert.ok(withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 99.98 })).notes.some(n => /99.98% of the pool's LP tokens are burned/.test(n)));
});
check('a program address holding most of the LP: named, not called spread out or unreadable, and marked unchecked', () => {
  const owner = fresh().toBase58(), r = withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 0, lpTopHolder: { owner, pct: 97, wallet: false } }));
  assert.ok(!has(r, 'liquidity_pullable')); assert.ok(r.notes.some(n => n.includes(owner) && /was not checked/.test(n)));
  assert.ok(r.unchecked.includes('lp_withdrawal'));
});
check('other pools add up: a thin pool with deep pools elsewhere is not low; a dust pool elsewhere does not hide a thin one', () => {
  const deep = withMarket(mk({ quoteUsd: 1, otherPools: [{ venue: 'Orca Whirlpool', pool: fresh().toBase58(), quoteUsd: 2_000_000 }], totalQuoteUsd: 2_000_001 }));
  assert.ok(!has(deep, 'liquidity_low') && !has(deep, 'liquidity_thin'));
  const dust = withMarket(mk({ quoteUsd: 600, otherPools: [{ venue: 'Meteora DLMM', pool: fresh().toBase58(), quoteUsd: 3 }], totalQuoteUsd: 603 }));
  assert.ok(has(dust, 'liquidity_low')); assert.ok(dust.notes.some(n => /about \$603 in all/.test(n)));
  const unpriced = withMarket(mk({ quoteUsd: 600, otherPools: [{ venue: 'Meteora DLMM', pool: fresh().toBase58(), quoteUsd: null }], totalQuoteUsd: null }));
  assert.deepEqual(unpriced.flags, []); assert.ok(unpriced.unchecked.includes('liquidity'));
});
check('pools found in trades: scored when they hold 10% of the supply or more, else "at least", not scored (PUMP, 2026-12-23)', () => {
  const supply = Buffer.from(plain.data_base64, 'base64').readBigUInt64LE(36);
  const side = withMarket(mk({ quoteUsd: 2_719, byAddress: false, venue: 'Orca Whirlpool', tokenInPools: supply / 1000n }));
  assert.deepEqual(side.flags, ['liquidity_unconfirmed']); assert.equal(side.level, 'low'); assert.ok(side.notes.some(n => /about \$2,719/.test(n) && / 0\.\d+% of the supply/.test(n))); assert.ok(side.unchecked.includes('liquidity'));
  const deepSide = withMarket(mk({ quoteUsd: 2_000_000, byAddress: false, tokenInPools: supply / 1000n }));
  assert.deepEqual(deepSide.flags, []); assert.ok(deepSide.notes.some(n => /At least \$2,000,000/.test(n)));
  assert.ok(has(withMarket(mk({ quoteUsd: 2_719, byAddress: false, tokenInPools: supply / 4n })), 'liquidity_low'), 'holds 25%: its market');
  assert.deepEqual(withMarket(mk({ quoteUsd: 2_719, byAddress: false })).flags, ['liquidity_unconfirmed'], 'share unknown: only the light flag');
});
check('LP holders unreadable: says unknown; SOL unpriced: not scored; no pool: unknown; each listed in unchecked', () => {
  const lp = withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 10 }));
  assert.ok(lp.notes.some(n => /could not be read on this RPC/.test(n))); assert.ok(lp.unchecked.includes('lp_withdrawal'));
  const unpriced = withMarket(mk({ quoteUsd: null })); assert.deepEqual(unpriced.flags, []); assert.ok(unpriced.notes.some(n => /could not be priced/.test(n)));
  const none = withMarket(null, 'pump.fun curve and PumpSwap pool, newest trades'); assert.deepEqual(none.flags, []); assert.ok(none.notes.some(n => /No pool found/.test(n)));
  assert.deepEqual(none.unchecked, ['holders', 'liquidity']);
  assert.deepEqual(withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 100 })).unchecked, ['holders'], 'a burned pool leaves only the holder read (no holders given here)');
  assert.ok(withMarket(mk({ quoteUsd: 500_000, lpBurnedPct: 100, otherPools: [{ venue: 'Orca Whirlpool', pool: fresh().toBase58(), quoteUsd: 9, lpBurnedPct: null }], totalQuoteUsd: 500_009 })).unchecked.includes('lp_withdrawal'), 'positions in another pool: not read');
});

console.log(`\n${passed} passed`);
