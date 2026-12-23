/**
 * Where an SPL token can be sold, and how much, read from the wallet's own
 * Solana RPC (no market-data service). The mint check cannot see the most
 * common rug: a pool too thin to sell into, or one its creator can withdraw.
 *
 * Covered, each layout checked on live mainnet pools (2026-12-23):
 *  - pump.fun's launch curve and its PumpSwap pool, found by address: both are
 *    program-derived from the mint.
 *  - otherwise the token's newest trades are read and any PumpSwap, Raydium
 *    CPMM or Meteora DAMM v2 pool in them is kept only if its own mint fields
 *    name this token, paired with SOL, USDC or USDT.
 * Concentrated-liquidity pools (Orca, Raydium CLMM, Meteora DLMM) and other
 * launch curves are not read; the answer then says liquidity is unknown.
 * SOL is priced from Pyth's on-chain SOL/USD account, used only when fresh.
 */
import { Connection, PublicKey } from '@solana/web3.js';

const P = (s: string) => new PublicKey(s);
const PUMP = P('6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P');
const PUMPSWAP = P('pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA');
const CPMM = 'CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C';
const DAMM_V2 = 'cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG';
const WSOL = 'So11111111111111111111111111111111111111112';
const QUOTES: Record<string, { symbol: string; decimals: number; usd: boolean }> = {
  [WSOL]: { symbol: 'SOL', decimals: 9, usd: false },
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: { symbol: 'USDC', decimals: 6, usd: true },
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: { symbol: 'USDT', decimals: 6, usd: true },
};
/** Pyth's sponsored SOL/USD price account (PriceUpdateV2), its owner program and feed id. */
const PYTH_SOL_USD = P('7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE');
const PYTH_RECEIVER = 'rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ';
const SOL_USD_FEED = 'ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d';

/** Pool layouts: [size, base/quote mint offsets, vault offsets, LP mint and LP count offsets (when LP is a token)]. */
const LAYOUTS: Record<string, { name: string; size: number; mints: [number, number]; vaults: [number, number]; lpMint?: number; lpSupply?: number }> = {
  [PUMPSWAP.toBase58()]: { name: 'PumpSwap', size: 301, mints: [43, 75], vaults: [139, 171], lpMint: 107, lpSupply: 203 },
  [CPMM]: { name: 'Raydium CPMM', size: 637, mints: [168, 200], vaults: [72, 104], lpMint: 136, lpSupply: 333 },
  [DAMM_V2]: { name: 'Meteora DAMM v2', size: 1112, mints: [168, 200], vaults: [232, 264] },
  // Concentrated liquidity: positions, no LP token. Offsets checked on 14 live pools (2026-12-23).
  whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc: { name: 'Orca Whirlpool', size: 653, mints: [101, 181], vaults: [133, 213] },
  CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK: { name: 'Raydium CLMM', size: 1544, mints: [73, 105], vaults: [137, 169] },
  LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo: { name: 'Meteora DLMM', size: 904, mints: [88, 120], vaults: [152, 184] },
};

export interface Market {
  /** Where it trades: 'pump.fun launch curve', 'PumpSwap', 'Raydium CPMM' or 'Meteora DAMM v2'. */
  venue: string;
  pool: string;
  quote: string;
  /** What a seller can draw out: the quote side of the pool, in the quote token. */
  quoteAmount: number;
  /** quoteAmount in USD, or null when SOL could not be priced. */
  quoteUsd: number | null;
  /** Share of the pool's LP tokens burned (never withdrawable), 0-100; null when the pool has no LP token or it was not read. */
  lpBurnedPct: number | null;
  /** Whoever holds most of the remaining LP (added up per owner) and its share; wallet is false for a program address. Absent when not read. */
  lpTopHolder?: { owner: string; pct: number; wallet: boolean };
  /** Shares of the remaining LP held by wallets (on the curve) among its 20 largest accounts: the 3 largest together, and all of them. */
  lpWallets?: { top3Pct: number; allPct: number; top3: string[] };
  /** The token's other pools found in its newest trades, each with its sell side in USD. */
  otherPools?: { venue: string; pool: string; quoteUsd: number | null; lpBurnedPct: number | null }[];
  /** The sell side of every pool found, in USD; null when one of them could not be priced. */
  totalQuoteUsd?: number | null;
  /** True when the pool was found by its address (pump.fun's curve or PumpSwap pool), so it is the token's market; false when found in recent trades. */
  byAddress: boolean;
  /** This token held by every pool found, raw units: set for pools found in trades, to tell the main market from a side pool. */
  tokenInPools?: bigint;
}

const key = (d: Uint8Array, o: number) => new PublicKey(d.subarray(o, o + 32)).toBase58();
function u64(d: Uint8Array, o: number): bigint { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(d[o + i]); return v; }
const i64 = (d: Uint8Array, o: number) => BigInt.asIntN(64, u64(d, o));

/** SOL in USD from Pyth's account, or null unless it is the right account, fully verified and under 5 minutes old. */
export function solUsdFromPyth(owner: string, data: Uint8Array, nowSec = Date.now() / 1000): number | null {
  if (owner !== PYTH_RECEIVER || data.length < 134 || data[40] !== 1) return null; // VerificationLevel::Full
  if (Buffer.from(data.subarray(41, 73)).toString('hex') !== SOL_USD_FEED) return null;
  const price = Number(i64(data, 73)), expo = new DataView(data.buffer, data.byteOffset).getInt32(89, true);
  const published = Number(i64(data, 93));
  if (!(price > 0) || nowSec - published > 300) return null;
  return price * 10 ** expo;
}

/** pump.fun launch curve: SOL a seller can draw (real_sol_reserves) and whether it has moved to its pool. */
export function decodePumpCurve(data: Uint8Array): { realSol: number; complete: boolean } | null {
  if (data.length < 49) return null;
  return { realSol: Number(u64(data, 32)) / 1e9, complete: data[48] === 1 };
}

/** One pool account: its two mints and vaults, when it is a layout we read and names the given mint against a known quote. */
export function decodePool(owner: string, data: Uint8Array, mint: string) {
  const L = LAYOUTS[owner];
  if (!L || data.length !== L.size) return null;
  const m0 = key(data, L.mints[0]), m1 = key(data, L.mints[1]);
  const side = m0 === mint && QUOTES[m1] ? 0 : m1 === mint && QUOTES[m0] ? 1 : -1;
  if (side < 0) return null;
  return {
    venue: L.name, quote: side === 0 ? m1 : m0, quoteVault: key(data, L.vaults[side === 0 ? 1 : 0]), tokenVault: key(data, L.vaults[side === 0 ? 0 : 1]) as string | null,
    lpMint: L.lpMint !== undefined ? key(data, L.lpMint) : null, lpSupply: L.lpSupply !== undefined ? u64(data, L.lpSupply) : null,
  };
}

const pda = (seeds: Uint8Array[], prog: PublicKey) => PublicKey.findProgramAddressSync(seeds, prog)[0];

/**
 * The token's best market among the venues above, or null when none was found.
 * Uses conn for reads every RPC serves, and holderConn (no 429 retries) for the
 * LP holder read that public RPCs refuse.
 */
export async function readMarket(conn: Connection, holderConn: Connection, mint: PublicKey): Promise<{ market: Market | null; searched: string }> {
  const m = mint.toBase58();
  const curve = pda([Buffer.from('bonding-curve'), mint.toBuffer()], PUMP);
  const creator = pda([Buffer.from('pool-authority'), mint.toBuffer()], PUMP);
  const canonical = pda([Buffer.from('pool'), Buffer.from([0, 0]), creator.toBuffer(), mint.toBuffer(), P(WSOL).toBuffer()], PUMPSWAP);
  const [curveAcc, poolAcc, pythAcc] = await conn.getMultipleAccountsInfo([curve, canonical, PYTH_SOL_USD]);
  const solUsd = pythAcc ? solUsdFromPyth(pythAcc.owner.toBase58(), new Uint8Array(pythAcc.data)) : null;
  const usd = (quote: string, amount: number) => (QUOTES[quote].usd ? amount : solUsd !== null ? amount * solUsd : null);

  const c = curveAcc && curveAcc.owner.equals(PUMP) ? decodePumpCurve(new Uint8Array(curveAcc.data)) : null;
  if (c && !c.complete) {
    return { searched: 'pump.fun curve', market: { venue: 'pump.fun launch curve', pool: curve.toBase58(), quote: WSOL, quoteAmount: c.realSol, quoteUsd: usd(WSOL, c.realSol), lpBurnedPct: null, byAddress: true } };
  }

  type Found = NonNullable<ReturnType<typeof decodePool>> & { pool: string };
  const found: Found[] = [];
  const canon = poolAcc && poolAcc.owner.equals(PUMPSWAP) ? decodePool(PUMPSWAP.toBase58(), new Uint8Array(poolAcc.data), m) : null;
  if (canon) found.push({ ...canon, pool: canonical.toBase58() });
  const byAddress = found.length > 0;
  let searched = 'pump.fun curve and PumpSwap pool';
  if (!found.length) {
    // Its newest trades name its pools. Transactions in the newer v1 format need the raw request.
    searched += ', newest trades';
    const sigs = (await conn.getSignaturesForAddress(mint, { limit: 5 })).filter(s => !s.err).slice(0, 2);
    const keys = new Set<string>();
    for (const s of sigs) {
      const r: any = await (conn as any)._rpcRequest('getTransaction', [s.signature, { encoding: 'json', maxSupportedTransactionVersion: 1, commitment: 'confirmed' }]);
      const tx = r?.result;
      if (!tx) continue;
      const all: string[] = [...tx.transaction.message.accountKeys, ...(tx.meta?.loadedAddresses?.writable ?? []), ...(tx.meta?.loadedAddresses?.readonly ?? [])];
      all.forEach(k => keys.add(k));
    }
    const list = [...keys].slice(0, 100).map(k => P(k));
    const infos = list.length ? await conn.getMultipleAccountsInfo(list) : [];
    infos.forEach((acc, i) => {
      const addr = list[i].toBase58();
      const d = acc ? decodePool(acc.owner.toBase58(), new Uint8Array(acc.data), m) : null;
      if (d) found.push({ ...d, pool: addr });
    });
  }
  if (!found.length) return { searched, market: null };

  // Read every pool's quote vault (a token account owned by the pool or its authority: amount at 64) and LP mint (supply at 36).
  const reads = await conn.getMultipleAccountsInfo(found.flatMap(f => [P(f.quoteVault), ...(f.lpMint ? [P(f.lpMint)] : [])]));
  // For pools found in trades: how much of this token they hold, to tell the main market from a side pool.
  const tokenReads = byAddress ? [] : await conn.getMultipleAccountsInfo(found.map(f => P(f.tokenVault ?? f.quoteVault)));
  let tokenInPools = 0n, tokenKnown = !byAddress;
  let i = 0, best: Market | null = null, bestLp: string | null = null, bestLeft = 0n;
  const pools: Market[] = [];
  for (const [n, f] of found.entries()) {
    const vault = reads[i++], lp = f.lpMint ? reads[i++] : null;
    if (!vault || vault.data.length < 72 || key(new Uint8Array(vault.data), 0) !== f.quote) continue;
    const amount = Number(u64(new Uint8Array(vault.data), 64)) / 10 ** QUOTES[f.quote].decimals;
    let burned: number | null = null, left = 0n;
    if (lp && f.lpSupply && f.lpSupply > 0n && lp.data.length >= 44) {
      left = u64(new Uint8Array(lp.data), 36);
      burned = left >= f.lpSupply ? 0 : Number(((f.lpSupply - left) * 10_000n) / f.lpSupply) / 100;
    }
    const mk: Market = { venue: f.venue, pool: f.pool, quote: f.quote, quoteAmount: amount, quoteUsd: usd(f.quote, amount), lpBurnedPct: burned, byAddress };
    if (pools.some(p => p.pool === mk.pool)) continue;
    pools.push(mk);
    if (!byAddress) {
      const t = tokenReads[n];
      if (f.tokenVault && t && t.data.length >= 72 && key(new Uint8Array(t.data), 0) === m) tokenInPools += u64(new Uint8Array(t.data), 64);
      else tokenKnown = false;
    }
    if (!best || (mk.quoteUsd ?? mk.quoteAmount) > (best.quoteUsd ?? best.quoteAmount)) { best = mk; bestLp = f.lpMint; bestLeft = left; }
  }
  if (!best) return { searched, market: null };
  if (!byAddress && tokenKnown) best.tokenInPools = tokenInPools;
  if (pools.length > 1) {
    best.otherPools = pools.filter(p => p !== best).map(p => ({ venue: p.venue, pool: p.pool, quoteUsd: p.quoteUsd, lpBurnedPct: p.lpBurnedPct }));
    best.totalQuoteUsd = pools.every(p => p.quoteUsd !== null) ? pools.reduce((a, p) => a + p.quoteUsd!, 0) : null;
  }
  // Who holds the LP that is left, added up per owner: a wallet holding most of it can withdraw the pool.
  // Public RPCs refuse this read.
  if (bestLp && best.lpBurnedPct !== null && best.lpBurnedPct < 95 && bestLeft > 0n) {
    try {
      const largest = (await holderConn.getTokenLargestAccounts(P(bestLp))).value.slice(0, 20);
      const accs = await holderConn.getMultipleAccountsInfo(largest.map(a => a.address));
      const byOwner = new Map<string, bigint>();
      accs.forEach(acc => {
        if (!acc || acc.data.length < 72 || key(new Uint8Array(acc.data), 0) !== bestLp) return;
        const owner = key(new Uint8Array(acc.data), 32);
        byOwner.set(owner, (byOwner.get(owner) ?? 0n) + u64(new Uint8Array(acc.data), 64));
      });
      const pct = (n: bigint) => Number((n * 10_000n) / bestLeft) / 100;
      const sorted = [...byOwner].sort((a, b) => (b[1] > a[1] ? 1 : b[1] < a[1] ? -1 : 0));
      const wallets = sorted.filter(([o]) => PublicKey.isOnCurve(P(o).toBytes()));
      if (sorted.length) best.lpTopHolder = { owner: sorted[0][0], pct: pct(sorted[0][1]), wallet: PublicKey.isOnCurve(P(sorted[0][0]).toBytes()) };
      // A creator can split LP over a few wallets, so the 3 largest wallets are counted together.
      if (sorted.length) best.lpWallets = { top3Pct: pct(wallets.slice(0, 3).reduce((a, w) => a + w[1], 0n)), allPct: pct(wallets.reduce((a, w) => a + w[1], 0n)), top3: wallets.slice(0, 3).map(w => w[0]) };
    } catch { /* not readable on this RPC: said in the notes */ }
  }
  return { searched, market: best };
}
