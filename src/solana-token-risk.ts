/**
 * Asset risk for an SPL mint, read from the operator's own Solana RPC.
 *
 * check_token_risk covered ERC-20 only: GoPlus has no Solana chain id in its
 * list here, and the on-chain fallback asks name() and decimals(), which a
 * mint does not answer, so every Solana token came back "No risk data could
 * be fetched" (the gap named in issue #13, which began as a question about
 * Solana swaps). On Solana the powers that matter are not hidden in contract
 * code: they are fields of the mint account itself, so one RPC read answers
 * them without a third party. Nothing leaves the operator's RPC, the input is
 * the mint alone, and like the GoPlus path it is a warning, never a block.
 *
 * What it reads, and why each one is scored (weights follow assessGoPlus):
 *  - mint authority: someone can print unlimited new supply (GoPlus is_mintable).
 *  - freeze authority: someone can freeze any holder's account, so they can buy
 *    and never sell. This is the classic Solana honeypot.
 *  - frozen holder accounts among the 20 largest: that freeze power in use.
 *  - Token-2022 extensions: a permanent delegate (moves or burns anyone's
 *    tokens, like owner_change_balance), a transfer hook (a program runs on
 *    every transfer and can refuse it), a transfer fee and who can raise it
 *    (a tax), accounts that start frozen, non-transferable tokens, a pausable
 *    mint (and whether it is paused now), a mint close authority.
 *  - the largest holder that is a wallet (an on-curve key, not a pool, vault or
 *    multisig, which are program-derived and off the curve), as a share of supply.
 * Where it can be sold and how much (solana-liquidity.ts): a pool too thin to
 * sell into, or one a single wallet can withdraw. Holder count needs an
 * indexer, so it is not read and the notes say so.
 */
import { Connection, PublicKey } from '@solana/web3.js';
import type { TokenRisk, RiskLevel } from './token-risk.js';
import { KNOWN_ASSETS } from './x402-payment.js';
import { verifiedSolanaConnection } from './local-solana.js';
import { readMarket, type Market } from './solana-liquidity.js';

const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
/** Tokens sent here are burned: nobody holds its key. Not counted as a holder. */
const INCINERATOR = '1nc1nerator11111111111111111111111111111111';

const MINT_SIZE = 82;
const ACCOUNT_SIZE = 165;
const ACCOUNT_TYPE_MINT = 1;
const STATE_FROZEN = 2;

/* Token-2022 extension types (spl-token-2022 ExtensionType). */
const EXT = {
  TransferFeeConfig: 1,
  MintCloseAuthority: 3,
  DefaultAccountState: 6,
  NonTransferable: 9,
  PermanentDelegate: 12,
  TransferHook: 14,
  Pausable: 26,
} as const;

/**
 * Permanent delegates that belong to a known issuer of tokenized stocks or
 * dollars, matched by the delegate wallet itself, so a copycat token reusing
 * the name still scores in full. The power is real, so it still counts, at
 * the weight of a pausable token: holding it means trusting that issuer.
 * From Solana Pulse's rug rules (KNOWN_ISSUER_DELEGATES), each wallet checked
 * on-chain; xStocks moved its delegate from 5aMN… to FKyW… on 2026-12-15 (the
 * old wallet signed setAuthority on every xStock mint, e.g. tx 5HK12gbvBfke7L4i6N6E…).
 */
export const KNOWN_ISSUER_DELEGATES: Record<string, string> = {
  '5aMNNLQJwAEeoemTEMkv5NVjqKwvvefRYCQ5Z67HFvEq': 'xStocks (Backed Finance)',
  'FKyWvdEc677LgDJj7aZaPuq2GAe2RCcdqmk3R2NcoxPC': 'xStocks (Backed Finance)',
  '2cVYpagTt7ZGc3mmTXBa7fAznUtx5DUu6aCq8uVDaf4a': 'Backpack Securities',
  '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk': 'Paxos (USDG, USDP, PYUSD, PAX Gold)',
};

/** One of the largest token accounts for the mint, decoded. */
export interface SplHolder {
  /** Base units held. */
  amount: bigint;
  /** The wallet or program address that owns the token account. */
  owner: string;
  frozen: boolean;
}

const b58 = (bytes: Uint8Array) => new PublicKey(bytes).toBase58();
const isZero = (bytes: Uint8Array) => bytes.every(b => b === 0);
const u16 = (d: Uint8Array, o: number) => d[o] | (d[o + 1] << 8);
const u32 = (d: Uint8Array, o: number) => (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16)) + d[o + 3] * 0x1000000;
function u64(d: Uint8Array, o: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(d[o + i]);
  return v;
}
/** A COption<Pubkey>: 4-byte tag, then the key. */
function optionKey(d: Uint8Array, o: number): string | null {
  return u32(d, o) === 1 ? b58(d.subarray(o + 4, o + 36)) : null;
}
/** An OptionalNonZeroPubkey (Token-2022 extensions): all zeros means none. */
function nonZeroKey(d: Uint8Array, o: number): string | null {
  const k = d.subarray(o, o + 32);
  return k.length === 32 && !isZero(k) ? b58(k) : null;
}

/** Decode the owner and state of a token account, or null when the bytes are not one. */
export function decodeTokenAccount(data: Uint8Array): { mint: string; owner: string; amount: bigint; frozen: boolean } | null {
  if (data.length < ACCOUNT_SIZE) return null;
  return { mint: b58(data.subarray(0, 32)), owner: b58(data.subarray(32, 64)), amount: u64(data, 64), frozen: data[108] === STATE_FROZEN };
}

/**
 * Score a mint from its raw account bytes and its largest holders. Pure and
 * offline, so it can be tested on recorded mainnet bytes.
 *
 * @param mint    the mint address (base58), for the trust list and the notes
 * @param owner   the program that owns the mint account
 * @param data    the mint account's raw data
 * @param holders the largest token accounts, decoded; undefined when the RPC would not say
 */
export function assessSplMint(mint: string, owner: string, data: Uint8Array, holders?: SplHolder[], liquidity?: { market: Market | null; searched: string } | 'unread'): TokenRisk {
  const flags: string[] = []; const notes: string[] = []; const unchecked: string[] = []; let score = 0;
  const add = (name: string, pts: number, note?: string) => { flags.push(name); score += pts; if (note) notes.push(note); };

  const token2022 = owner === TOKEN_2022_PROGRAM;
  const isMint = (owner === TOKEN_PROGRAM || token2022) && (data.length === MINT_SIZE
    || (token2022 && data.length > ACCOUNT_SIZE && data[ACCOUNT_SIZE] === ACCOUNT_TYPE_MINT));
  if (!isMint || data[45] !== 1) {
    return {
      level: 'high', score: 90, flags: ['not_a_mint'],
      notes: [`${mint} is not an initialized SPL token mint (owned by ${owner}, ${data.length} bytes). It may be a wallet, a token account or another program's account.`],
      source: 'onchain',
    };
  }

  const mintAuthority = optionKey(data, 0);
  const supply = u64(data, 36);
  const freezeAuthority = optionKey(data, 46);
  if (mintAuthority) add('mintable', 15, `${mintAuthority} can mint unlimited new tokens, diluting every holder.`);
  if (freezeAuthority) add('freezable', 30, `${freezeAuthority} can freeze any holder's tokens, so a buyer may be unable to sell or move them.`);

  /* Token-2022 extensions: type-length-value entries after the account-type byte. */
  if (token2022 && data.length > ACCOUNT_SIZE + 1) {
    let o = ACCOUNT_SIZE + 1;
    while (o + 4 <= data.length) {
      const type = u16(data, o), len = u16(data, o + 2), v = data.subarray(o + 4, o + 4 + len);
      if (type === 0 || v.length < len) break; // padding or a truncated entry: stop, never read past the data
      o += 4 + len;
      switch (type) {
        case EXT.PermanentDelegate: {
          const d = nonZeroKey(v, 0);
          const issuer = d ? KNOWN_ISSUER_DELEGATES[d] : undefined;
          // Anyone can name this wallet as their mint's delegate, but that hands the power to the issuer, not to them: the
          // weight drops because the issuer holds it. It says who holds the power, never that the token is genuine.
          if (d && issuer) add('permanent_delegate_issuer', 30, `Permanent delegate ${d} is a wallet of ${issuer}: it can transfer or burn any holder's tokens, so holding this token means trusting ${issuer}. This names who holds the power; it does not show that ${issuer} issued this token.`);
          else if (d) add('permanent_delegate', 80, `Permanent delegate ${d} can transfer or burn any holder's tokens at any time, without their signature.`);
          break;
        }
        case EXT.TransferHook: {
          const authority = nonZeroKey(v, 0), program = nonZeroKey(v, 32);
          if (program) add('transfer_hook', 25, `Every transfer runs program ${program}, which can refuse or alter it, so selling depends on that program.${authority ? ` ${authority} can replace it.` : ''}`);
          else if (authority) add('transfer_hook_modifiable', 25, `${authority} can install a program that runs on every transfer and can refuse it, so selling could be blocked later.`);
          break;
        }
        case EXT.TransferFeeConfig: {
          if (len < 108) break;
          const bps = Math.max(u16(v, 88), u16(v, 106)); // the older fee, or the newer one that is scheduled or in force
          const authority = nonZeroKey(v, 0);
          if (bps >= 5000) add('transfer_fee_high', 70, `Every transfer pays up to a ${bps / 100}% fee: most of what is sent or sold is taken.`);
          else if (bps > 1000) add('transfer_fee_high', 40, `Every transfer pays up to a ${bps / 100}% fee.`);
          else if (bps > 0) add('transfer_fee', 10, `Every transfer pays up to a ${bps / 100}% fee.`);
          if (authority) add('fee_modifiable', 25, `${authority} can raise the transfer fee (up to 100%).`);
          break;
        }
        case EXT.DefaultAccountState:
          if (v[0] === STATE_FROZEN) add('default_frozen', 60, 'New holder accounts start frozen: the issuer must thaw each one before its tokens can move.');
          break;
        case EXT.NonTransferable:
          add('non_transferable', 100, 'The token cannot be transferred at all once received, so it cannot be sold.');
          break;
        case EXT.Pausable: {
          const authority = nonZeroKey(v, 0);
          if (v[32] === 1) add('paused', 100, 'Transfers are paused right now: nobody can move or sell this token until the authority unpauses it.');
          else if (authority) add('transfer_pausable', 30, `${authority} can pause all transfers.`);
          break;
        }
        case EXT.MintCloseAuthority: {
          const c = nonZeroKey(v, 0);
          if (c) add('mint_close_authority', 10, `${c} can close the mint once its supply is zero.`);
          break;
        }
        default: break; // metadata, pointers, groups, interest and the like move nothing
      }
    }
  }

  /* Holders: the freeze power in use, and the largest wallet's share. */
  let top = 0;
  if (holders) {
    const held = holders.filter(h => h.amount > 0n);
    const frozen = held.filter(h => h.frozen).length;
    if (frozen > 0) add('holders_frozen', 60, `${frozen} of the ${held.length} largest holder accounts are frozen now: the freeze power is being used.`);
    if (supply > 0n) {
      // Summed per owner: one wallet can spread its tokens over several token accounts.
      const byOwner = new Map<string, bigint>();
      for (const h of held) byOwner.set(h.owner, (byOwner.get(h.owner) ?? 0n) + h.amount);
      // Tokens in the incinerator can never move again, so shares are of what is left.
      const circulating = supply - (byOwner.get(INCINERATOR) ?? 0n);
      let topProgram = 0;
      for (const [owner, amount] of byOwner) {
        if (owner === INCINERATOR || circulating <= 0n) continue;
        let wallet = false;
        try { wallet = PublicKey.isOnCurve(new PublicKey(owner).toBytes()); } catch { /* unreadable owner: not counted */ }
        const pct = Number((amount * 1_000_000n) / circulating) / 10_000;
        if (wallet) { if (pct > top) top = pct; } else if (pct > topProgram) topProgram = pct;
      }
      // A pool, vault or multisig (program-derived, off the curve) is not scored, like GoPlus's contract holders: a
      // pool holding most of a token is normal. It is still shown, since one party can control a vault.
      if (topProgram > 20) notes.push(`A program-derived account (a pool, vault or multisig) holds ${topProgram}% of the supply; not scored, since a pool usually does, but one party can control a vault.`);
      if (top > 50) add('top_holder_over_50pct', 40, `One wallet holds ${top}% of the supply.`);
      else if (top > 20) add('top_holder_over_20pct', 15, `One wallet holds ${top}% of the supply.`);
    }
  } else {
    unchecked.push('holders');
    notes.push('The largest holders could not be read from this RPC, so frozen holders and concentration were not checked.');
  }
  /* Liquidity: where a holder can sell, how much, and whether one wallet can take it away. */
  const usd = (n: number) => '$' + Math.round(n).toLocaleString('en-US');
  if (liquidity === undefined || liquidity === 'unread') {
    unchecked.push('liquidity');
    notes.push(liquidity === 'unread' ? 'Liquidity could not be read from this RPC, so it was not checked.' : 'Liquidity was not checked.');
  } else if (!liquidity.market) {
    unchecked.push('liquidity');
    notes.push(`No pool found (looked at: ${liquidity.searched}), so liquidity is unknown. Pools paired with tokens other than SOL, USDC or USDT, and launch curves other than pump.fun's, are not read.`);
  } else {
    const mk = liquidity.market, quote = mk.quote === 'So11111111111111111111111111111111111111112' ? 'SOL' : mk.quote.startsWith('EPjF') ? 'USDC' : 'USDT';
    notes.push(`Trades on ${mk.venue} (${mk.pool}): ${mk.quoteAmount.toLocaleString('en-US', { maximumFractionDigits: 4 })} ${quote}${mk.quoteUsd !== null && quote === 'SOL' ? ` (about ${usd(mk.quoteUsd)})` : ''} on the side a seller draws from.`);
    const others = mk.otherPools ?? [];
    if (others.length) notes.push(`Also in ${others.length} other pool${others.length > 1 ? 's' : ''} seen in its newest trades (${others.map(o => `${o.venue} ${o.quoteUsd === null ? 'unpriced' : usd(o.quoteUsd)}`).join(', ')}); ${mk.totalQuoteUsd != null ? `about ${usd(mk.totalQuoteUsd)} in all` : 'one of them could not be priced'}.`);
    const total = others.length ? mk.totalQuoteUsd ?? null : mk.quoteUsd;
    // Pools found in recent trades may be side pools of a token whose main market wasn't in those trades. They are
    // scored only when they hold a real share of the supply (a memecoin's pool holds much of it; PUMP's side pools a sliver).
    const share = mk.tokenInPools !== undefined && supply > 0n ? Number((mk.tokenInPools * 10_000n) / supply) / 100 : null;
    const mainMarket = mk.byAddress || (share !== null && share >= 10);
    if (total === null) { unchecked.push('liquidity'); notes.push('SOL could not be priced from Pyth just now, so the amount was not scored.'); }
    else if (!mainMarket) {
      unchecked.push('liquidity');
      const seen = `in the pools seen in its newest trades; they hold ${share === null ? 'an unknown share' : `${share}%`} of the supply, so its main market may be elsewhere`;
      // Kept light: big tokens' side pools land here too, so this can't say the market is thin, only that none deeper was seen.
      if (total < 5_000) add('liquidity_unconfirmed', 10, `Only about ${usd(total)} to sell into was seen, ${seen}.`);
      else notes.push(`At least ${usd(total)} to sell into, ${seen}. Not scored.`);
    }
    else if (total < 5_000) add('liquidity_low', 40, `Only about ${usd(total)} to sell into: a sale of a few hundred dollars moves the price sharply, and holders may not be able to get out.`);
    else if (total < 50_000) add('liquidity_thin', 15, `About ${usd(total)} to sell into: large sales move the price a lot.`);
    const top = mk.lpTopHolder;
    // Only the deepest pool's LP holders are read; another pool with LP that isn't burned is left unchecked.
    if (others.some(o => o.lpBurnedPct === null || o.lpBurnedPct < 95)) unchecked.push('lp_withdrawal');
    if (!mainMarket) {
      unchecked.push('lp_withdrawal');
      // Side pools: their LP doesn't decide the token's market, but a wallet able to empty the one seen is still said.
      if (mk.lpWallets && mk.lpWallets.top3Pct >= 50) notes.push(`Wallets ${mk.lpWallets.top3.join(', ')} hold ${mk.lpWallets.top3Pct}% of that pool's remaining LP and can withdraw it.`);
    }
    else if (mk.venue === 'pump.fun launch curve') notes.push("Still on pump.fun's launch curve: nobody can withdraw its SOL; it can only be sold into.");
    else if (mk.lpBurnedPct !== null && mk.lpBurnedPct >= 95) notes.push(`${mk.lpBurnedPct}% of the pool's LP tokens are burned: that liquidity can never be withdrawn.`);
    else if (mk.lpWallets && mk.lpWallets.top3Pct >= 50) add('liquidity_pullable', 40, `${mk.lpWallets.top3.length > 1 ? `Wallets ${mk.lpWallets.top3.join(', ')} hold` : `Wallet ${mk.lpWallets.top3[0]} holds`} ${mk.lpWallets.top3Pct}% of the pool's remaining LP tokens and can withdraw that liquidity at any time, leaving holders unable to sell.`);
    else if (top && !top.wallet && top.pct >= 50) { unchecked.push('lp_withdrawal'); notes.push(`${mk.lpBurnedPct}% of the pool's LP tokens are burned; program address ${top.owner} holds ${top.pct}% of the rest (a locker, a multisig or another program). Who can withdraw through it was not checked.`); }
    else if (top) {
      const w = mk.lpWallets?.allPct ?? 0;
      unchecked.push('lp_withdrawal'); // the rest sits with programs (lockers?) or outside the 20 largest accounts
      notes.push(`${mk.lpBurnedPct}% of the pool's LP tokens are burned; of the rest, the largest holder has ${top.pct}% and wallets among the 20 largest accounts ${w}% in all${w >= 50 ? ', so most of it can be withdrawn by its holders' : ''}.`);
    }
    else if (mk.lpBurnedPct !== null) { unchecked.push('lp_withdrawal'); notes.push(`${mk.lpBurnedPct}% of the pool's LP tokens are burned; who holds the rest could not be read on this RPC, so whether it can be withdrawn is unknown.`); }
    else if (mk.venue !== 'pump.fun launch curve') { unchecked.push('lp_withdrawal'); notes.push('The pool keeps liquidity as positions, not LP tokens; whether they are locked was not read.'); }
  }
  notes.push('Holder count needs an indexer and was not checked.');

  // Same rule as GoPlus's trust list: a known stablecoin's issuer powers (mint,
  // freeze, a frozen sanctioned account) are expected, so they cap the score.
  // A token that cannot move at all is not an issuer power and keeps its score.
  const known = KNOWN_ASSETS.find(a => a.address === mint && (a.chainId === 900));
  if (known) {
    notes.push(`${known.symbol}: a known ${known.stable ? 'stablecoin' : 'asset'} in this wallet's registry; issuer powers are expected.`);
    const contradictsTrust = ['non_transferable', 'paused', 'default_frozen'];
    if (!flags.some(f => contradictsTrust.includes(f))) score = Math.min(score, 5);
  }

  score = Math.min(100, score);
  const level: RiskLevel = score >= 60 ? 'high' : score >= 25 ? 'medium' : 'low';
  const out: TokenRisk = { level, score, flags, notes, source: 'onchain' };
  if (top) out.top_holder_percent = top;
  if (unchecked.length) out.unchecked = [...new Set(unchecked)];
  return out;
}

/**
 * Read a mint and its 20 largest holders from the operator's RPC for chainId
 * (checked against the cluster's genesis hash first) and score it. Nothing is
 * signed and no third party is asked.
 */
export async function assessSolanaTokenRisk(chainId: number, mint: string): Promise<TokenRisk> {
  let key: PublicKey;
  try { key = new PublicKey(mint); } catch {
    return { level: 'unknown', score: 50, flags: ['invalid_address'], notes: [`${mint} is not a Solana address.`], source: 'none' };
  }
  const conn = await verifiedSolanaConnection(chainId);
  const info = await conn.getAccountInfo(key);
  // The holder read on its own connection to the same RPC, without web3.js's 429 retries: Solana's public endpoint
  // refuses getTokenLargestAccounts every time, and retrying cost about 8 seconds per answer for nothing.
  const holderConn = new Connection(conn.rpcEndpoint, { commitment: 'confirmed', disableRetryOnRateLimit: true });
  let liquidity: Awaited<ReturnType<typeof readMarket>> | 'unread' = 'unread';
  if (!info) {
    return { level: 'unknown', score: 50, flags: ['not_found'], notes: [`No account exists at ${mint} on chain ${chainId}: check the address.`], source: 'onchain' };
  }
  const data = new Uint8Array(info.data);
  const owner = info.owner.toBase58();
  if (owner !== TOKEN_PROGRAM && owner !== TOKEN_2022_PROGRAM) return assessSplMint(mint, owner, data);

  let holders: SplHolder[] | undefined;
  try {
    const largest = await holderConn.getTokenLargestAccounts(key);
    const accounts = await holderConn.getMultipleAccountsInfo(largest.value.map(a => a.address));
    holders = [];
    accounts.forEach(acc => {
      // Only accounts the token programs own and that hold this mint count; an RPC answering otherwise is ignored.
      const owned = acc && (acc.owner.toBase58() === TOKEN_PROGRAM || acc.owner.toBase58() === TOKEN_2022_PROGRAM);
      const t = owned ? decodeTokenAccount(new Uint8Array(acc!.data)) : null;
      if (t && t.mint === mint) holders!.push({ amount: t.amount, owner: t.owner, frozen: t.frozen });
    });
  } catch {
    holders = undefined; // some RPCs refuse getTokenLargestAccounts on busy mints; the mint itself is still scored
  }
  try { liquidity = await readMarket(conn, holderConn, key); } catch { liquidity = 'unread'; }
  return assessSplMint(mint, owner, data, holders, liquidity);
}
