/**
 * Asset risk before an approval or a swap. The wallet layer knows the amount;
 * it did not know the asset. This asks GoPlus Security's free token_security
 * endpoint (no key) and, when that is unavailable, falls back to what the
 * chain itself can tell us. Always a WARNING, never a block: the caller
 * decides. Requested in agentwallet-mcp issue #13.
 */
import { safeFetch } from './ssrf-guard.js';
import { printableLine } from './text.js';

export type RiskLevel = 'low' | 'medium' | 'high' | 'unknown';

export interface TokenRisk {
  level: RiskLevel;
  score: number;             // 0 (clean) to 100 (do not touch)
  flags: string[];
  notes: string[];
  source: 'goplus' | 'onchain' | 'none';
  holder_count?: number;
  top_holder_percent?: number;
  buy_tax?: number;
  sell_tax?: number;
  transfer_tax?: number;
}

const GOPLUS_CHAINS = new Set([1, 56, 137, 8453, 42161, 10, 43114, 324, 59144, 534352, 25, 250, 100, 1101, 5000, 81457, 204]);

function num(v: unknown): number | null {
  if (v === undefined || v === null || v === '') return null;
  const n = Number(v); return Number.isFinite(n) ? n : null;
}
function flag(v: unknown): boolean { return v === '1' || v === 1 || v === true; }
/**
 * A flag GoPlus may send as an object instead of a bare value: its imitation
 * marker arrives as { value: 1, true_token_address: "0x..." }. Read as a bare
 * value alone, the object never matched and the marker never fired (until
 * 1.14.38). Both shapes are read.
 */
function flagOrObject(v: unknown): boolean {
  if (v !== null && typeof v === 'object' && !Array.isArray(v)) return flag((v as Record<string, unknown>).value);
  return flag(v);
}

/** Turn a GoPlus token_security record into a verdict. Exported so it can be unit-tested offline. */
export function assessGoPlus(r: Record<string, unknown>): TokenRisk {
  const flags: string[] = []; const notes: string[] = []; let score = 0;
  const add = (cond: boolean, name: string, pts: number, note?: string) => { if (cond) { flags.push(name); score += pts; if (note) notes.push(note); } };
  add(flag(r.is_honeypot), 'honeypot', 100, 'GoPlus marks this token as a honeypot: it can be bought but not sold.');
  add(flagOrObject(r.fake_token), 'fake_token', 100, 'Flagged as an imitation of a known token.');
  add(flag(r.is_airdrop_scam), 'airdrop_scam', 80);
  add(flag(r.cannot_sell_all), 'cannot_sell_all', 60);
  add(flag(r.transfer_pausable), 'transfer_pausable', 30, 'The owner can pause transfers.');
  add(flag(r.is_blacklisted), 'blacklist', 30, 'The contract has a blacklist function.');
  add(flag(r.owner_change_balance), 'owner_change_balance', 80, 'The owner can change any balance.');
  add(flag(r.hidden_owner), 'hidden_owner', 40);
  add(flag(r.selfdestruct), 'selfdestruct', 40);
  add(flag(r.is_mintable), 'mintable', 15);
  add(flag(r.slippage_modifiable), 'tax_modifiable', 25, 'Buy/sell tax can be changed by the owner.');
  add(flag(r.personal_slippage_modifiable), 'personal_tax', 40, 'The owner can set a different tax for specific addresses.');
  add(flag(r.trading_cooldown), 'trading_cooldown', 10);
  add(flag(r.external_call), 'external_call', 15);
  add(r.is_open_source === '0', 'closed_source', 35, 'Contract source is not verified.');
  add(flag(r.is_proxy), 'proxy', 10, 'Upgradeable proxy: the logic can change.');
  // Read since 1.14.45. The weights are what the field says by itself: GoPlus
  // notes that a reward token cannot be bought either, and that a whitelist
  // or a limit the owner can move is common in tokens that trade normally.
  add(flag(r.can_take_back_ownership), 'ownership_reclaimable', 40, 'Ownership can be taken back after it was given up, and the owner powers with it.');
  const siblings = num(r.honeypot_with_same_creator);
  // GoPlus counts this for tokens in wide use as well (wstETH on Ethereum
  // carries 1 and Aave's aUSDC 19, read December 2026), so by itself it is
  // named and does not reach "medium" (1.14.46).
  add(siblings !== null && siblings > 0, 'creator_made_honeypots', 20, 'GoPlus links the creator of this token to a honeypot. It says so of some well-known tokens too.');
  add(flag(r.cannot_buy), 'cannot_buy', 25, 'GoPlus could not buy this token: it may not be for sale, or it blocks some buyers.');
  add(flag(r.anti_whale_modifiable), 'limits_modifiable', 10, 'The contract can change the largest trade or holding it allows; a very small limit stops all trading.');
  add(flag(r.is_whitelisted), 'whitelist', 10, 'The contract has a whitelist; other addresses may not be able to trade normally.');
  const buy = num(r.buy_tax), sell = num(r.sell_tax);
  if (buy !== null && buy > 0.1) { flags.push('buy_tax_high'); score += 30; }
  if (sell !== null && sell > 0.1) { flags.push('sell_tax_high'); score += 40; }
  // Read since 1.14.50: a tax on moving the token to another address, a
  // contract that burns its callers' gas for its own ends, and a risk GoPlus
  // describes in words. The words come from outside, so they are bounded.
  const moved = num(r.transfer_tax);
  add(moved !== null && moved > 0.1, 'transfer_tax_high', 40, 'A plain transfer of this token is taxed above 10%.');
  add(flag(r.gas_abuse), 'gas_abuse', 25, 'GoPlus says the contract abuses the gas of the accounts that call it.');
  const other = typeof r.other_potential_risks === 'string' ? printableLine(r.other_potential_risks).trim().slice(0, 300) : '';
  add(!/^(0|none|n\/?a|null)?$/i.test(other), 'other_risks', 25, `GoPlus names another risk, in its words: "${other}"`);
  const holders = num(r.holder_count);
  if (holders !== null && holders < 50) { flags.push('few_holders'); score += 25; }
  let top = 0;
  const list = Array.isArray(r.holders) ? (r.holders as Array<Record<string, unknown>>) : [];
  for (const h of list) { const p = num(h.percent); if (p !== null && !flag(h.is_contract) && !flag(h.is_locked) && p > top) top = p; }
  if (top > 0.5) { flags.push('top_holder_over_50pct'); score += 40; }
  else if (top > 0.2) { flags.push('top_holder_over_20pct'); score += 15; }
  // Liquidity one account can withdraw. A contract that holds it is most often
  // a locker, a gauge or a position manager, so only a plain account counts.
  // The percent is a share of the one pool the list describes. When the record
  // says what the holding and the pools are worth, it has to be most of those
  // as well: a token traded widely elsewhere often has one small pool that a
  // single account made. A list of positions (Uniswap V3) says less than a
  // list of pool shares, since most liquidity there is never locked by anyone,
  // so it is named and adds little.
  const records = (v: unknown) => (Array.isArray(v) ? v : []).filter((h): h is Record<string, unknown> => h !== null && typeof h === 'object');
  const pools = records(r.dex).reduce((sum, d) => sum + Math.max(0, num(d.liquidity) ?? 0), 0);
  let unlocked = 0;
  for (const h of records(r.lp_holders)) {
    if (flag(h.is_contract) || flag(h.is_locked) || (num(h.percent) ?? 0) <= 0.5) continue;
    const worth = num(h.value);
    if (worth !== null && worth > 0 && pools > 0 && worth / pools <= 0.5) continue;
    unlocked = Math.max(unlocked, records(h.NFT_list).length > 0 ? 5 : 25);
  }
  add(unlocked > 0, 'liquidity_unlocked', unlocked, 'One account holds most of the pool liquidity GoPlus lists and it is not locked, so it can be withdrawn.');
  if (r.is_in_dex === '0') { flags.push('no_dex_liquidity'); score += 20; }
  // The trust list lowers the score of a well-known token whose owner powers
  // would otherwise add up (a stablecoin that can pause and blacklist). It
  // used to lower every score, so a record flagged as a honeypot or an
  // imitation and trust-listed as well read "low" (reported privately
  // 2026-12-02, 1.14.22). An airdrop scam and a token that cannot be sold in
  // full are not owner powers either, so they keep their score as well
  // (1.14.29). The power to change a balance stays under the trust list: a
  // trust-listed stablecoin carries that flag. A buy or sell tax above 10% is
  // not an owner power either: it is what a trade in the token costs now, and
  // a record that is trust-listed and taxed at 100% read "low" (until
  // 1.14.38). Holder concentration and liquidity stay under the trust list: a
  // well-known token is often held mostly by one custodian or issuer. A token
  // that cannot be bought is the other half of one that cannot be sold in
  // full, so it keeps its score too (1.14.46). The creator's other tokens do
  // not say what this one does, and stay under the trust list.
  if (flag(r.trust_list)) {
    notes.push('On GoPlus trust list (well-known token).');
    const contradictsTrust = ['honeypot', 'fake_token', 'airdrop_scam', 'cannot_sell_all', 'cannot_buy', 'buy_tax_high', 'sell_tax_high', 'transfer_tax_high'];
    if (!flags.some(f => contradictsTrust.includes(f))) score = Math.min(score, 5);
  }
  score = Math.min(100, score);
  const level: RiskLevel = score >= 60 ? 'high' : score >= 25 ? 'medium' : 'low';
  const out: TokenRisk = { level, score, flags, notes, source: 'goplus' };
  if (holders !== null) out.holder_count = holders;
  if (top) out.top_holder_percent = Math.round(top * 10000) / 100;
  if (buy !== null) out.buy_tax = buy;
  if (sell !== null) out.sell_tax = sell;
  if (moved !== null) out.transfer_tax = moved;
  return out;
}

/** The fields that say GoPlus has looked at the contract: its source, whether it can be sold, its taxes, its holders. */
const CORE_FIELDS = ['is_open_source', 'is_honeypot', 'buy_tax', 'sell_tax', 'holder_count'];
/**
 * The verdict on a record, or null when it holds no security data. A new token
 * can have a record with a name and nothing else, which raises no flag and read
 * "low" with a score of 0 (until 1.14.50). One without a core field that does
 * raise a flag keeps the flag, and reads no better than an unknown token.
 */
export function goPlusVerdict(rec: Record<string, unknown>): TokenRisk | null {
  const verdict = assessGoPlus(rec);
  if (CORE_FIELDS.some((k) => rec[k] !== undefined && rec[k] !== null && rec[k] !== '')) return verdict;
  if (!verdict.flags.length) return null;
  if (verdict.score >= 50) return verdict;
  return { ...verdict, level: 'unknown', score: 50, flags: ['no_security_data', ...verdict.flags] };
}

/**
 * Assess a token. `ethCall` runs a read-only call and returns the hex result
 * (used for the on-chain fallback: does the contract answer name() and decimals()?).
 */
export async function assessTokenRisk(
  chainId: number,
  token: string,
  ethCall?: (to: string, data: string) => Promise<string>,
): Promise<TokenRisk> {
  const addr = token.toLowerCase();
  if (GOPLUS_CHAINS.has(chainId)) {
    try {
      const res = await safeFetch(`https://api.gopluslabs.io/api/v1/token_security/${chainId}?contract_addresses=${addr}`, {
        method: 'GET', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(12_000),
      });
      const j = (await res.json()) as { code?: number; result?: Record<string, Record<string, unknown>> };
      const rec = j?.result?.[addr];
      const verdict = rec && goPlusVerdict(rec);
      if (verdict) return verdict;
    } catch { /* fall through to on-chain */ }
  }
  if (ethCall) {
    try {
      const name = await ethCall(token, '0x06fdde03');
      const decimals = await ethCall(token, '0x313ce567');
      const answers = Boolean(name && name !== '0x') && Boolean(decimals && decimals !== '0x');
      return {
        level: answers ? 'unknown' : 'high', score: answers ? 50 : 90,
        flags: answers ? ['no_security_data'] : ['not_an_erc20'],
        notes: [answers ? 'No security data available for this chain or token; only basic ERC-20 shape was confirmed.' : 'Contract did not answer name() and decimals(); it may not be an ERC-20 token at all.'],
        source: 'onchain',
      };
    } catch { /* fall through */ }
  }
  return { level: 'unknown', score: 50, flags: ['no_security_data'], notes: ['No risk data could be fetched.'], source: 'none' };
}
