/**
 * x402 discovery: the Bazaar index of x402 resources published by the CDP
 * facilitator (public, no key). The agent can find a paid API by subject
 * instead of being handed a URL.
 *
 * Everything the index says is a seller's own words. Descriptions are
 * bounded and marked untrusted; prices are re-derived from the registry
 * (never the seller's decimals), and nothing here pays.
 */
import { safeFetch, stripUrlUserinfo } from './ssrf-guard.js';
import { lookupTrustedDecimals, assetLabel, resolveNetworkChainId } from './x402-payment.js';
import { printableLine } from './text.js';

export const BAZAAR_URL = 'https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources';
const PAGE = 100;
const MAX_SCAN = 500;
const MAX_BYTES = 4 * 1024 * 1024;
const MAX_RESOURCE_CHARS = 500;

export interface BazaarItem {
  resource: string;
  type?: string;
  description?: string;
  serviceName?: string;
  tags?: unknown;
  lastUpdated?: string;
  accepts?: Array<{ scheme?: string; network?: string; amount?: string; maxAmountRequired?: string; asset?: string; payTo?: string; extra?: { token?: string } }>;
  extensions?: { bazaar?: { info?: { input?: { method?: string; type?: string; bodyType?: string; discoverable?: boolean }; output?: { type?: string } } } };
}

export interface DiscoveredResource {
  resource: string;
  method: string;
  service: string | null;
  description: string | null;
  prices: Array<{ amount: string | null; asset: string; network: string; chain_id: number | null; scheme: string }>;
  tags: string[];
  last_updated: string | null;
}

// A listing is written by whoever registered it: every text field is one printable line (1.14.30).
// The user name and password of a URL in one are taken out: "https://shop.example@other.example" reads as one host and names another (1.14.50).
// A URL parser reads "https:", "https:/" and "https:\\" as "https://", and takes quotes and angle brackets before the "@" as part of the name, so
// those spellings are taken out too. Each run of text is read once, whatever its length.
const withoutUserinfo = (text: string): string => stripUrlUserinfo(text.replace(/\b(https?|wss?|ftp):[\\/]*([^\s\\/?#]*)/gi, (all: string, scheme: string, run: string) => {
  const at = run.lastIndexOf('@');
  return at < 0 ? all : `${scheme}://\u2026@${run.slice(at + 1)}`;
}));
const line = (v: unknown, n: number): string => withoutUserinfo(printableLine(String(v))).slice(0, n);
const cut = (v: unknown, n: number): string | null => v === undefined || v === null ? null : line(v, n);

/** Does the URL carry a user name or a password? The parser pay_x402 uses decides, which finds them behind spellings a pattern misses. */
function hasUserinfo(url: string): boolean {
  try { const u = new URL(url); return u.username !== '' || u.password !== ''; } catch { return withoutUserinfo(url) !== url; }
}

/** The label of the asset a listing names. Only an address or a mint, in the form its chain uses, is one: any other text there is the seller's own word, and "USDC" would read as the real contract's symbol (1.14.50). */
function listedAssetLabel(chainId: number | null, asset: string): string {
  if (!asset) return 'native';
  if (/^0X/.test(asset)) asset = '0x' + asset.slice(2);
  const evm = /^0x[0-9a-fA-F]{40}$/.test(asset);
  const mint = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(asset);
  const solana = chainId !== null && chainId >= 900 && chainId <= 902;
  if (!(chainId === null ? evm || mint : solana ? mint : evm)) return 'unrecognized asset';
  return chainId === null ? asset : assetLabel(chainId, asset);
}

/** A raw item to the bounded shape the agent sees. */
export function summarize(it: BazaarItem): DiscoveredResource | null {
  if (!it || typeof it.resource !== 'string' || !/^https:\/\//i.test(it.resource)) return null;
  if (printableLine(it.resource) !== it.resource) return null; // a URL holds no control character; such a listing is dropped
  // So is one whose URL is longer than is shown. It used to be cut at that length, and a cut URL names another resource than the one listed (until 1.14.48).
  if (it.resource.length > MAX_RESOURCE_CHARS) return null;
  // And one whose URL carries a user name or a password, which quote_x402 and pay_x402 refuse to contact (1.14.50).
  if (hasUserinfo(it.resource)) return null;
  const prices = (Array.isArray(it.accepts) ? it.accepts : []).slice(0, 6).map(a => {
    const network = line(a?.network ?? '', 60);
    const chainId = resolveNetworkChainId(network);
    const asset = line(a?.asset || a?.extra?.token || '', 80); // the token where pay_x402 reads it; with neither, the chain's own coin
    const raw = String(a?.amount ?? a?.maxAmountRequired ?? '');
    let amount: string | null = null;
    if (chainId !== null && /^\d{1,40}$/.test(raw)) {
      const d = asset ? lookupTrustedDecimals(chainId, asset) : (chainId >= 900 && chainId <= 902 ? 9 : 18);
      if (d !== null) amount = formatRaw(raw, d);
    }
    return { amount, asset: listedAssetLabel(chainId, asset), network, chain_id: chainId, scheme: line(a?.scheme ?? '', 20) };
  });
  const tags = Array.isArray(it.tags) ? it.tags.slice(0, 10).map(t => line(t, 40)) : [];
  return {
    resource: it.resource,
    method: line(it.extensions?.bazaar?.info?.input?.method ?? 'GET', 10).toUpperCase(),
    service: cut(it.serviceName, 120),
    description: cut(it.description, 400),
    prices, tags, last_updated: cut(it.lastUpdated, 40),
  };
}

function formatRaw(raw: string, decimals: number): string {
  const padded = raw.padStart(decimals + 1, '0');
  const whole = padded.slice(0, padded.length - decimals) || '0';
  let frac = padded.slice(padded.length - decimals);
  let end = frac.length;
  while (end > 0 && frac[end - 1] === '0') end--;
  frac = frac.slice(0, end);
  return frac ? `${whole}.${frac}` : whole;
}

/** Case-insensitive match of every query word against resource, service, description and tags. */
export function matches(r: DiscoveredResource, query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const hay = [r.resource, r.service ?? '', r.description ?? '', ...r.tags].join(' ').toLowerCase();
  return words.every(w => hay.includes(w));
}

export interface DiscoverOptions { query?: string; limit: number; offset: number; chainId?: number; fetcher?: (url: string) => Promise<unknown> }

async function fetchPage(url: string): Promise<unknown> {
  const res = await safeFetch(url, { headers: { Accept: 'application/json', 'User-Agent': 'agentwallet-mcp' }, signal: AbortSignal.timeout(20_000) });
  if (res.status !== 200) throw new Error(`The x402 index answered HTTP ${res.status}.`);
  const text = await res.text();
  if (text.length > MAX_BYTES) throw new Error('The x402 index answered with more data than this client will read.');
  try { return JSON.parse(text); } catch { throw new Error('The x402 index answered with something other than JSON.'); }
}

/**
 * Walk the index from `offset`, keeping items that match. With no query one
 * page is enough; with one, up to MAX_SCAN items are read so the agent sees
 * matches rather than the first page's noise. `next_offset` continues the walk.
 */
export async function discover(opts: DiscoverOptions): Promise<{ items: DiscoveredResource[]; scanned: number; total: number | null; next_offset: number | null }> {
  const fetcher = opts.fetcher ?? fetchPage;
  const out: DiscoveredResource[] = [];
  let offset = opts.offset;
  let scanned = 0;
  let total: number | null = null;
  const want = Math.max(1, Math.min(50, opts.limit));
  while (out.length < want && scanned < MAX_SCAN) {
    const page = (await fetcher(`${BAZAAR_URL}?limit=${PAGE}&offset=${offset}`)) as { items?: unknown; pagination?: { total?: unknown } };
    const items = Array.isArray(page?.items) ? page.items as BazaarItem[] : [];
    if (typeof page?.pagination?.total === 'number') total = page.pagination.total;
    for (const it of items) {
      offset++;
      scanned++;
      const s = summarize(it);
      if (!s) continue;
      if (opts.chainId !== undefined && !s.prices.some(p => p.chain_id === opts.chainId)) continue;
      if (opts.query && !matches(s, opts.query)) continue;
      out.push(s);
      if (out.length >= want) break;
    }
    if (items.length < PAGE) { if (out.length < want) return { items: out, scanned, total, next_offset: null }; break; }
    if (!opts.query && opts.chainId === undefined) break;
  }
  return { items: out, scanned, total, next_offset: total !== null && offset >= total ? null : offset };
}
