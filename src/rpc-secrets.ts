/**
 * The parts of the configured RPC URLs that must not appear in a tool result,
 * and the scrubbing of them from text. A provider's key sits in the path or
 * the query of the URL, and a node's own error text often repeats either.
 *
 * In a module of its own since 1.14.42, so the local signers can scrub a
 * node's words before they shorten them: text cut in the middle of a key
 * holds its first half, which no comparison with the whole key finds after.
 */

const RPC_SECRET_PART_MIN = 8;
let rpcPathSecretsCache: string[] | null = null;
/**
 * The path and query of every configured RPC URL (each with its URL-decoded
 * form), longest first: the two joined, and each on its own, with and
 * without the query's "?". Only the joined form was listed until 1.14.26,
 * so a URL with a key in its path and anything in its query was scrubbed
 * only from text that repeated both, and a node's "The requested URL
 * /v3/<key> was not found" put the key in a tool error.
 */
export function rpcPathSecrets(): string[] {
  if (rpcPathSecretsCache) return rpcPathSecretsCache;
  const out = new Set<string>();
  const add = (s: string) => {
    if (s.length <= 1) return; // "/" and "?" alone name nothing
    out.add(s);
    try { out.add(decodeURIComponent(s)); } catch { /* keep the raw form */ }
  };
  // A part shorter than this is a word like "v3" or "mainnet", not a key, and
  // scrubbing it would blank ordinary words out of every error.
  const addParts = (parts: string[]) => { for (const s of parts) if (s.length >= RPC_SECRET_PART_MIN) add(s); };
  for (const [k, v] of Object.entries(process.env)) {
    if (!/^AGENTWALLET_(RPC_URL|RPC_\d+|SOLANA_RPC|SOLANA_RPC_\d+)$/.test(k) || !v) continue;
    try {
      const u = new URL(v.trim());
      add(u.pathname + u.search);
      if (u.search.length > 1) { add(u.pathname); add(u.search); add(u.search.slice(1)); }
      // The key on its own as well (1.14.34): it sits in one path segment or
      // one query value, and a provider that answers "invalid API key: <key>"
      // repeats that part alone, which none of the joined forms contains.
      // The same for a user or password written into the URL.
      addParts(u.pathname.split('/'));
      addParts(u.search.slice(1).split('&').map(kv => kv.slice(kv.indexOf('=') + 1)));
      addParts([u.username, u.password]);
    } catch {
      // Not a URL (the scheme forgotten, a bracket left open). The whole value
      // and everything from its first path slash are scrubbed as text
      // (1.14.27; such a value was skipped).
      const raw = v.trim();
      add(raw);
      const afterScheme = raw.includes('://') ? raw.slice(raw.indexOf('://') + 3) : raw;
      if (afterScheme.includes('/')) add(afterScheme.slice(afterScheme.indexOf('/')));
      addParts(afterScheme.split(/[/?&=@:]/));
    }
  }
  rpcPathSecretsCache = [...out].sort((a, b) => b.length - a.length);
  return rpcPathSecretsCache;
}

/** The text with every configured RPC URL's path, query and credentials taken out. To be called before the text is shortened. */
export function scrubRpcSecrets(text: string): string {
  let out = text;
  for (const secret of rpcPathSecrets()) if (out.includes(secret)) out = out.split(secret).join('/\u2026');
  return out;
}
