import { printableText } from './text.js';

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
    try { out.add(printableText(decodeURIComponent(s))); } catch { /* keep the raw form */ }
  };
  // A part shorter than this is a word like "v3" or "mainnet", not a key, and
  // scrubbing it would blank ordinary words out of every error.
  const addParts = (parts: string[]) => { for (const s of parts) if (s.length >= RPC_SECRET_PART_MIN) add(s); };
  for (const [k, v] of Object.entries(process.env)) {
    if (!/^AGENTWALLET_(RPC_URL|RPC_\d+|SOLANA_RPC|SOLANA_RPC_\d+)$/i.test(k) || !v) continue;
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

let apiSecretsCache: string[] | null = null;
/**
 * The hosted API password in the forms a host that repeats a request shows it
 * in: as it is set, without the spaces an application password is written
 * with, beside the user name, and as the base64 value of the Authorization
 * header (without its padding, which changes nothing about a match). Longest
 * first, and none under the length below which a value is an ordinary word.
 */
/** encodeURIComponent, which throws on half a surrogate pair. */
const encoded = (text: string): string => { try { return encodeURIComponent(text); } catch { return text; } };
function apiSecrets(): string[] {
  if (apiSecretsCache) return apiSecretsCache;
  const user = (process.env.AGENTWALLET_USER || '').trim();
  const pass = (process.env.AGENTWALLET_PASS || '').trim();
  const out = new Set<string>();
  if (pass) for (const p of [pass, pass.replace(/\s+/g, '')]) {
    out.add(p).add(p.replace(/ /g, '+'));
    // URL-encoded as JavaScript and as PHP write it, with the escapes in either case.
    const strict = encoded(p).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    for (const form of [encoded(p), strict, strict.replace(/~/g, '%7E').replace(/%20/g, '+')]) out.add(form).add(form.replace(/%[0-9A-F]{2}/g, (x) => x.toLowerCase()));
    if (user) out.add(`${user}:${p}`).add(Buffer.from(`${user}:${p}`).toString('base64').replace(/=+$/, ''));
  }
  apiSecretsCache = [...out].filter((s) => s.length >= RPC_SECRET_PART_MIN).sort((a, b) => b.length - a.length);
  return apiSecretsCache;
}

/** Printable text with the hosted API credential taken out. On its own for the strings of an answer, whose ordinary words an RPC URL may share. */
export function scrubApiSecrets(text: string): string {
  let out = printableText(text);
  for (const secret of apiSecrets()) if (out.includes(secret)) out = out.split(secret).join('[credential removed]');
  return out;
}

/**
 * The text with every configured RPC URL's path, query and credentials, and
 * the hosted API credential, taken out. To be called before the text is
 * shortened. The characters that draw nothing are taken out first (1.14.50):
 * a key with one of them inside matched nothing here, and was whole again
 * once the text was made printable.
 */
export function scrubRpcSecrets(text: string): string {
  let out = scrubApiSecrets(text);
  for (const secret of rpcPathSecrets()) if (out.includes(secret)) out = out.split(secret).join('/\u2026');
  return out;
}
