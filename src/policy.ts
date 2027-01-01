/**
 * Spend policy: one JSON file that bounds what this process may sign.
 *
 * The per-transaction caps in the environment bound a single signature. They
 * cannot see sums, so 500 payments of 0.99 under a cap of 1 were allowed. A
 * policy adds rolling budgets (enforced through the ledger), host and recipient
 * lists, per-host limits, chain and asset lists, a human-approval threshold
 * (answered through MCP elicitation) and a tool allowlist.
 *
 * Everything here is pure: parsing, matching and arithmetic. Enforcement with
 * state lives in ledger.ts and index.ts. Amounts are decimal strings compared
 * as integers at 18 places so "1.50" and "1.5" agree and nothing is a float.
 */
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, isAbsolute, resolve } from 'node:path';
import { z } from 'zod';
import bs58 from 'bs58';
import { canonicalizeHost } from './ssrf-guard.js';
import { looksLikeKey, secretFileError } from './keyfile.js';

/** The chain ids this server gives the Solana clusters. An address there is base58; on every other chain it is 0x hex. */
const SOLANA_CHAINS = new Set([900, 901, 902]);

/**
 * Why a list entry could never match anything, or null when it can (1.14.34).
 * The schema checks the characters of an entry and nothing else, so these
 * loaded, were counted by spend_policy and bound nothing: a chain prefix of 0
 * or one too large to be a chain id (no send is ever on that chain), an EVM
 * address under a Solana chain id or a Solana address under any other (no
 * address of that kind exists there), and base58 text that does not decode to
 * the 32 bytes of a Solana address (it equals no account's address). A deny
 * entry written that way refused nothing.
 */
function unmatchable(entry: string): string | null {
  const i = entry.indexOf(':');
  const prefix = i < 0 ? null : entry.slice(0, i);
  const addr = i < 0 ? entry : entry.slice(i + 1);
  const base58 = addr !== 'native' && !addr.startsWith('0x');
  if (base58) {
    let bytes = -1;
    try { bytes = bs58.decode(addr).length; } catch { bytes = -1; }
    if (bytes !== 32) return 'it is not a Solana address (the text does not decode to 32 bytes), so it would match no account';
  }
  if (prefix !== null) {
    const id = Number(prefix);
    if (!Number.isSafeInteger(id) || id < 1) return `"${prefix}" is not a chain id (a whole number from 1 up), so it would match on no chain`;
    if (addr !== 'native' && base58 !== SOLANA_CHAINS.has(id)) {
      return base58 ? `it puts a Solana address on chain ${id}, which is not a Solana chain (900, 901 or 902), so it would match nothing` : `it puts an EVM address on Solana chain ${id}, so it would match nothing`;
    }
  }
  return null;
}

// At most 18 places: units() refuses more, and a figure the schema accepted
// and the arithmetic refused loaded cleanly and then failed every spend
// (1.14.20). Like any other mistake in the file, it now stops the server.
const Dec = z.string().regex(/^\d+(\.\d{1,18})?$/, 'a decimal number as a string, like "5" or "0.25", with at most 18 decimal places');
const Window = z.object({ daily: Dec.optional(), monthly: Dec.optional(), total: Dec.optional() }).strict();
// A hostname, "*.example.com" for its subdomains, or an IPv6 address in the
// brackets a URL writes it in (1.14.35: until then no entry could name a host
// reached by its IPv6 address, so hosts.deny and per_host could not bind one).
const HostPattern = z.string().min(1).max(253).regex(/^(\[[0-9a-f:.]+\]|(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)$/i, 'a hostname, *.example.com for its subdomains, or an IPv6 address in brackets like [2001:db8::1]');

/**
 * Why a host entry could never match the host of any URL, or null when it can
 * (1.14.35). The policy compares an entry with the host the URL parser gives,
 * and that parser rewrites an address: 0x08080808, 134744072, 010.0.0.1,
 * 1.2.3.04 and 123.456 all come out in dotted decimal, an IPv6 address comes
 * out in its shortest spelling, and a name that ends in a number and is no
 * address is no URL at all. An entry written in one of those spellings
 * loaded, was reported by spend_policy and matched nothing: a deny entry
 * refused nothing and a per_host ceiling bound nothing. The reason names the
 * spelling to write instead.
 */
function unmatchableHost(pattern: string): string | null {
  const wild = pattern.startsWith('*.');
  const name = (wild ? pattern.slice(2) : pattern).toLowerCase();
  const asked = (wild ? 'a.' : '') + name;
  let parsed: string;
  try { parsed = new URL(`https://${asked}/`).hostname; } catch {
    return name.startsWith('[')
      ? 'it is not an IPv6 address, so no URL can name it and it would match nothing'
      : 'no URL can name this host, so it would match nothing (a name whose last part is a number is read as an IPv4 address and must be one; a part that starts with "xn--" must be valid punycode)';
  }
  const canonical = canonicalHost(parsed);
  if (canonical === asked) return null;
  if (wild) return `a URL that names a host under it is read as another host ("${canonical}" for "${asked}"), so it would match nothing`;
  return `a URL that names this host is read as "${canonical}", so the entry as written would match nothing; write "${canonical}"`;
}
// Forty hex digits with no "0x" are an EVM address with its prefix left off.
// When none of the digits is a zero the text is also valid base58, so it
// loaded as a Solana address and matched no EVM address at all: a deny entry
// written that way was counted by spend_policy and refused nothing. With a
// zero in it the entry already stopped the server; now both do (1.14.32).
const BARE_HEX = /^[a-fA-F0-9]{40}$/;
const NEEDS_0X = 'forty hex digits with no "0x" in front; write an EVM address with its 0x prefix (as written it would be read as a Solana address and match no EVM address)';
const Address = z.string().regex(/^(0x[a-fA-F0-9]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})$/, 'an EVM address or a Solana address')
  .refine(v => !BARE_HEX.test(v), NEEDS_0X);
const AssetRef = z.string().regex(/^(\d+:)?(0x[a-fA-F0-9]{40}|[1-9A-HJ-NP-Za-km-z]{32,44}|native)$/, 'an address or mint, optionally prefixed "chainId:", or "native"')
  .refine(v => !BARE_HEX.test(v.replace(/^\d+:/, '')), NEEDS_0X);

export const PolicySchema = z.object({
  version: z.literal(1),
  name: z.string().max(80).optional(),
  /** Rolling budgets in stablecoin (dollar) units across every chain: x402 payments and stablecoin transfers. */
  budget: Window.optional(),
  /** Rolling budgets for the chain's own coin, keyed by chain id, in that coin's units. */
  native_budget: z.record(z.string().regex(/^\d+$/), Window).optional(),
  /** What to do with a spend no dollar limit can price (a token outside the registry, the chain's own coin with no native_budget). Default refuse when a budget or a per_host entry is set. */
  unpriced_spends: z.enum(['refuse', 'allow']).optional(),
  hosts: z.object({ allow: z.array(HostPattern).max(500).optional(), deny: z.array(HostPattern).max(500).optional() }).strict().optional(),
  /** Per-host ceilings for x402 payments, dollar units. Every entry that matches a host binds it; a "*.example.com" entry is one ceiling shared by all its subdomains. */
  per_host: z.record(HostPattern, z.object({ daily: Dec.optional(), monthly: Dec.optional(), per_payment: Dec.optional() }).strict()).optional(),
  recipients: z.object({ allow: z.array(Address).max(1000).optional(), deny: z.array(Address).max(1000).optional() }).strict().optional(),
  chains: z.object({ allow: z.array(z.number().int().positive()).max(100).optional() }).strict().optional(),
  assets: z.object({ allow: z.array(AssetRef).max(500).optional() }).strict().optional(),
  /** Contracts the wallet may call with calldata the policy cannot price (a router, a bridge, a protocol). Entries may be scoped "chainId:0x...". deny refuses any call to the contract, priced or not. */
  contracts: z.object({ allow: z.array(AssetRef).max(1000).optional(), deny: z.array(AssetRef).max(1000).optional() }).strict().optional(),
  /** What to do with calldata the policy cannot price, aimed at a contract not in contracts.allow. Default refuse (1.14.11); "allow" restores the pre-1.14.11 behaviour of passing it as a zero-value call. */
  unknown_calls: z.enum(['refuse', 'allow']).optional(),
  /** Ask the human (MCP elicitation) above `above`; in local mode an accepted ask may admit up to `max`, above the per-payment cap. */
  approval: z.object({ above: Dec.optional(), max: Dec.optional(), timeout_seconds: z.number().int().min(30).max(3600).optional() }).strict().optional(),
  tools: z.object({ allow: z.array(z.string().regex(/^[a-z_0-9]+$/)).max(100).optional(), deny: z.array(z.string().regex(/^[a-z_0-9]+$/)).max(100).optional() }).strict().optional(),
  /** Ledger path; relative paths resolve against the policy file's directory. */
  ledger: z.string().min(1).max(1024).optional(),
}).strict();

export type Policy = z.infer<typeof PolicySchema>;

export const PRECISION = 18;
/** Decimal string to an integer at 18 places. */
export function units(v: string): bigint {
  if (!/^\d+(\.\d+)?$/.test(v)) throw new Error(`Not a decimal amount: "${String(v).slice(0, 40)}".`);
  const [whole, frac = ''] = v.split('.');
  if (frac.length > PRECISION) throw new Error(`Amount "${v}" has more than ${PRECISION} decimal places.`);
  return BigInt(whole + frac.padEnd(PRECISION, '0'));
}
/** Integer at 18 places back to a trimmed decimal string. */
export function human(u: bigint): string {
  const neg = u < 0n;
  const s = (neg ? -u : u).toString().padStart(PRECISION + 1, '0');
  const whole = s.slice(0, s.length - PRECISION);
  let frac = s.slice(s.length - PRECISION);
  let end = frac.length;
  while (end > 0 && frac[end - 1] === '0') end--;
  frac = frac.slice(0, end);
  return (neg ? '-' : '') + whole + (frac ? '.' + frac : '');
}
/** Raw base units of an asset to an 18-place integer (decimals must be 0..36). */
export function rawToUnits(raw: string, decimals: number): bigint {
  if (!/^\d+$/.test(raw)) throw new Error(`Not a raw amount: "${String(raw).slice(0, 40)}".`);
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) throw new Error(`decimals out of range: ${decimals}`);
  const r = BigInt(raw);
  return decimals <= PRECISION ? r * 10n ** BigInt(PRECISION - decimals) : r / 10n ** BigInt(decimals - PRECISION);
}

export const DAY_MS = 86_400_000;
export const MONTH_MS = 30 * DAY_MS;

export interface LoadedPolicy {
  policy: Policy;
  path: string | null;
  /** sha256 of the file bytes, so an operator can pin the policy they reviewed. */
  hash: string | null;
  ledgerPath: string | null;
  /** Something the operator should know about the ledger in use, printed at startup. */
  ledgerNotice?: string;
}

/** An empty policy: nothing bounded beyond the environment caps. */
export const EMPTY: LoadedPolicy = { policy: { version: 1 }, path: null, hash: null, ledgerPath: null };

/**
 * The first key written twice in one object of a JSON text, as a field path,
 * or null. JSON.parse keeps the last of two equal keys and says nothing, so a
 * policy with "budget" or "recipients" written twice loaded with the second
 * alone: the deny list or the ceiling written first was gone, and
 * spend_policy reported a clean load (until 1.14.36). Keys are compared as
 * JSON reads them, so an escaped spelling of a key is the same key. The text
 * has already parsed when this runs, so it only has to follow valid JSON.
 */
export function duplicateJsonKey(text: string): string | null {
  let i = 0;
  const ws = (): void => { while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; };
  const str = (): string => {
    const start = i;
    i++;
    while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
    i++;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const value = (path: string, depth: number): string | null => {
    if (depth > 64) throw new Error('nested too deeply');
    ws();
    const c = text[i];
    if (c === '{') {
      i++;
      ws();
      if (text[i] === '}') { i++; return null; }
      const seen = new Set<string>();
      for (;;) {
        ws();
        const key = str();
        const here = path ? `${path}.${key}` : key;
        if (seen.has(key)) return here;
        seen.add(key);
        ws();
        i++; // the colon
        const inner = value(here, depth + 1);
        if (inner !== null) return inner;
        ws();
        if (text[i] === ',') { i++; continue; }
        i++; // the closing brace
        return null;
      }
    }
    if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') { i++; return null; }
      for (let n = 0; ; n++) {
        const inner = value(`${path}[${n}]`, depth + 1);
        if (inner !== null) return inner;
        ws();
        if (text[i] === ',') { i++; continue; }
        i++; // the closing bracket
        return null;
      }
    }
    if (c === '"') { str(); return null; }
    while (i < text.length && !/[,\]}\s]/.test(text[i])) i++; // a number, true, false or null
    return null;
  };
  return value('', 0);
}

/** Parse a policy document. Throws with the field path on any mistake; an unknown key is a mistake (a misspelled budget must not run unbounded). */
export function parsePolicy(text: string): Policy {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch (e) { throw new Error(`policy is not JSON: ${(e as Error).message}`); }
  // A key written twice stops the server, like any other mistake that would
  // leave a limit unenforced while the file reads as if it were set (1.14.36).
  let repeated: string | null;
  try { repeated = duplicateJsonKey(text); } catch (e) { throw new Error(`policy could not be checked for a key written twice (${(e as Error).message}); refused rather than loaded unchecked.`); }
  if (repeated !== null) throw new Error(`policy field ${repeated}: this key is written twice. JSON keeps only the last of two equal keys, so the first would be dropped without a word; write it once.`);
  const r = PolicySchema.safeParse(raw);
  if (!r.success) {
    const first = r.error.issues[0];
    throw new Error(`policy field ${first.path.join('.') || '(root)'}: ${first.message}`);
  }
  const p = r.data;
  for (const [k, v] of Object.entries(p.native_budget || {})) {
    // A chain's budget is looked up by the id's plain decimal spelling, so a
    // key written "08453" parsed, was reported by spend_policy and bounded
    // nothing: the lookup asked for "8453" and found no entry (reported
    // privately 2026-11-30, 1.14.17). A key that is not the canonical
    // spelling of a chain id stops the server, like any other field that
    // would otherwise run unbounded.
    if (!/^[1-9]\d*$/.test(k) || !Number.isSafeInteger(Number(k))) throw new Error(`policy field native_budget.${k}: the key must be the chain id in plain decimal with no leading zeros (for example "8453"); written any other way the budget would match no chain.`);
    if (!v.daily && !v.monthly && !v.total) throw new Error(`policy field native_budget.${k}: set daily, monthly or total.`);
  }
  // The same for the dollar budget and for a per_host entry (1.14.30): one
  // with no figure in it loaded, was reported by spend_policy and bounded
  // nothing, while the rest of the policy behaved as if a limit were set.
  if (p.budget && !p.budget.daily && !p.budget.monthly && !p.budget.total) throw new Error('policy field budget: set daily, monthly or total; an empty budget would bound nothing.');
  for (const [k, v] of Object.entries(p.per_host || {})) {
    if (!v.daily && !v.monthly && !v.per_payment) throw new Error(`policy field per_host.${k}: set daily, monthly or per_payment; an empty entry would bound nothing.`);
  }
  if (p.approval?.above && p.approval?.max && units(p.approval.max) < units(p.approval.above)) throw new Error('policy field approval.max: must be at least approval.above.');
  if (p.tools?.allow && p.tools?.deny) throw new Error('policy field tools: use allow or deny, not both.');
  if (p.hosts?.allow && p.hosts.allow.length === 0) throw new Error('policy field hosts.allow: an empty allow list would refuse every host; remove it or list hosts.');
  if (p.recipients?.allow && p.recipients.allow.length === 0) throw new Error('policy field recipients.allow: an empty allow list would refuse every recipient; remove it or list addresses.');
  if (p.contracts?.allow && p.contracts.allow.length === 0) throw new Error('policy field contracts.allow: an empty allow list is the default (unpriced calls refused); remove it or list contracts.');
  for (const k of ['allow', 'deny'] as const) for (const e of p.contracts?.[k] || []) if (e.endsWith('native')) throw new Error(`policy field contracts.${k}: "${e}" is not a contract.`);
  // An entry that could never match stops the server, like any other field
  // that would otherwise bound nothing (1.14.34; see unmatchable).
  const lists: Array<[string, readonly string[] | undefined]> = [
    ['recipients.allow', p.recipients?.allow], ['recipients.deny', p.recipients?.deny], ['assets.allow', p.assets?.allow],
    ['contracts.allow', p.contracts?.allow], ['contracts.deny', p.contracts?.deny],
  ];
  for (const [field, entries] of lists) for (const e of entries || []) {
    const why = unmatchable(e);
    if (why) throw new Error(`policy field ${field}: "${e}": ${why}.`);
  }
  // contracts.allow is asked only about calldata, and calldata exists only on
  // EVM chains, so a Solana address there allows nothing. contracts.deny does
  // take one: it refuses an SPL mint and a send to that address.
  for (const e of p.contracts?.allow || []) {
    if (!e.slice(e.indexOf(':') + 1).startsWith('0x')) throw new Error(`policy field contracts.allow: "${e}" is a Solana address; contracts.allow lists EVM contracts that may be sent calldata, so it would allow nothing. To allow an SPL mint use assets.allow.`);
  }
  // The same for a host entry (1.14.35; see unmatchableHost).
  const hostLists: Array<[string, readonly string[] | undefined]> = [
    ['hosts.allow', p.hosts?.allow], ['hosts.deny', p.hosts?.deny], ['per_host', Object.keys(p.per_host || {})],
  ];
  for (const [field, entries] of hostLists) for (const e of entries || []) {
    const why = unmatchableHost(e);
    if (why) throw new Error(`policy field ${field}: "${e}": ${why}.`);
  }
  // An approval block with neither figure asks nobody anything (1.14.34).
  if (p.approval && !p.approval.above && !p.approval.max) throw new Error('policy field approval: set above or max; with neither, nobody is ever asked.');
  return p;
}

/**
 * A key written into a setting that takes a path is refused without being
 * shown (1.14.49). As the ledger's path it did not even fail: a file with the
 * key for its name was created, and spend_policy reported it to the agent.
 */
function refuseKeyAsPath(setting: string, value: string | undefined): void {
  if (value && looksLikeKey(value)) throw new Error(`${setting} takes the path of a file, and what it holds looks like a private key. The value is not shown. Put the path there, and the key in AGENTWALLET_PRIVATE_KEY or AGENTWALLET_SOLANA_KEY. If it really is a path, check that its folder exists, or write ./ in front of a relative one.`);
}

/** Load the policy named by AGENTWALLET_POLICY (none set: EMPTY). The ledger path comes from AGENTWALLET_LEDGER, then the policy, then a default next to the policy when a budget needs one. It is always absolute, so what is reported names one file (1.14.46). */
export function loadPolicy(env: NodeJS.ProcessEnv = process.env): LoadedPolicy {
  const file = (env.AGENTWALLET_POLICY || '').trim();
  const ledgerEnv = (env.AGENTWALLET_LEDGER || '').trim();
  refuseKeyAsPath('AGENTWALLET_POLICY', file);
  refuseKeyAsPath('AGENTWALLET_LEDGER', ledgerEnv);
  if (!file) return { ...EMPTY, ledgerPath: ledgerEnv ? resolve(ledgerEnv) : null };
  let text: string;
  try { text = readFileSync(file, 'utf8'); } catch (e) {
    // A mistyped path that ends in .json is named, quotes kept in the value
    // included, which is what finds the mistake. Any other value may be a
    // secret in the wrong setting, a passphrase for example, which no pattern
    // recognizes, so it is not repeated (1.14.50).
    if (/\.json\W*$/i.test(file)) throw new Error(`AGENTWALLET_POLICY: could not read ${file}: ${(e as Error).message}`);
    throw new Error(secretFileError('AGENTWALLET_POLICY', file, e, ', and a key or a passphrase has a setting of its own'));
  }
  const policy = parsePolicy(text);
  refuseKeyAsPath('policy field ledger', policy.ledger);
  const hash = createHash('sha256').update(text).digest('hex');
  // The ledger lives beside the policy file. dirname() gives '.' for a bare
  // filename; a hand-rolled strip-after-last-slash left the filename itself as
  // the directory, so AGENTWALLET_POLICY=policy.json could not start (1.14.6).
  const dir = dirname(file);
  const named = ledgerEnv || policy.ledger || (needsLedger(policy) ? 'agentwallet-ledger.jsonl' : '');
  const ledgerPath = named ? resolve(dir, named) : null;
  // A relative AGENTWALLET_LEDGER was read from the directory the server was
  // started in, which an MCP client sets to whatever folder is open, so one
  // budget became a budget per folder with nothing said (until 1.14.46). It
  // is read beside the policy now, as the policy's own "ledger" is. A ledger
  // already kept the old way holds spends that still count, so the server
  // stops rather than go on from a new one or an empty one. Two that both hold
  // spends cannot be joined, and an old one may lie in every folder that was
  // ever open, so then the server starts and says which file is not counted.
  let ledgerNotice: string | undefined;
  // Read through a link in another folder, the policy has its ledger beside
  // the link, and a server given the file itself has one beside the file: one
  // budget, counted twice (1.14.50). Only said, because a ledger already kept
  // beside the link holds spends that count.
  const target = ledgerPath && !isAbsolute(named) ? linkedFrom(file) : null;
  if (target) ledgerNotice = `AGENTWALLET_POLICY names a link to ${target}, and the ledger is kept beside the link, at ${ledgerPath}. A server started with that file, or with another link to it, keeps a ledger of its own, and each has the whole budget. Set AGENTWALLET_LEDGER to one full path for all of them.`;
  if (ledgerEnv && !isAbsolute(ledgerEnv) && ledgerPath) {
    const old = resolve(ledgerEnv);
    const started = holdsEntries(ledgerPath);
    if (holdsEntries(old) && !(started && realpathSync(old) === realpathSync(ledgerPath))) {
      if (!started) throw new Error(
        `AGENTWALLET_LEDGER is the relative path "${ledgerEnv}", which is read from the policy's directory since 1.14.46: ${ledgerPath}. That ledger is missing or empty, and there is one in the directory this server was started in, ${old}, ` +
        `whose spends would no longer be counted. Either set AGENTWALLET_LEDGER to ${old}, or move that file to ${ledgerPath}.`
      );
      ledgerNotice = `${ledgerNotice ? `${ledgerNotice} Also, ` : ''}the spends in ${old} are not counted. A relative AGENTWALLET_LEDGER was read from the directory of the start until 1.14.46, and both that file and the ledger in use, ${ledgerPath}, hold entries. Move the old file away once its spends are older than the longest window of the policy.`;
    }
  }
  return { policy, path: file, hash, ledgerPath, ...(ledgerNotice ? { ledgerNotice } : {}) };
}

/** The file this path leads to, when a link takes it into another folder; null otherwise. A folder reached through a link is the same folder. */
function linkedFrom(file: string): string | null {
  try { const real = realpathSync(file); return dirname(real) === realpathSync(dirname(file)) ? null : real; } catch { return null; }
}

/** Is there a file here with something in it? Each start creates the ledger it is to use, and an empty one holds no spend. */
function holdsEntries(path: string): boolean {
  try { const s = statSync(path); return s.isFile() && s.size > 0; } catch { return false; }
}

/** A budget is only meaningful across restarts, so it needs a file. */
export function needsLedger(p: Policy): boolean {
  return Boolean(p.budget || p.native_budget || (p.per_host && Object.values(p.per_host).some(h => h.daily || h.monthly)));
}

/* ── Matching ─────────────────────────────────────────────────────── */

/**
 * A DNS name as the policy compares, sums and records it: lowercase, without
 * the root label's trailing dot. "api.example.com." (and its %2E spelling)
 * names the same host as "api.example.com", TLS accepts either, and Node's URL
 * parser keeps the dot, so the raw hostname slipped past hosts.deny and
 * per_host (reported privately 2026-10-24, 1.14.5). An IPv4 address passes
 * through. An IPv6 address that only wraps an IPv4 one ("[::ffff:203.0.113.7]",
 * which the URL parser writes "[::ffff:cb00:7107]") is that IPv4 address:
 * the connection goes to the same machine, so it is the same host to every
 * list and to the ledger's per-host sums. Until 1.14.35 it was a host of its
 * own, outside a deny entry or a ceiling written for the IPv4 address. Any
 * other IPv6 address stays as the URL parser writes it, in brackets.
 *
 * Which forms wrap an IPv4 address is decided in one place, by the function
 * the connection layer uses (canonicalizeHost in ssrf-guard.ts): that layer
 * connects the mapped form (::ffff:a.b.c.d), the translated form
 * (::ffff:0:a.b.c.d) and the compatible form (::a.b.c.d) to the IPv4 address
 * they carry. From 1.14.35 this function unwrapped the mapped form alone, so
 * the other two reached the same machine as a host of their own, outside a
 * deny entry, a ceiling or a per-host sum written for the IPv4 address, and
 * as a second resource to the one-live-authorization key and to an
 * approval's URL (until 1.14.38). The two layers cannot differ now.
 */
export function canonicalHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[')) {
    if (!h.endsWith(']')) return h;
    const { ip, family } = canonicalizeHost(h);
    return family === 4 && ip ? ip : h;
  }
  while (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

/** The host of a URL as the policy sees it. */
export function hostOf(url: string): string {
  return canonicalHost(new URL(url).hostname);
}

export function hostMatches(pattern: string, host: string): boolean {
  const p = canonicalHost(pattern);
  const h = canonicalHost(host);
  if (p.startsWith('*.')) return h.endsWith(p.slice(1)) && h.length > p.length - 1;
  return p === h;
}

export function hostAllowed(p: Policy, host: string): { ok: true } | { ok: false; reason: string } {
  const deny = p.hosts?.deny?.find(x => hostMatches(x, host));
  if (deny) return { ok: false, reason: `policy denies host ${host} (hosts.deny "${deny}").` };
  if (p.hosts?.allow && !p.hosts.allow.some(x => hostMatches(x, host))) return { ok: false, reason: `policy does not allow host ${host}: it is not in hosts.allow. Only the operator can add it.` };
  return { ok: true };
}

function sameAddress(a: string, b: string): boolean {
  return /^0x/i.test(a) && /^0x/i.test(b) ? a.toLowerCase() === b.toLowerCase() : a === b;
}

/** A funds destination (a transfer recipient, an x402 payTo) against the recipient lists. */
export function recipientAllowed(p: Policy, to: string): { ok: true } | { ok: false; reason: string } {
  if (p.recipients?.deny?.some(x => sameAddress(x, to))) return { ok: false, reason: `policy denies recipient ${to} (recipients.deny).` };
  if (p.recipients?.allow && !p.recipients.allow.some(x => sameAddress(x, to))) return { ok: false, reason: `policy does not allow recipient ${to}: it is not in recipients.allow. Only the operator can add it.` };
  return { ok: true };
}

/** A contract target (approve, wrap, arbitrary calldata): the deny list only; an allow list is about where funds go. */
export function targetAllowed(p: Policy, to: string, chainId?: number): { ok: true } | { ok: false; reason: string } {
  if (p.recipients?.deny?.some(x => sameAddress(x, to))) return { ok: false, reason: `policy denies contract target ${to} (recipients.deny).` };
  if (chainId !== undefined && p.contracts?.deny?.some(e => contractRefMatches(e, chainId, to))) return { ok: false, reason: `policy denies contract ${to} on chain ${chainId} (contracts.deny).` };
  return { ok: true };
}

/** Is this address in contracts.deny for the chain? For a send with no calldata, which is still a call when the address is a contract. */
export function contractDenied(p: Policy, to: string, chainId: number): boolean {
  return !!p.contracts?.deny?.some(e => contractRefMatches(e, chainId, to));
}

/** "8453:0xabc" matches that contract on that chain; a bare address matches it on every chain. */
function contractRefMatches(entry: string, chainId: number, to: string): boolean {
  const i = entry.indexOf(':');
  if (i < 0) return sameAddress(entry, to);
  return Number(entry.slice(0, i)) === chainId && sameAddress(entry.slice(i + 1), to);
}

/**
 * May the wallet send calldata the policy cannot price to this contract?
 * Since 1.14.11 the answer under a policy is no unless the operator listed
 * the contract or set unknown_calls to "allow": the classifier is a table of
 * known shapes, and every shape it did not know was, until then, a
 * zero-value call that reserved nothing (nineteen disclosure rows between
 * 2026-10-14 and 2026-11-02 were that one gap). The open set is now the
 * operator's decision, not the table's.
 */
export function unknownCallAllowed(p: Policy, chainId: number, to: string, selector: string): { ok: true } | { ok: false; reason: string } {
  if (p.contracts?.allow?.some(e => contractRefMatches(e, chainId, to))) return { ok: true };
  if ((p.unknown_calls ?? 'refuse') === 'allow') return { ok: true };
  return {
    ok: false,
    reason: `policy: calldata selector ${selector} to ${to} on chain ${chainId} is not a shape the policy can price (a transfer, an approval, a permit, a redemption), and the policy does not list the contract in contracts.allow; ` +
      `refused rather than passed as a zero-value call. The operator can add "${chainId}:${to}" to contracts.allow, or set unknown_calls to "allow" to let every unpriced call through as before 1.14.11.`,
  };
}

/**
 * May the wallet send a priced shape that names its token in the calldata
 * (Aave Pool.withdraw) to this contract? The table can price the words, but
 * it cannot tell that the contract reading them is the pool the shape belongs
 * to: the token is whatever the first word says, so one selector was a call
 * the policy accepted at every contract on the chain, under unknown_calls
 * "refuse", booked at whatever amount the words named, zero included
 * (reported privately 2026-11-28, 1.14.16). The contract is the operator's to
 * vouch for, exactly as for calldata the table cannot price. Permit2 is not
 * asked this: it is one known address per chain.
 */
export function namedTokenCallAllowed(p: Policy, chainId: number, to: string, what: string): { ok: true } | { ok: false; reason: string } {
  if (p.contracts?.allow?.some(e => contractRefMatches(e, chainId, to))) return { ok: true };
  if ((p.unknown_calls ?? 'refuse') === 'allow') return { ok: true };
  return {
    ok: false,
    reason: `policy: ${what} names its token in the calldata, so the policy can price the call only at a contract the operator has vouched for, and ${to} on chain ${chainId} is not in contracts.allow; ` +
      `refused rather than priced on the calldata's own word. The operator can add "${chainId}:${to}" to contracts.allow, or set unknown_calls to "allow".`,
  };
}

/**
 * The first address in recipients.deny that appears anywhere in the
 * arguments of the calldata, or null. A call the policy cannot price is
 * passed at a listed contract without its arguments being understood, so a
 * receiver the operator had denied went out inside it (1.14.20).
 * recipients.allow is not applied this way at all, because an argument that
 * is a token or a pool is not a recipient. `notZero` leaves the zero address
 * out, for the bytes a priced call passes on (1.14.50): a list that denies it
 * would refuse every such call over the zeros in its encoding.
 */
export function deniedCalldataWord(p: Policy, data: string, notZero = false): string | null {
  const deny = new Set((p.recipients?.deny || []).filter(a => /^0x[0-9a-fA-F]{40}$/.test(a)).map(a => a.slice(2).toLowerCase()));
  if (notZero) deny.delete(ZERO_ADDRESS);
  return firstAddressIn(deny, data);
}
const ZERO_ADDRESS = '0'.repeat(40);

/**
 * The same reading for contracts.deny (1.14.35): the first contract the
 * operator denied on this chain that appears anywhere in the arguments, or
 * null. A token in contracts.deny was refused as the asset of a transfer or
 * an approval and still went out as the asset a listed protocol call names
 * (the loan token of a borrow, the asset of a withdrawal, a token in a swap
 * path).
 */
export function deniedContractWord(p: Policy, data: string, chainId: number, notZero = false): string | null {
  const deny = new Set<string>();
  for (const e of p.contracts?.deny || []) {
    const i = e.indexOf(':');
    const addr = i < 0 ? e : e.slice(i + 1);
    if ((i < 0 || Number(e.slice(0, i)) === chainId) && /^0x[0-9a-fA-F]{40}$/.test(addr)) deny.add(addr.slice(2).toLowerCase());
  }
  if (notZero) deny.delete(ZERO_ADDRESS);
  return firstAddressIn(deny, data);
}

function firstAddressIn(deny: Set<string>, data: string): string | null {
  if (!deny.size || !/^0x[0-9a-fA-F]{8}/.test(data)) return null;
  const args = data.slice(10).toLowerCase();
  // The calldata is read at every byte, not word by word (1.14.30). An
  // address is 20 bytes wherever it sits: in the low bytes of an argument
  // word whatever the other 12 hold (1.14.21), in a dynamic argument whose
  // offset is not a multiple of 32 (a contract decodes one at any offset, and
  // the word then straddles two of the 32-byte positions that were read), or
  // packed with no padding inside a bytes argument such as a swap path.
  for (let i = 0; i + 40 <= args.length; i += 2) {
    const a = args.slice(i, i + 40);
    if (deny.has(a)) return '0x' + a;
  }
  return null;
}

/**
 * What becomes of a spend no dollar limit can price when the operator has not
 * said: refused wherever the policy sets a dollar limit, a budget or a
 * per_host entry, and allowed where it sets none. Until 1.14.16 only a budget
 * counted, so a policy of per_host ceilings alone let a native or
 * non-registry payment to a host with a ceiling through uncounted, against
 * the 1.14.10 rule that a per-host ceiling refuses what it cannot price
 * (reported privately 2026-11-28). The ledger applies the rule only where a
 * limit applies: a per_host entry binds x402 payments to the hosts it
 * matches, so a transfer, or a payment to a host with no entry, is not
 * refused by it.
 */
export function unpricedRule(p: Policy): 'refuse' | 'allow' {
  return p.unpriced_spends ?? (p.budget || Object.keys(p.per_host || {}).length > 0 ? 'refuse' : 'allow');
}

/**
 * Did the operator write "unpriced_spends": "refuse" in the file? The word
 * then holds for every spend no dollar limit can price, whether or not a
 * dollar limit is set (1.14.35). Until then it was applied like the default,
 * only where a budget or a matching per_host entry stood: under a policy of
 * the word and a native_budget alone, a token outside the registry, an NFT
 * and the coin of a chain with no native_budget all went out, while
 * spend_policy reported "refuse".
 */
export function unpricedRefusedByWord(p: Policy): boolean {
  return p.unpriced_spends === 'refuse';
}

export function chainAllowed(p: Policy, chainId: number): { ok: true } | { ok: false; reason: string } {
  if (p.chains?.allow && !p.chains.allow.includes(chainId)) return { ok: false, reason: `policy does not allow chain ${chainId}: it is not in chains.allow.` };
  return { ok: true };
}

/** asset '' means the chain's native coin. */
export function assetAllowed(p: Policy, chainId: number, asset: string): { ok: true } | { ok: false; reason: string } {
  if (!p.assets?.allow) return { ok: true };
  const want = asset ? asset : 'native';
  const hit = p.assets.allow.some(e => {
    const m = /^(?:(\d+):)?(.+)$/.exec(e)!;
    if (m[1] && Number(m[1]) !== chainId) return false;
    return m[2] === 'native' ? want === 'native' : sameAddress(m[2], want);
  });
  return hit ? { ok: true } : { ok: false, reason: `policy does not allow asset ${want} on chain ${chainId}: it is not in assets.allow.` };
}

export type HostRule = { pattern: string; daily?: string; monthly?: string; per_payment?: string };

/**
 * Every per_host entry that matches the host, in the file's order. All of
 * them bind: an exact entry and a wildcard entry that both match are two
 * ceilings on the same payment, and the ledger sums each over the hosts its
 * own pattern matches, so "*.example.com" is one ceiling shared by every
 * subdomain. Until 1.14.16 only the first match applied (a stricter entry
 * listed after a wildcard was never enforced) and a wildcard was summed per
 * exact host, so each subdomain had the whole ceiling to itself and whoever
 * serves a wildcard DNS zone has as many subdomains as they like (reported
 * privately 2026-11-27).
 */
export function perHostRules(p: Policy, host: string): HostRule[] {
  const out: HostRule[] = [];
  for (const [pattern, rule] of Object.entries(p.per_host || {})) if (hostMatches(pattern, host)) out.push({ pattern, ...rule });
  return out;
}

/** The lowest per_payment among the entries that match the host, with the pattern that set it; null when none sets one. */
export function perPaymentLimit(p: Policy, host: string): { pattern: string; per_payment: string } | null {
  let low: { pattern: string; per_payment: string } | null = null;
  for (const r of perHostRules(p, host)) {
    if (r.per_payment && (!low || units(r.per_payment) < units(low.per_payment))) low = { pattern: r.pattern, per_payment: r.per_payment };
  }
  return low;
}

export function toolAllowed(p: Policy, name: string): boolean {
  if (p.tools?.allow) return p.tools.allow.includes(name);
  if (p.tools?.deny) return !p.tools.deny.includes(name);
  return true;
}

/**
 * The first tools.allow or tools.deny entry that names no tool this server
 * has, or null. The schema checks the characters of a name and nothing else,
 * so "send_transactoin" in tools.deny loaded, hid nothing and left
 * send_transaction registered. The server calls this once every tool is
 * known and stops on an answer, as it does for an unknown policy key (1.14.32).
 */
export function unknownToolEntry(p: Policy, known: Iterable<string>): { list: 'allow' | 'deny'; name: string } | null {
  const have = new Set(known);
  for (const list of ['allow', 'deny'] as const) {
    for (const name of p.tools?.[list] || []) if (!have.has(name)) return { list, name };
  }
  return null;
}

/* ── Budget arithmetic (sums come from the ledger) ───────────────── */

export interface Spent { daily: bigint; monthly: bigint; total: bigint }
export interface BudgetLine { limit: string; spent: string; remaining: string }
export type BudgetReport = Partial<Record<'daily' | 'monthly' | 'total', BudgetLine>>;

export function budgetReport(w: { daily?: string; monthly?: string; total?: string } | undefined, spent: Spent): BudgetReport | null {
  if (!w) return null;
  const out: BudgetReport = {};
  for (const k of ['daily', 'monthly', 'total'] as const) {
    if (!w[k]) continue;
    const lim = units(w[k]!);
    out[k] = { limit: w[k]!, spent: human(spent[k]), remaining: human(lim - spent[k] < 0n ? 0n : lim - spent[k]) };
  }
  return out;
}

/** Stable summary for the agent and for the hash a human can compare against the file they reviewed. */
export function describePolicy(lp: LoadedPolicy): Record<string, unknown> {
  const p = lp.policy;
  return {
    loaded: Boolean(lp.path),
    path: lp.path,
    sha256: lp.hash,
    name: p.name ?? null,
    budget: p.budget ?? null,
    native_budget: p.native_budget ?? null,
    unpriced_spends: unpricedRule(p),
    hosts: p.hosts ?? null,
    per_host: p.per_host ?? null,
    recipients: p.recipients ? { allow: p.recipients.allow?.length ?? null, deny: p.recipients.deny?.length ?? null } : null,
    chains: p.chains ?? null,
    assets: p.assets ?? null,
    contracts: p.contracts ? { allow: p.contracts.allow?.length ?? null, deny: p.contracts.deny?.length ?? null } : null,
    unknown_calls: lp.path ? (p.unknown_calls ?? 'refuse') : 'allow (no policy set)',
    approval: p.approval ?? null,
    tools: p.tools ?? null,
    ledger: lp.ledgerPath,
  };
}
