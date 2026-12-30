/**
 * SSRF guard for outbound x402 requests.
 *
 * The original guard compared `new URL(url).hostname` against literal strings
 * and dotted-decimal prefixes. That missed every alternate spelling of a
 * private destination: IPv4-mapped IPv6 (`[::ffff:127.0.0.1]` parses to
 * `[::ffff:7f00:1]`), the rest of 127.0.0.0/8, IPv6 unique-local and
 * link-local, the whole 169.254.0.0/16 link-local range rather than only the
 * metadata address, and 100.64.0.0/10.
 *
 * This module canonicalizes the host into actual IP addresses and tests them
 * against numeric ranges, then resolves DNS names and applies the same test to
 * every answer, so a public name pointing at a private address is refused too.
 *
 * Validating a name is not enough on its own. If the request is then handed to
 * fetch() as a URL, the name is resolved a second time by the HTTP client, and
 * an attacker who controls the authoritative DNS can answer public for the
 * check and private for the connection. So `safeFetch` pins the connection to
 * the exact addresses that were validated: the resolver runs once, and the
 * socket is only allowed to reach an address from that answer. The hostname is
 * still used for the Host header and for TLS SNI and certificate validation,
 * so pinning is invisible to legitimate endpoints.
 *
 * Redirects are followed by hand, and a redirect to a different origin drops
 * every caller-supplied header except a short content-negotiation list. A
 * bearer token meant for api.example.com must not be replayed to whatever
 * host api.example.com chooses to redirect to.
 *
 * Reported privately by ARC Security Research, 2026-07-31 (spelling bypasses),
 * by an anonymous researcher, 2026-08-02 (the DNS rebinding race), and by
 * Arthur Kijkrittaya, 2026-09-08 (credentials surviving cross-origin redirects).
 */

import { isIP, type LookupFunction } from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import { Agent, fetch as undiciFetch } from 'undici';

/** Hostnames that must never be reached regardless of what they resolve to. */
const BLOCKED_NAMES = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = (n << 8 >>> 0) + v;
  }
  return n >>> 0;
}

function inV4Range(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split('/');
  const bits = Number(bitsRaw);
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  if (a === null || b === null) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (a & mask) === (b & mask);
}

/** Ranges that are never a legitimate x402 payment endpoint. */
const V4_BLOCKED = [
  '0.0.0.0/8',        // this network / unspecified
  '10.0.0.0/8',       // private
  '100.64.0.0/10',    // carrier-grade NAT
  '127.0.0.0/8',      // loopback, all of it
  '169.254.0.0/16',   // link-local, includes cloud metadata
  '172.16.0.0/12',    // private
  '192.0.0.0/24',     // IETF protocol assignments
  '192.0.2.0/24',     // TEST-NET-1, documentation
  '192.88.99.0/24',   // 6to4 relay anycast, deprecated
  '192.168.0.0/16',   // private
  '198.18.0.0/15',    // benchmarking
  '198.51.100.0/24',  // TEST-NET-2, documentation
  '203.0.113.0/24',   // TEST-NET-3, documentation
  '224.0.0.0/4',      // multicast
  '240.0.0.0/4',      // reserved, includes 255.255.255.255
];

/** Expand an IPv6 literal (any spelling Node's isIP accepts) into eight 16-bit groups. */
export function expandIPv6(hostRaw: string): number[] | null {
  let h = hostRaw.toLowerCase();
  // A trailing dotted IPv4 (::ffff:1.2.3.4, ::1.2.3.4, 64:ff9b::1.2.3.4) is the last two groups.
  const dotted = h.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const v4 = ipv4ToInt(dotted[2]);
    if (v4 === null) return null;
    h = dotted[1] + (v4 >>> 16).toString(16) + ':' + (v4 & 0xffff).toString(16);
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

const embeddedV4 = (hi: number, lo: number) => [(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255].join('.');
const zeroThrough = (g: number[], n: number) => g.slice(0, n).every(x => x === 0);

/**
 * Reduce a host to the IP address it actually denotes.
 * Strips IPv6 brackets and unwraps every IPv6 form that embeds an IPv4
 * address: IPv4-mapped (::ffff:a.b.c.d), IPv4-translated (::ffff:0:a.b.c.d)
 * and the deprecated IPv4-compatible form (::a.b.c.d, also spelled
 * ::7f00:1). The match is on the expanded groups, not on one spelling, so
 * 0:0:0:0:0:0:7f00:1 and ::7F00:1 canonicalize the same way. The compatible
 * form was reported as unclassified on 2026-09-25 (not reachable in practice,
 * modern stacks refuse to route ::/96, but a guard should not depend on that).
 */
export function canonicalizeHost(hostRaw: string): { ip: string | null; family: 0 | 4 | 6 } {
  let host = hostRaw.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const zone = host.indexOf('%');            // fe80::1%eth0
  if (zone !== -1) host = host.slice(0, zone);

  const fam = isIP(host);
  if (fam === 0) return { ip: null, family: 0 };
  if (fam === 4) return { ip: host, family: 4 };

  const g = expandIPv6(host);
  if (!g) return { ip: host, family: 6 };
  if (zeroThrough(g, 5) && g[5] === 0xffff) return { ip: embeddedV4(g[6], g[7]), family: 4 };            // ::ffff:a.b.c.d
  if (zeroThrough(g, 4) && g[4] === 0xffff && g[5] === 0) return { ip: embeddedV4(g[6], g[7]), family: 4 }; // ::ffff:0:a.b.c.d
  if (zeroThrough(g, 6) && !(g[6] === 0 && g[7] <= 1)) return { ip: embeddedV4(g[6], g[7]), family: 4 };  // ::a.b.c.d, but not :: or ::1
  return { ip: host, family: 6 };
}

/** True when the address is loopback, private, link-local, multicast or reserved. */
export function isPrivateAddress(ipRaw: string): boolean {
  const { ip, family } = canonicalizeHost(ipRaw);
  if (!ip) return false;

  if (family === 4) return V4_BLOCKED.some(c => inV4Range(ip, c));

  const g = expandIPv6(ip);
  if (!g) return true;                                              // isIP said IPv6 but it will not parse: refuse
  // Public IPv6 addresses are assigned from 2000::/3 alone, so an address
  // outside it is refused, whatever network a local route leads it to. Until
  // 1.14.49 only the ranges named below were, and 200::/7, 4000::/3 and the
  // rest of the unassigned space passed as public. The IPv4 forms rewritten
  // by canonicalizeHost do not reach this line.
  if ((g[0] & 0xe000) !== 0x2000) return true;
  if (zeroThrough(g, 7) && g[7] <= 1) return true;                  // :: unspecified, ::1 loopback
  if ((g[0] & 0xfe00) === 0xfc00) return true;                      // fc00::/7 unique-local
  if ((g[0] & 0xffc0) === 0xfe80) return true;                      // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true;                      // fec0::/10 deprecated site-local, still routed on old LANs
  if ((g[0] & 0xff00) === 0xff00) return true;                      // ff00::/8 multicast
  if (g[0] === 0x64 && g[1] === 0xff9b) return true;                // 64:ff9b::/96 NAT64
  if (g[0] === 0x2002) return true;                                 // 2002::/16 6to4
  if (g[0] === 0x2001 && g[1] === 0) return true;                   // 2001::/32 Teredo: the client's IPv4 sits, inverted, in the last 32 bits (reported privately 2026-12-01, 1.14.20)
  if (g[0] === 0x2001 && g[1] === 0xdb8) return true;               // 2001:db8::/32 documentation
  // The rest of the special-purpose space no payment endpoint lives in (1.14.29).
  if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard-only
  if (g[0] === 0x2001 && g[1] === 2 && g[2] === 0) return true;     // 2001:2::/48 benchmarking
  if (g[0] === 0x2001 && g[1] === 3) return true;                   // 2001:3::/32 AMT relays
  if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x20) return true;     // 2001:20::/28 ORCHIDv2 identifiers, not routable
  if (g[0] === 0x2001 && g[1] < 0x200) return true;                 // the rest of 2001::/23, IETF protocol assignments, as 192.0.0.0/24 above; the first block given to providers is 2001:200::/23 (1.14.49)
  if (g[0] === 0x3fff && (g[1] & 0xf000) === 0) return true;        // 3fff::/20 documentation
  if (g[0] === 0x5f00) return true;                                 // 5f00::/16 segment routing identifiers
  // ISATAP (RFC 5214) puts an IPv4 address in the last 32 bits behind the
  // interface identifier 0000:5efe (0200:5efe when that address is globally
  // unique), under any prefix, so no prefix rule sees it. The embedded
  // address decides: 2600::5efe:7f00:1 carries 127.0.0.1 and is private, and
  // an address that carries a public one is left as it is (1.14.28).
  if ((g[4] & 0xfdff) === 0 && g[5] === 0x5efe && V4_BLOCKED.some(c => inV4Range(embeddedV4(g[6], g[7]), c))) return true;
  return false;
}

/** An address that passed validation and is therefore allowed to be connected to. */
export type ValidatedAddress = { address: string; family: 4 | 6 };

/**
 * Validate `url` and return the exact set of addresses a connection to it is
 * allowed to use. DNS names are resolved once here; that single answer is both
 * what gets checked and what gets connected to, which is what removes the
 * time-of-check/time-of-use gap.
 *
 * Throws unless the URL is https and every address it denotes is public.
 */
const CREDENTIALS_IN_URL = 'A URL with credentials in it (user:password@host) is not supported. Nothing was sent to it.';

/**
 * Text with the user and password of every URL in it replaced
 * ("https://user:pass@host/x" reads "https://…@host/x"). The pattern starts
 * at the literal "://", so it is linear on text of any shape.
 */
export function stripUrlUserinfo(text: string): string {
  return text.replace(/:\/\/[^\s\/?#"'<>]*@/g, '://…@');
}

export async function resolvePublicUrl(url: string): Promise<{ target: URL; addresses: ValidatedAddress[] }> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error('Invalid URL.');
  }

  if (u.protocol !== 'https:') {
    throw new Error('Only HTTPS URLs are supported for x402 payments.');
  }
  // fetch refuses such a URL and quotes it whole, password included, in the
  // refusal. It is refused here with fixed text, on the first URL and on
  // every redirect target (1.14.27).
  if (u.username || u.password) throw new Error(CREDENTIALS_IN_URL);

  const hostRaw = u.hostname.toLowerCase();
  const bare = hostRaw.startsWith('[') && hostRaw.endsWith(']') ? hostRaw.slice(1, -1) : hostRaw;
  if (BLOCKED_NAMES.has(bare)) {
    throw new Error('URL points to a private/internal address. Only public URLs are allowed.');
  }

  const { ip, family } = canonicalizeHost(hostRaw);
  if (family !== 0) {
    if (isPrivateAddress(ip as string)) {
      throw new Error('URL points to a private/internal address. Only public URLs are allowed.');
    }
    // An IP literal is never resolved, so there is nothing to rebind: the
    // socket layer connects to the literal we just checked.
    return { target: u, addresses: [{ address: ip as string, family }] };
  }

  // A name: every address it resolves to must be public.
  let answers: Array<{ address: string; family: number }>;
  try {
    answers = await dnsLookup(bare, { all: true });
  } catch {
    throw new Error(`Could not resolve host "${String(bare).slice(0, 80)}".`);
  }
  if (!answers.length) throw new Error(`Could not resolve host "${bare}".`);

  const addresses: ValidatedAddress[] = [];
  for (const a of answers) {
    // Only a canonical IP string is judged; anything else from a resolver is
    // refused rather than passed through isPrivateAddress, which cannot
    // classify a non-canonical spelling and would answer "public".
    if (isIP(a.address) === 0) throw new Error(`Resolver returned a non-canonical address for "${bare}"; refusing.`);
    if (isPrivateAddress(a.address)) {
      throw new Error('URL resolves to a private/internal address. Only public URLs are allowed.');
    }
    addresses.push({ address: a.address, family: a.family === 6 ? 6 : 4 });
  }
  return { target: u, addresses };
}

/**
 * Throw unless `url` is an https URL pointing at a public destination.
 * Kept for callers that only want the check and not the resolved addresses.
 */
export async function assertPublicUrl(url: string): Promise<void> {
  await resolvePublicUrl(url);
}

type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  addressOrList?: string | ValidatedAddress[],
  family?: number,
) => void;

/**
 * A drop-in replacement for dns.lookup that answers only from an already
 * validated set and never queries a resolver. Handing this to the socket layer
 * is what pins the connection: whatever the authoritative server says on a
 * second query cannot reach the socket.
 */
export function createPinnedLookup(addresses: ValidatedAddress[]) {
  const pinned = addresses.slice();
  return function pinnedLookup(_hostname: string, options: unknown, callback?: LookupCallback): void {
    const cb = (typeof options === 'function' ? options : callback) as LookupCallback;
    const opts = (typeof options === 'object' && options !== null ? options : {}) as {
      all?: boolean;
      family?: number;
    };

    let list = pinned;
    if (opts.family === 4 || opts.family === 6) {
      list = pinned.filter(a => a.family === opts.family);
    }

    queueMicrotask(() => {
      if (!list.length) {
        const err = new Error('No validated address is available for this host.') as NodeJS.ErrnoException;
        err.code = 'ENOTFOUND';
        cb(err);
        return;
      }
      if (opts.all) {
        cb(null, list.map(a => ({ address: a.address, family: a.family })));
        return;
      }
      cb(null, list[0].address, list[0].family);
    });
  };
}

/** Statuses whose Response must be constructed with a null body. */
const NULL_BODY_STATUS = new Set([101, 103, 204, 205, 304]);

/**
 * The only request headers that may travel to a different origin on a
 * redirect. Everything else the caller supplied (Authorization, Cookie,
 * X-PAYMENT, API keys under any custom name) is bound to the origin the caller
 * addressed and is dropped. An allow list is used rather than a deny list so a
 * secret under an unanticipated header name cannot slip through.
 */
const CROSS_ORIGIN_SAFE_HEADERS = new Set([
  'accept',
  'accept-language',
  'accept-encoding',
  'user-agent',
  'content-type',
]);

/** Headers that describe a request body and are wrong once the body is gone. */
const ENTITY_HEADERS = new Set(['content-type', 'content-length', 'content-encoding', 'transfer-encoding']);

/** True when two URLs share scheme, host and port (the web origin). */
export function sameOrigin(a: string, b: string): boolean {
  const ua = new URL(a);
  const ub = new URL(b);
  return ua.protocol === ub.protocol && ua.host === ub.host;
}

function headersToRecord(headers: HeadersInit | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (typeof (headers as Headers).forEach === 'function' && !Array.isArray(headers)) {
    (headers as Headers).forEach((v, k) => { out[k] = v; });
    return out;
  }
  if (Array.isArray(headers)) {
    for (const [k, v] of headers) out[k] = v;
    return out;
  }
  for (const [k, v] of Object.entries(headers as Record<string, string>)) out[k] = v;
  return out;
}

/**
 * Decide which request headers follow a redirect from `from` to `to`.
 *
 * Same origin: everything is kept, as a browser would. Different origin: only
 * CROSS_ORIGIN_SAFE_HEADERS survive. When the redirect also turned the request
 * into a body-less GET (`bodyDropped`), the entity headers go too, on either
 * kind of hop.
 */
export function headersForRedirect(
  headers: HeadersInit | undefined,
  from: string,
  to: string,
  bodyDropped: boolean,
): Record<string, string> {
  const crossOrigin = !sameOrigin(from, to);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headersToRecord(headers))) {
    const name = k.toLowerCase();
    if (bodyDropped && ENTITY_HEADERS.has(name)) continue;
    if (crossOrigin && !CROSS_ORIGIN_SAFE_HEADERS.has(name)) continue;
    out[k] = v;
  }
  return out;
}

/**
 * Largest response body safeFetch will buffer, counted AFTER undici has
 * decoded any Content-Encoding. x402 bodies are a few kilobytes; a hostile
 * endpoint streaming (or gzip-bombing) into an unbounded arrayBuffer() could
 * take the wallet process down. Wire bytes are capped separately on the Agent.
 */
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
/** Deadline applied when the caller passes no AbortSignal. */
export const DEFAULT_FETCH_TIMEOUT_MS = 30_000;

/** Header safeFetch adds to every response: the URL the body actually came from, after redirects. */
export const FINAL_URL_HEADER = 'x-agw-final-url';

/* The final URL is also recorded here, keyed by the Response object, and
   finalUrlOf() reads this rather than the header. A server could send a
   header of the same name (it was copied straight through and read back
   as the real one, 2026-10-04 report); nothing a server sends can reach
   this map. */
const finalUrls = new WeakMap<Response, string>();

/** The URL a safeFetch response actually came from, after every redirect. Only safeFetch can set it. */
export function finalUrlOf(res: Response, fallback: string): string {
  return finalUrls.get(res) ?? fallback;
}

/** Response headers that only this client may set on what it hands back. */
const CLIENT_ONLY_RESPONSE_HEADERS = new Set([FINAL_URL_HEADER]);

/**
 * The synthetic Response safeFetch hands back: the server's headers minus the
 * transfer-level ones (the body is already decoded) and minus any header only
 * this client may set, plus the final URL, which is also recorded out of band.
 */
export function buildFetchedResponse(
  status: number,
  statusText: string,
  serverHeaders: Iterable<[string, string]>,
  body: ArrayBuffer | null,
  finalUrl: string,
): Response {
  const headers: Array<[string, string]> = [];
  for (const [k, v] of serverHeaders) {
    const name = k.toLowerCase();
    if (name === 'content-encoding' || name === 'content-length' || CLIENT_ONLY_RESPONSE_HEADERS.has(name)) continue;
    headers.push([k, v]);
  }
  headers.push([FINAL_URL_HEADER, finalUrl]);
  // A reason phrase with bytes above 0xFF (undici decodes it as UTF-8 with U+FFFD) is not a ByteString and threw (round 5).
  const out = new Response(body, { status, statusText: statusText.replace(/[^\x20-\x7e]/g, ''), headers });
  finalUrls.set(out, finalUrl);
  return out;
}

/** Read a body stream into memory, refusing past `limit` decoded bytes. */
async function readBounded(stream: unknown, limit: number): Promise<ArrayBuffer> {
  if (!stream) return new ArrayBuffer(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  // Node's ReadableStream is async-iterable; iterating (rather than a reader)
  // keeps this independent of the DOM vs undici stream typings.
  for await (const chunk of stream as AsyncIterable<Uint8Array>) {
    total += chunk.byteLength;
    if (total > limit) throw new Error(`Response body exceeds the ${limit} byte limit; refusing to buffer it.`);
    chunks.push(chunk);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out.buffer;
}

/** A caller's own check on a redirect target, run by safeFetch before the target is resolved or contacted; it refuses by throwing. */
export type RedirectCheck = (target: string, from: string) => void | Promise<void>;

/**
 * fetch() that validates the target, and every redirect hop, against
 * resolvePublicUrl, and connects only to the addresses that validation
 * returned. Redirects are followed manually because the automatic follower
 * would happily land on a private address after a public first hop, and
 * because each hop needs its own resolve-then-pin cycle.
 *
 * Headers are re-derived on every redirect (see headersForRedirect): a hop to
 * another origin carries no credential the caller attached for the first one.
 *
 * The body is buffered so the pinned connection can be torn down before the
 * response is handed back.
 *
 * 1.14.23: `onRedirect`, when given, is called with every redirect target
 * (as an absolute URL) and the URL that sent it there, before the target is
 * resolved or contacted. If it throws, the redirect is not followed and the
 * error is the caller's to catch: a caller with rules about which hosts it
 * may contact applies them to every hop this way, not only to the URL it
 * was given. Without it every hop is judged by resolvePublicUrl alone.
 */
export async function safeFetch(url: string, options: RequestInit = {}, maxHops = 3, onRedirect?: RedirectCheck): Promise<Response> {
  let current = url;
  // A caller that forgets a signal still gets a deadline; a silent server must not hold the process.
  let opts: RequestInit = options.signal ? options : { ...options, signal: AbortSignal.timeout(DEFAULT_FETCH_TIMEOUT_MS) };

  for (let hop = 0; hop <= maxHops; hop++) {
    const { addresses } = await resolvePublicUrl(current);

    // One agent per hop, carrying that hop's pinned addresses. The hostname is
    // untouched, so Host and TLS SNI/certificate validation still use the name.
    const agent = new Agent({
      connect: { lookup: createPinnedLookup(addresses) as unknown as LookupFunction },
      maxResponseSize: MAX_RESPONSE_BYTES, // wire bytes, before decoding; readBounded caps the decoded size
    });

    let status: number;
    let statusText: string;
    let headers: Array<[string, string]>;
    let body: ArrayBuffer | null;
    try {
      const res = await undiciFetch(current, {
        ...opts,
        redirect: 'manual',
        dispatcher: agent,
      } as Parameters<typeof undiciFetch>[1]);

      status = res.status;
      statusText = res.statusText;
      headers = [];
      for (const [k, v] of res.headers) headers.push([k, v]);
      body = NULL_BODY_STATUS.has(status) ? null : await readBounded(res.body, MAX_RESPONSE_BYTES);
    } finally {
      await agent.destroy();
    }

    const out = buildFetchedResponse(status, statusText, headers, body, current);
    const isRedirect = status >= 300 && status < 400 && out.headers.has('location');
    if (!isRedirect) return out;

    const next = new URL(out.headers.get('location') as string, current).toString();
    if (/^[a-z][a-z0-9+.-]*:\/\/[^\/?#]*@/i.test(next)) throw new Error(CREDENTIALS_IN_URL); // before the caller's own check sees the target
    if (onRedirect) await onRedirect(next, current);
    // A redirected request must not replay the body or method blindly, and it
    // must not replay the caller's credentials to a different origin at all.
    const method = (opts.method || 'GET').toUpperCase();
    const bodyDropped = status === 303
      || ((status === 301 || status === 302) && method !== 'GET')
      || (!sameOrigin(current, next) && method !== 'GET' && method !== 'HEAD');
    opts = { ...opts, headers: headersForRedirect(opts.headers, current, next, bodyDropped) };
    if (bodyDropped) {
      opts = { ...opts, method: 'GET', body: undefined };
    }
    current = next;
  }
  throw new Error('Too many redirects while contacting the x402 endpoint.');
}
