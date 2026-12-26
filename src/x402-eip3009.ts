/**
 * x402 "exact" scheme on EVM, done the way the spec says: an EIP-3009
 * TransferWithAuthorization signed off-chain and handed to the resource server
 * in the payment header. The facilitator settles it; the payer broadcasts
 * nothing and pays no gas.
 *
 * Before v1.11.0 pay_x402 broadcast a plain ERC-20 transfer() and put the tx
 * hash in the header. That only ever worked against AgentWallet's own paywalls
 * (which verify by receipt); every standard x402 server rejected it (issue #7).
 * The receipt-style flow is kept for those paywalls and detected by their
 * shape, see isLegacyAgentWalletAccept().
 *
 * Wire formats, both supported (issue #7 endpoint speaks v1, newer servers v2):
 *   v1: 402 body {x402Version:1, accepts:[{maxAmountRequired, asset, payTo, network:"base", ...}]}
 *       request header  X-PAYMENT: base64({x402Version:1, scheme, network, payload:{signature, authorization}})
 *       response header X-PAYMENT-RESPONSE
 *   v2: 402 header PAYMENT-REQUIRED: base64({x402Version:2, resource, accepts:[{amount, asset, payTo, network:"eip155:8453", ...}]})
 *       request header  PAYMENT-SIGNATURE: base64({x402Version:2, resource, accepted, payload:{signature, authorization}})
 *       response header PAYMENT-RESPONSE
 */
import { randomBytes } from 'node:crypto';
import { isUptoPayable } from './x402-permit2.js';
import { maxAuthWindowSeconds } from './x402-payment.js';

export const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

/** One entry of a 402 "accepts" array, v1 or v2 (and AgentWallet's own legacy shape). */
export interface X402Requirement {
  scheme: string;
  network: string;
  payTo: string;
  asset?: string;
  amount?: string;               // v2
  maxAmountRequired?: string;    // v1
  maxTimeoutSeconds?: number;
  resource?: string;
  description?: string;
  mimeType?: string;
  outputSchema?: Record<string, unknown>;
  requiredDecimals?: number;     // AgentWallet legacy
  extra?: { name?: string; version?: string; token?: string; [k: string]: unknown };
  [k: string]: unknown;
}

export interface X402PaymentRequired {
  x402Version: number;
  error?: string;
  resource?: { url: string; description?: string; mimeType?: string };
  accepts: X402Requirement[];
  extensions?: Record<string, unknown>;
}

export interface Eip3009Authorization {
  from: `0x${string}`;
  to: `0x${string}`;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: `0x${string}`;
}

export interface X402Settlement {
  success?: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  amount?: string;
  errorReason?: string;
  errorMessage?: string;
  [k: string]: unknown;
}

/**
 * AgentWallet's own paywalls (hifriendbot.com /x402/access/{id}) predate the
 * spec's field names: no `asset`, token under `extra.token`, `requiredDecimals`
 * present, and they verify a broadcast transfer by receipt. Anything with an
 * `asset` is treated as standard x402.
 */
export function isLegacyAgentWalletAccept(a: X402Requirement): boolean {
  if (a.asset) return false;
  return Boolean(a.extra?.token) || typeof a.requiredDecimals === 'number';
}

/** Required amount in base units, whichever spelling the server used. */
export function requiredAmount(a: X402Requirement): string {
  const v = a.amount ?? a.maxAmountRequired ?? '';
  return String(v);
}

export function createNonce(): `0x${string}` {
  return ('0x' + randomBytes(32).toString('hex')) as `0x${string}`;
}

const DEFAULT_TIMEOUT_SECONDS = 300;

/** Authorization window mirrors the reference client: valid from 10 minutes ago until maxTimeoutSeconds from now. */
/** Shortest validity window signed, whatever the server asks for. */
export const MIN_WINDOW_SECONDS = 60;

export function buildAuthorization(
  from: string,
  req: X402Requirement,
  nowSeconds = Math.floor(Date.now() / 1000),
  nonce: `0x${string}` = createNonce(),
): Eip3009Authorization {
  const value = requiredAmount(req);
  if (!/^\d{1,78}$/.test(value)) throw new Error(`x402: invalid required amount "${value.slice(0, 80)}" (expected integer base units).`);
  if (!/^0x[0-9a-fA-F]{40}$/.test(req.payTo)) throw new Error(`x402: payTo is not an EVM address: "${req.payTo}".`);
  // The server's window is honoured up to maxAuthWindowSeconds (default one
  // hour): an authorization is a signed claim on funds, and a hostile server
  // asking for years would otherwise hold one until the wallet is refilled.
  const requested = Number.isFinite(req.maxTimeoutSeconds) && (req.maxTimeoutSeconds as number) > 0
    ? Math.floor(req.maxTimeoutSeconds as number) : DEFAULT_TIMEOUT_SECONDS;
  // Floor as well as cap: a server asking for a 2-second window would make
  // every retry sign a fresh nonce it can also settle (2026-10-04 audit).
  const timeout = Math.max(Math.min(requested, maxAuthWindowSeconds()), Math.min(MIN_WINDOW_SECONDS, maxAuthWindowSeconds()));
  return {
    from: from as `0x${string}`,
    to: req.payTo as `0x${string}`,
    value,
    validAfter: String(nowSeconds - 600),
    validBefore: String(nowSeconds + timeout),
    nonce,
  };
}

/** EIP-712 typed data for the authorization. `name`/`version` are the token's own domain values. */
export function typedDataFor(chainId: number, asset: string, name: string, version: string, auth: Eip3009Authorization) {
  return {
    domain: { name, version, chainId, verifyingContract: asset as `0x${string}` },
    types: TRANSFER_WITH_AUTHORIZATION_TYPES,
    primaryType: 'TransferWithAuthorization' as const,
    message: {
      from: auth.from,
      to: auth.to,
      value: BigInt(auth.value),
      validAfter: BigInt(auth.validAfter),
      validBefore: BigInt(auth.validBefore),
      nonce: auth.nonce,
    },
  };
}

/**
 * Token EIP-712 domains we know without asking the chain. USDC's domain name
 * differs by deployment ("USD Coin" on most mainnets, "USDC" on Base Sepolia),
 * which is exactly the kind of thing that silently produces an unrecoverable
 * signature, so only well-known deployments are listed; anything else is read
 * from the contract's name()/version().
 */
export const KNOWN_TOKEN_DOMAINS: Record<string, { name: string; version: string }> = {
  '8453:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913': { name: 'USD Coin', version: '2' },   // USDC Base
  '84532:0x036cbd53842c5426634e7929541ec2318f3dcf7e': { name: 'USDC', version: '2' },      // USDC Base Sepolia
  '1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48': { name: 'USD Coin', version: '2' },      // USDC Ethereum
  '137:0x3c499c542cef5e3811e1192ce70d8cc03d5c3359': { name: 'USD Coin', version: '2' },    // USDC Polygon (native)
  '42161:0xaf88d065e77c8cc2239327c5edb3a432268e5831': { name: 'USD Coin', version: '2' },  // USDC Arbitrum
  '10:0x0b2c639c533813f4aa9d7837caf62653d097ff85': { name: 'USD Coin', version: '2' },     // USDC Optimism
  '43114:0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e': { name: 'USD Coin', version: '2' },  // USDC Avalanche
};

export function knownTokenDomain(chainId: number, asset: string): { name: string; version: string } | null {
  return KNOWN_TOKEN_DOMAINS[`${chainId}:${asset.toLowerCase()}`] ?? null;
}

/** Decode a single ABI-encoded string return value (name()/version()). */
export function decodeAbiString(hex: string): string {
  const h = (hex || '').replace(/^0x/, '');
  if (h.length < 128) return '';
  const len = parseInt(h.slice(64, 128), 16);
  if (!Number.isFinite(len) || len <= 0 || len > 256) return '';
  const bytes = Buffer.from(h.slice(128, 128 + len * 2), 'hex');
  // The domain separator is keccak of the raw bytes: a name that is not valid
  // UTF-8 cannot be reproduced from a string, so it is refused, never guessed.
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return ''; }
}

/** Build the payment payload the resource server expects for this x402 version. */
export function buildPaymentPayload(
  x402Version: number,
  req: X402Requirement,
  auth: Eip3009Authorization,
  signature: string,
  resource?: X402PaymentRequired['resource'],
  extensions?: Record<string, unknown>,
): Record<string, unknown> {
  return buildPaymentPayloadRaw(x402Version, req, { signature, authorization: auth }, resource, extensions);
}

/** Same envelope for any scheme payload (EIP-3009 authorization, Permit2 authorization, tx hash). */
export function buildPaymentPayloadRaw(
  x402Version: number,
  req: X402Requirement,
  payload: Record<string, unknown>,
  resource?: X402PaymentRequired['resource'],
  extensions?: Record<string, unknown>,
): Record<string, unknown> {
  if (x402Version >= 2) {
    const out: Record<string, unknown> = { x402Version, accepted: req, payload };
    if (resource) out.resource = resource;
    const ext = withPaymentIdentifier(extensions);
    if (ext) out.extensions = ext;
    return out;
  }
  return { x402Version: 1, scheme: req.scheme, network: req.network, payload };
}

/** 16-128 chars of [A-Za-z0-9_-], the shape the payment-identifier extension accepts. */
export function generatePaymentId(): string {
  return 'agw_' + randomBytes(16).toString('hex');
}

/**
 * x402 v2 "payment-identifier" extension: the server may ask for a client-chosen
 * id so it can de-duplicate retries. The 402's extensions are echoed back with
 * info.id filled in. The id is the client's to choose, so one the server put
 * there is replaced (1.14.42; it was echoed). Other extensions pass through
 * untouched.
 */
export function withPaymentIdentifier(extensions?: Record<string, unknown>, id?: string): Record<string, unknown> | null {
  if (!extensions || typeof extensions !== 'object') return null;
  const out: Record<string, unknown> = { ...extensions };
  const pid = out['payment-identifier'] as { info?: { required?: boolean; id?: string } } | undefined;
  if (pid && typeof pid === 'object' && pid.info && typeof pid.info === 'object') {
    out['payment-identifier'] = { ...pid, info: { ...pid.info, id: id || generatePaymentId() } };
  }
  return out;
}

/** Hard ceiling on the encoded payment header; pay_x402 refuses before signing well below it. */
export const MAX_PAYMENT_HEADER_BYTES = 64 * 1024;

export function paymentHeaderFor(x402Version: number, payload: Record<string, unknown>): { name: string; value: string } {
  const value = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
  if (value.length > MAX_PAYMENT_HEADER_BYTES) {
    throw new Error(`x402: the payment header would be ${value.length} bytes; the server's requirement is too large to echo and the payment cannot be delivered.`);
  }
  return { name: x402Version >= 2 ? 'PAYMENT-SIGNATURE' : 'X-PAYMENT', value };
}

function decodeBase64Json(v: string | null | undefined): Record<string, unknown> | null {
  if (!v) return null;
  try {
    const parsed = JSON.parse(Buffer.from(v.trim(), 'base64').toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : null;
  } catch { return null; }
}

/** v2 servers put the requirements in PAYMENT-REQUIRED; v1 servers put them in the JSON body. */
export function parsePaymentRequired(
  getHeader: (name: string) => string | null | undefined,
  body: unknown,
): X402PaymentRequired | null {
  const fromHeader = decodeBase64Json(getHeader('PAYMENT-REQUIRED') ?? getHeader('payment-required'));
  if (fromHeader && Array.isArray(fromHeader.accepts)) return sanitizeRequired(fromHeader as unknown as X402PaymentRequired);
  if (body && typeof body === 'object' && Array.isArray((body as X402PaymentRequired).accepts)) {
    return sanitizeRequired(body as X402PaymentRequired);
  }
  return null;
}

/* Only entries shaped like requirements survive: plain objects whose scheme,
   network and payTo are strings. A null entry, or an array where an address
   should be, used to reach the pickers and surface a raw TypeError or a
   coerced value (2026-10-04 round 2). Numeric amounts are kept as strings. */
const MAX_ACCEPTS = 64;
/** An all-uppercase hex address is not an EIP-55 checksum and viem refuses it at signing; lowercase has no checksum to fail (round 3). Mixed case is kept: it IS a checksum. */
export function lowerIfAllCaps<T>(v: T): T {
  return (typeof v === 'string' && /^0x[0-9A-F]{40}$/.test(v) && /[A-F]/.test(v)) ? (v.toLowerCase() as unknown as T) : v;
} // a bound on the picker's work, well above anything a real server lists
export function sanitizeRequired(req: X402PaymentRequired): X402PaymentRequired {
  const str = (v: unknown) => (typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : undefined);
  const accepts: X402Requirement[] = [];
  for (const a of (req.accepts as unknown[]).slice(0, MAX_ACCEPTS)) {
    if (!a || typeof a !== 'object' || Array.isArray(a)) continue;
    const o = a as Record<string, unknown>;
    const scheme = str(o.scheme), network = str(o.network), payTo = lowerIfAllCaps(str(o.payTo));
    if (scheme === undefined || network === undefined || payTo === undefined) continue;
    // Entries that can never be paid are dropped here, so their junk never reaches an error message (round 6).
    if (!/^0x[0-9a-fA-F]{40}$/.test(payTo) && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(payTo)) continue;
    if (typeof o.asset === 'string' && o.asset !== '' && !/^0x[0-9a-fA-F]{40}$/.test(o.asset) && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(o.asset)) continue;
    // Both spellings are bounded, each on its own. Until 1.14.24 only the
    // first one present was, while requiredAmount reads `amount` first, so
    // an entry with a valid maxAmountRequired could carry an `amount` of any
    // length into the cap check and the signer.
    const amountFields = [str(o.maxAmountRequired), str(o.amount)];
    if (amountFields.some(v => v !== undefined && !/^\d{1,78}$/.test(v))) continue;
    const extraIn = (o.extra && typeof o.extra === 'object' && !Array.isArray(o.extra)) ? o.extra as Record<string, unknown> : undefined;
    const extra: Record<string, unknown> | undefined = extraIn ? { ...extraIn } : undefined;
    if (extra) for (const k of ['token', 'name', 'version', 'facilitatorAddress', 'spender', 'permit2']) { if (k in extra && typeof extra[k] !== 'string') delete extra[k]; }
    if (extra && typeof extra.token === 'string') extra.token = lowerIfAllCaps(extra.token);
    const out: Record<string, unknown> = { ...o, scheme, network, payTo };
    for (const k of ['amount', 'maxAmountRequired', 'asset', 'description', 'resource', 'mimeType']) {
      const v = str(o[k]); if (v === undefined) delete out[k]; else out[k] = v;
    }
    if (typeof out.asset === 'string') out.asset = lowerIfAllCaps(out.asset);
    if (extra) out.extra = extra; else delete out.extra;
    accepts.push(out as unknown as X402Requirement);
  }
  return { ...req, accepts };
}

/**
 * What the paid retry proved. The server's own claim never makes a refused request "paid".
 *
 * 1.14.23: an answer that came from another origin proves nothing either
 * way, so it is "unknown" with payment_made null, the shape a paid request
 * that failed in transport already has. The first hop of the paid request
 * always goes to the addressed origin with the payment header, so that
 * origin holds the authorization and can settle it until it expires. This
 * case used to be labelled "not_delivered" with payment_made false, which
 * said the opposite. No path produces "not_delivered" any more; ledgers
 * written before 1.14.23 may still carry it.
 *
 * 1.14.32: `handedOver` says a signed authorization was sent with the
 * request, or a transfer was broadcast before it. The endpoint holds that
 * authorization and can settle it until it expires, and a broadcast transfer
 * does not come back, so its refusal (a 402, a 5xx, success:false) is its
 * word and no proof that nothing was paid: payment_made is null there, where
 * it used to be false. The outcome keeps the endpoint's answer.
 */
export function settlementVerdict(status: number, settlement: { success?: unknown } | null, crossOrigin: boolean, handedOver = false): { payment_made: boolean | null; outcome: 'paid' | 'refused' | 'server_reports_failure' | 'unknown' } {
  if (crossOrigin) return { payment_made: null, outcome: 'unknown' };
  if (status < 200 || status >= 300) return { payment_made: handedOver ? null : false, outcome: 'refused' };
  if (settlement && settlement.success === false) return { payment_made: handedOver ? null : false, outcome: 'server_reports_failure' };
  return { payment_made: true, outcome: 'paid' };
}

/** The tx-hash receipt flow is for AgentWallet's own paywalls: the API host, or origins the operator lists. */
export function legacyReceiptAllowed(finalUrl: string, apiBase: string, extraOrigins: string | undefined): boolean {
  try {
    const origin = new URL(finalUrl).origin;
    if (origin === new URL(apiBase).origin) return true;
    return (extraOrigins || '').split(',').map(s => s.trim()).filter(Boolean).some(o => { try { return new URL(o).origin === origin; } catch { return false; } });
  } catch { return false; }
}

export function parseSettlement(getHeader: (name: string) => string | null | undefined): X402Settlement | null {
  return (decodeBase64Json(getHeader('PAYMENT-RESPONSE') ?? getHeader('payment-response'))
    ?? decodeBase64Json(getHeader('X-PAYMENT-RESPONSE') ?? getHeader('x-payment-response'))) as X402Settlement | null;
}

/**
 * Choose which accepts[] entry to pay. `exact` (EIP-3009, gasless for the
 * payer) is preferred. `upto` is accepted when it carries the facilitator
 * address the Permit2 witness must be bound to; an upto option without it is
 * refused rather than approximated with an upfront transfer (issue #6).
 * Returns the reason when nothing is payable.
 */
export function pickOption(
  accepts: X402Requirement[],
  resolveChainId: (network: string) => number | null,
  preferChain?: number,
): { option: X402Requirement | null; chainId: number | null; reason?: string } {
  const onChain = accepts.filter(a => resolveChainId(a.network) !== null);
  const exact = onChain.filter(a => a.scheme === 'exact');
  const upto = onChain.filter(a => isUptoPayable(a));
  const payable = [...exact, ...upto];
  if (payable.length === 0) {
    const schemes = Array.from(new Set(accepts.map(a => String(a.scheme).slice(0, 40)))).slice(0, 10).join(', ') || 'none';
    if (onChain.length === 0 && accepts.length > 0) {
      const nets = Array.from(new Set(accepts.map(a => String(a.network).slice(0, 40)))).slice(0, 10).join(', ');
      return { option: null, chainId: null, reason: `No payable option: the offered network(s) ${nets} are not ones this client knows (pass a CAIP-2 id like eip155:8453 or a chain id).` };
    }
    const reason = onChain.some(a => a.scheme === 'upto')
      ? 'This endpoint offers the x402 "upto" scheme without an extra.facilitatorAddress (or without an asset), so the ' +
        'Permit2 authorization cannot be bound to a facilitator. AgentWallet will not approximate it with an upfront transfer. ' +
        'Ask the endpoint operator to publish facilitatorAddress, or an "exact" option.'
      : `No payable option: schemes offered were ${schemes}.`;
    return { option: null, chainId: null, reason };
  }
  let option = payable[0];
  if (preferChain) option = payable.find(a => resolveChainId(a.network) === preferChain) ?? option;
  return { option, chainId: resolveChainId(option.network) };
}

// ─── Payer account shape (EIP-7702) ──────────────────────────────

/**
 * An EIP-7702 delegated EOA has code 0xef0100 || delegate (23 bytes). A facilitator that
 * checks account code before recovering the signer treats such a payer as a contract
 * wallet and calls ERC-1271 isValidSignature on it; a delegate that does not implement
 * it answers with empty data, and the payment is declined with a signature-shaped error
 * that has nothing to do with the signature (issue #9: a well-known test key that
 * sweeper bots had delegated on Base mainnet).
 */
export function parseEip7702Delegation(code: string | null | undefined): string | null {
  const m = /^0xef0100([0-9a-f]{40})$/.exec(String(code || '').toLowerCase());
  return m ? `0x${m[1]}` : null;
}

export const ERC1271_MAGIC = '0x1626ba7e';

/** Calldata for isValidSignature(bytes32, bytes) with a placeholder hash and a 65-byte placeholder signature. */
export function erc1271ProbeCalldata(): `0x${string}` {
  const hash = '11'.repeat(32);
  const offset = (64).toString(16).padStart(64, '0');
  const length = (65).toString(16).padStart(64, '0');
  const sig = 'aa'.repeat(65).padEnd(192, '0');
  return `${ERC1271_MAGIC}${hash}${offset}${length}${sig}` as `0x${string}`;
}

export type Erc1271Support = 'yes' | 'no' | 'unknown';

/**
 * Classify an isValidSignature probe. Empty return data means the account has no such
 * function (the failure shape from issue #9); a 4-byte word means the interface exists,
 * whatever it thought of the placeholder signature; a revert or transport failure is unknown.
 */
export function classifyErc1271Probe(result: string | null | undefined, failed = false): Erc1271Support {
  if (failed) return 'unknown';
  const r = String(result || '').toLowerCase();
  if (r === '' || r === '0x') return 'no';
  if (/^0x[0-9a-f]{8}0{56}$/.test(r)) return 'yes';
  return 'unknown';
}
