/**
 * x402 "upto" scheme on EVM: a Permit2 PermitWitnessTransferFrom that authorizes
 * a MAXIMUM, which the seller settles at or below actual usage through the
 * x402 upto proxy. Only the facilitator named in the witness can settle it.
 *
 * Needs a one-time ERC-20 approval of the token to the Permit2 contract from
 * the payer (costs gas once per token per chain); see permit2AllowanceCalldata
 * and permit2ApproveCalldata. Reference: coinbase/x402 mechanisms/evm/upto.
 */
import { randomBytes } from 'node:crypto';
import { lowerIfAllCaps, type X402Requirement } from './x402-eip3009.js';
import { maxAuthWindowSeconds } from './x402-payment.js';

export const PERMIT2_ADDRESS = '0x000000000022D473030F116dDEE9F6B43aC78BA3' as const;
/** Chains whose Permit2 is not at the canonical address (zkSync Era runs its own deployment). */
const PERMIT2_BY_CHAIN: Record<number, `0x${string}`> = { 324: '0x0000000000225e31D15943971F47aD3022F714Fa' };
export function permit2Address(chainId: number): `0x${string}` { return PERMIT2_BY_CHAIN[chainId] ?? PERMIT2_ADDRESS; }
export const X402_UPTO_PERMIT2_PROXY = '0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002' as const;

/** EIP-712 types. Referenced types must follow the primary type in alphabetical order (TokenPermissions, Witness). */
export const UPTO_PERMIT2_WITNESS_TYPES = {
  PermitWitnessTransferFrom: [
    { name: 'permitted', type: 'TokenPermissions' },
    { name: 'spender', type: 'address' },
    { name: 'nonce', type: 'uint256' },
    { name: 'deadline', type: 'uint256' },
    { name: 'witness', type: 'Witness' },
  ],
  TokenPermissions: [
    { name: 'token', type: 'address' },
    { name: 'amount', type: 'uint256' },
  ],
  Witness: [
    { name: 'to', type: 'address' },
    { name: 'facilitator', type: 'address' },
    { name: 'validAfter', type: 'uint256' },
  ],
} as const;

export interface UptoPermit2Authorization {
  from: `0x${string}`;
  permitted: { token: `0x${string}`; amount: string };
  spender: `0x${string}`;
  nonce: string;      // uint256 as decimal string
  deadline: string;   // unix seconds
  witness: { to: `0x${string}`; facilitator: `0x${string}`; validAfter: string };
}

/** Permit2 nonces are uint256; 32 random bytes as a decimal string. */
export function createPermit2Nonce(): string {
  return BigInt('0x' + randomBytes(32).toString('hex')).toString();
}

/** The facilitator as it is signed for: capitals throughout are lowered, as they are for payTo (1.14.42). The answer to the endpoint repeats it as it was offered. */
export function facilitatorAddressOf(req: X402Requirement): `0x${string}` | null {
  const f = req.extra?.facilitatorAddress;
  return typeof f === 'string' && /^0x[0-9a-fA-F]{40}$/.test(f) ? (lowerIfAllCaps(f) as `0x${string}`) : null;
}

/** True when this upto option carries everything the client needs to sign it. */
export function isUptoPayable(req: X402Requirement): boolean {
  return req.scheme === 'upto' && Boolean(facilitatorAddressOf(req)) && /^0x[0-9a-fA-F]{40}$/.test(String(req.asset || ''));
}

export function buildUptoAuthorization(
  from: string,
  req: X402Requirement,
  nowSeconds = Math.floor(Date.now() / 1000),
  nonce: string = createPermit2Nonce(),
): UptoPermit2Authorization {
  const facilitator = facilitatorAddressOf(req);
  if (!facilitator) throw new Error('x402 upto: the payment requirements carry no extra.facilitatorAddress, so the authorization cannot be bound to a facilitator.');
  const amount = String(req.amount ?? req.maxAmountRequired ?? '');
  if (!/^\d{1,78}$/.test(amount)) throw new Error(`x402 upto: invalid amount "${amount.slice(0, 80)}" (expected integer base units).`);
  if (!/^0x[0-9a-fA-F]{40}$/.test(req.payTo)) throw new Error(`x402 upto: payTo is not an EVM address: "${req.payTo}".`);
  const requested = Number.isFinite(req.maxTimeoutSeconds) && (req.maxTimeoutSeconds as number) > 0 ? Math.floor(req.maxTimeoutSeconds as number) : 300;
  const timeout = Math.max(Math.min(requested, maxAuthWindowSeconds()), Math.min(60, maxAuthWindowSeconds())); // see buildAuthorization
  return {
    from: from as `0x${string}`,
    permitted: { token: req.asset as `0x${string}`, amount },
    spender: X402_UPTO_PERMIT2_PROXY,
    nonce,
    deadline: String(nowSeconds + timeout),
    witness: { to: req.payTo as `0x${string}`, facilitator, validAfter: String(nowSeconds - 600) },
  };
}

export function uptoTypedData(chainId: number, auth: UptoPermit2Authorization) {
  return {
    domain: { name: 'Permit2', chainId, verifyingContract: permit2Address(chainId) },
    types: UPTO_PERMIT2_WITNESS_TYPES,
    primaryType: 'PermitWitnessTransferFrom' as const,
    message: {
      permitted: { token: auth.permitted.token, amount: BigInt(auth.permitted.amount) },
      spender: auth.spender,
      nonce: BigInt(auth.nonce),
      deadline: BigInt(auth.deadline),
      witness: { to: auth.witness.to, facilitator: auth.witness.facilitator, validAfter: BigInt(auth.witness.validAfter) },
    },
  };
}

/** The payload object that goes under `payload` in the x402 payment. */
export function uptoPayload(auth: UptoPermit2Authorization, signature: string): Record<string, unknown> {
  return { signature, permit2Authorization: auth };
}

function pad(addr: string): string { return addr.replace(/^0x/, '').toLowerCase().padStart(64, '0'); }

/** allowance(owner, Permit2) calldata. */
export function permit2AllowanceCalldata(owner: string, chainId = 8453): `0x${string}` {
  return ('0xdd62ed3e' + pad(owner) + pad(permit2Address(chainId))) as `0x${string}`;
}

/** approve(Permit2, amount) calldata; unlimited only when no amount is given. */
export function permit2ApproveCalldata(amountRaw?: string, chainId = 8453): `0x${string}` {
  if (amountRaw !== undefined && (!/^\d+$/.test(amountRaw) || BigInt(amountRaw) > (1n << 256n) - 1n)) throw new Error(`Permit2 approval amount "${amountRaw}" is not a uint256.`);
  const word = amountRaw === undefined ? 'f'.repeat(64) : BigInt(amountRaw).toString(16).padStart(64, '0');
  return ('0x095ea7b3' + pad(permit2Address(chainId)) + word) as `0x${string}`;
}

/** nonceBitmap(owner, word) calldata: the word of Permit2's record that holds this nonce. */
export function permit2NonceCalldata(owner: string, nonce: string): `0x${string}` {
  return ('0x4fe02b44' + pad(owner) + (BigInt(nonce) >> 8n).toString(16).padStart(64, '0')) as `0x${string}`;
}

/** Was the nonce used (settled or cancelled), by the word nonceBitmap answered? null when the answer is no such word. */
export function permit2NonceUsed(hex: string, nonce: string): boolean | null {
  return /^0x[0-9a-fA-F]{64}$/.test(hex) ? ((BigInt(hex) >> (BigInt(nonce) & 255n)) & 1n) === 1n : null;
}

export function decodeUint(hex: string): bigint {
  const h = (hex || '').replace(/^0x/, '');
  return h && /^[0-9a-fA-F]+$/.test(h) ? BigInt('0x' + h) : 0n;
}
