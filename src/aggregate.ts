/**
 * Aggregator calls: one call that runs a list of others, each with a target
 * of its own (1.14.42). Multicall3 and its forerunners, and the Safe multiSend
 * library. This differs from multicall(bytes[]), which runs its list on the
 * called contract as the wallet: here the aggregator is the caller, so what it
 * wraps reaches the wallet's funds only through an allowance the wallet has
 * already granted, or through a permit or a signed transfer that carries the
 * wallet's signature.
 */
import { decodeAbiParameters } from 'viem';

export interface AggregatedCall { to: string; data: string; value: bigint }
/** The most wrapped calls that are read. Batches of reads and claims run well past the 64 of a multicall. */
export const AGGREGATE_MAX_CALLS = 512;

const CALLS = { type: 'tuple[]', components: [{ type: 'address' }, { type: 'bytes' }] } as const;
type Shape = { params: ReadonlyArray<Record<string, unknown>>; list: number; data: number; value?: number };
const SHAPES: Record<string, Shape> = {
  '252dba42': { params: [CALLS], list: 0, data: 1 },                      // aggregate((address,bytes)[])
  c3077fa9: { params: [CALLS], list: 0, data: 1 },                        // blockAndAggregate((address,bytes)[])
  bce38bd7: { params: [{ type: 'bool' }, CALLS], list: 1, data: 1 },      // tryAggregate(bool,(address,bytes)[])
  '399542e9': { params: [{ type: 'bool' }, CALLS], list: 1, data: 1 },    // tryBlockAndAggregate(bool,(address,bytes)[])
  '82ad56cb': { params: [{ type: 'tuple[]', components: [{ type: 'address' }, { type: 'bool' }, { type: 'bytes' }] }], list: 0, data: 2 },                      // aggregate3((address,bool,bytes)[])
  '174dea71': { params: [{ type: 'tuple[]', components: [{ type: 'address' }, { type: 'bool' }, { type: 'uint256' }, { type: 'bytes' }] }], list: 0, data: 3, value: 2 }, // aggregate3Value((address,bool,uint256,bytes)[])
};
/** multiSend(bytes): packed entries of uint8 operation, address to, uint256 value, uint256 length, data. */
const MULTISEND = '8d80ff0a';

/** Permits: the calls that grant the signer's allowance whoever sends them. */
export const SIGNED_GRANT_SELECTORS: ReadonlySet<string> = new Set([
  'd505accf', // EIP-2612 permit
  '9fd5a6cf', // EIP-2612 permit with the signature as bytes
  '8fcbaf0c', // DAI permit
  '7ac2ff7b', // the signed approval of one NFT
  '2b67b570', // Permit2 permit
  '2a2d80d1', // Permit2 permit (batch)
  '002a3e3a', // permitBatch, the batch by the name a forwarding contract gives it
]);

/**
 * Multicall3 at its usual address, which calls as itself. Another contract
 * with the same functions may name its caller to the contracts that trust it
 * (ERC-2771), and an approval made there would then be the wallet's.
 */
export const MULTICALL3 = '0xca11bde05977b3631167028862be2a173976ca11';

/** ERC-3009 transfers: from, to and value are the first three words of each. */
export const ERC3009_SELECTORS: ReadonlySet<string> = new Set([
  'e3ee160e', 'cf092995', // transferWithAuthorization, with the signature in parts and as bytes
  'ef55bec6', '88b7ab63', // receiveWithAuthorization, the same two
]);
/** Those the payee has to send: sent by the wallet itself they can only pay the wallet. */
export const ERC3009_RECEIVE_SELECTORS: ReadonlySet<string> = new Set(['ef55bec6', '88b7ab63']);
/** Signed transfers: they move the signer's tokens when somebody else sends them. */
export const SIGNED_TRANSFER_SELECTORS: ReadonlySet<string> = new Set([
  ...ERC3009_SELECTORS,
  '30f28b7a', 'edd9444b', // Permit2 permitTransferFrom, one and batch
  '137c29fe', 'fe8ec1a7', // Permit2 permitWitnessTransferFrom, one and batch
]);

/** Is this calldata an aggregator call, by its selector? */
export function isAggregate(data: string): boolean {
  const s = /^0x[0-9a-fA-F]{8}/.test(data) ? data.slice(2, 10).toLowerCase() : '';
  return s === MULTISEND || Object.hasOwn(SHAPES, s);
}

/**
 * The calls an aggregator call wraps, each with its target, or null when the
 * calldata is not one. Throws when it cannot be decoded: what it carries
 * cannot then be ruled out.
 */
export function aggregatedCalls(data: string): AggregatedCall[] | null {
  if (!isAggregate(data)) return null;
  const s = data.slice(2, 10).toLowerCase();
  const args = ('0x' + data.slice(10)) as `0x${string}`;
  try {
    if (s === MULTISEND) return unpack(String((decodeAbiParameters([{ type: 'bytes' }], args) as readonly unknown[])[0]).slice(2));
    const shape = SHAPES[s];
    const list = (decodeAbiParameters(shape.params as never, args) as readonly unknown[])[shape.list] as ReadonlyArray<ReadonlyArray<unknown>>;
    return list.map((c) => ({ to: String(c[0]), data: String(c[shape.data]), value: shape.value === undefined ? 0n : c[shape.value] as bigint }));
  } catch {
    throw new Error(`the aggregate call (selector 0x${s}) could not be decoded into the calls it wraps, so what it grants or moves cannot be read; refused rather than passed unread. Nothing was signed.`);
  }
}

/** The entries of a multiSend, which are packed back to back with no padding. */
function unpack(hex: string): AggregatedCall[] {
  const out: AggregatedCall[] = [];
  const HEAD = 2 + 40 + 64 + 64;
  for (let i = 0; i < hex.length;) {
    if (hex.length - i < HEAD) throw new Error('truncated');
    const length = BigInt('0x' + hex.slice(i + 106, i + HEAD));
    if (length > BigInt((hex.length - i - HEAD) / 2)) throw new Error('truncated');
    const end = i + HEAD + Number(length) * 2;
    out.push({ to: '0x' + hex.slice(i + 2, i + 42), data: '0x' + hex.slice(i + HEAD, end), value: BigInt('0x' + hex.slice(i + 42, i + 106)) });
    i = end;
  }
  return out;
}
