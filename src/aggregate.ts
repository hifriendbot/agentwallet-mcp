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

/** memo(address,bytes,bytes32,bytes): one call with a note attached, run for the account that sent it. Arc has it as its Memo contract (1.14.49). */
const MEMO = 'c3b2c4f8';
const MEMO_PARAMS = [{ type: 'address' }, { type: 'bytes' }, { type: 'bytes32' }, { type: 'bytes' }] as const;

/** Signed approvals of NFTs. Only the last names the owner and can take the grant away (its flag is the third word). */
export const NFT_PERMIT_SELECTORS: ReadonlySet<string> = new Set([
  '7ac2ff7b', // permit(address,uint256,uint256,uint8,bytes32,bytes32), as the Uniswap V3 position manager has it
  '745a41bc', // permit(address,uint256,uint256,bytes), ERC-4494 with the signature as bytes (1.14.50)
  '0f5730f1', // permit(address,uint256,uint256,uint256,bytes), the Uniswap V4 position manager (1.14.50)
  '3aea60f0', // permitForAll(address,address,bool,uint256,uint256,bytes), the same contract: a signed operator grant (1.14.50)
]);
/** Permits: the calls that grant the signer's allowance whoever sends them. */
export const SIGNED_GRANT_SELECTORS: ReadonlySet<string> = new Set([
  'd505accf', // EIP-2612 permit
  '9fd5a6cf', // EIP-2612 permit with the signature as bytes
  '8fcbaf0c', // DAI permit
  ...NFT_PERMIT_SELECTORS,
  '2b67b570', // Permit2 permit
  '2a2d80d1', // Permit2 permit (batch)
  '002a3e3a', // permitBatch, the batch by the name a forwarding contract gives it
]);

/**
 * Signed grants that make another account the manager of everything the signer
 * holds at the contract called (1.14.50). The signer, the manager and the flag
 * that grants or takes away are the first three words of each.
 */
export const MANAGER_GRANT_SELECTORS: ReadonlySet<string> = new Set([
  'bb24d994', // Compound III allowBySig(address,address,bool,uint256,uint256,uint8,bytes32,bytes32)
  '8069218f', // Morpho setAuthorizationWithSig((address,address,bool,uint256,uint256),(uint8,bytes32,bytes32))
]);

/**
 * Multicall3 at its usual address, which calls as itself. Another contract
 * with the same functions may name its caller to the contracts that trust it
 * (ERC-2771), and an approval made there would then be the wallet's.
 */
export const MULTICALL3 = '0xca11bde05977b3631167028862be2a173976ca11';
/**
 * May this aggregator call run its list as the account that sent it? Only
 * Multicall3 is known not to. Arc's Multicall3From has the same functions and
 * makes every call as the wallet (1.14.49).
 */
export const mayActForCaller = (to: string, data: string): boolean => isAggregate(data) && to.toLowerCase() !== MULTICALL3;

/** Arc's Multicall3From, at the same address on its mainnet and testnet. */
const MULTICALL3_FROM = '0x522faf9a91c41c443c66765030741e4aace147d0';
/** Is this a call known to run its list as the account that sent it: a memo call, one to Arc's Multicall3From, or one to a Batch precompile (1.14.49)? */
export const runsAsCaller = (to: string, data: string): boolean =>
  isBatchPrecompile(to, data) || (isAggregate(data) && (data.slice(2, 10).toLowerCase() === MEMO || to.toLowerCase() === MULTICALL3_FROM));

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

/**
 * A batch entry marked as a delegatecall (1.14.46). It runs the target's code
 * as the batch contract itself, so the entry does not say what is called or
 * who is paid, and reading it as an ordinary call reported the wrong one.
 */
export class DelegateEntryError extends Error {}

/**
 * Refuses a batch whose wrapped calls add up to more than the calldata that
 * carries them (1.14.46). Every entry of an ordinary encoding has bytes of its
 * own, so they never do. Entries that point at the same bytes multiply the
 * reading by their number at each level, and a batch of 12 kB held the server
 * for seconds.
 */
export function assertOwnBytes(calls: ReadonlyArray<{ data: string }>, carrier: string): void {
  let total = 0;
  for (const c of calls) total += c.data.length - 2;
  if (total > carrier.length) throw new Error('the wrapped calls share their bytes');
}

/**
 * The Batch precompile of the Moonbeam family and of other chains built on
 * the same framework, known by its functions at a precompile address. It runs
 * its list as the account that called it, so sent by the wallet every entry
 * is the wallet's own call: unlike an aggregator, it approves and transfers
 * for the wallet.
 */
const PRECOMPILE_ADDRESS = /^0x0{36}[0-9a-f]{4}$/;
const BATCH_PRECOMPILE_SELECTORS: ReadonlySet<string> = new Set(['79df4b9c', 'cf0491c7', '96e292b8']); // batchSome, batchSomeUntilFailure, batchAll, each (address[],uint256[],bytes[],uint64[])
export function isBatchPrecompile(to: string, data: string): boolean {
  return PRECOMPILE_ADDRESS.test(to.toLowerCase()) && /^0x[0-9a-fA-F]{8}/.test(data) && BATCH_PRECOMPILE_SELECTORS.has(data.slice(2, 10).toLowerCase());
}

/**
 * The calls a Batch precompile call runs, or null when the call is not one
 * (1.14.48). There is one call for each target; a value or calldata the lists
 * leave out is 0 or empty. Throws when it cannot be decoded.
 */
export function batchPrecompileCalls(to: string, data: string): AggregatedCall[] | null {
  if (!isBatchPrecompile(to, data)) return null;
  const [targets, values, datas] = decodeAbiParameters([{ type: 'address[]' }, { type: 'uint256[]' }, { type: 'bytes[]' }, { type: 'uint64[]' }], ('0x' + data.slice(10)) as `0x${string}`);
  const calls = targets.map((t, i) => ({ to: t as string, data: (datas[i] ?? '0x') as string, value: values[i] ?? 0n }));
  assertOwnBytes(calls, data);
  return calls;
}

/** Is this calldata an aggregator call, by its selector? */
export function isAggregate(data: string): boolean {
  const s = /^0x[0-9a-fA-F]{8}/.test(data) ? data.slice(2, 10).toLowerCase() : '';
  return s === MULTISEND || s === MEMO || Object.hasOwn(SHAPES, s);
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
    if (s === MEMO) {
      const [target, call] = decodeAbiParameters(MEMO_PARAMS, args);
      return [{ to: target, data: call, value: 0n }];
    }
    const shape = SHAPES[s];
    const list = (decodeAbiParameters(shape.params as never, args) as readonly unknown[])[shape.list] as ReadonlyArray<ReadonlyArray<unknown>>;
    const calls = list.map((c) => ({ to: String(c[0]), data: String(c[shape.data]), value: shape.value === undefined ? 0n : c[shape.value] as bigint }));
    assertOwnBytes(calls, data);
    return calls;
  } catch (e) {
    if (e instanceof DelegateEntryError) throw e;
    throw new Error(`the aggregate call (selector 0x${s}) could not be decoded into the calls it wraps, so what it grants or moves cannot be read; refused rather than passed unread. Nothing was signed.`);
  }
}

/** The entries of a multiSend, which are packed back to back with no padding. */
function unpack(hex: string): AggregatedCall[] {
  const out: AggregatedCall[] = [];
  const HEAD = 2 + 40 + 64 + 64;
  for (let i = 0; i < hex.length;) {
    if (hex.length - i < HEAD) throw new Error('truncated');
    if (hex.slice(i, i + 2) !== '00') throw new DelegateEntryError(`the multiSend call carries an entry that is not a plain call (operation ${Number('0x' + hex.slice(i, i + 2))}): a delegatecall runs its target's code as the batch contract, so what it calls and pays cannot be read; refused. Nothing was signed.`);
    const length = BigInt('0x' + hex.slice(i + 106, i + HEAD));
    if (length > BigInt((hex.length - i - HEAD) / 2)) throw new Error('truncated');
    const end = i + HEAD + Number(length) * 2;
    out.push({ to: '0x' + hex.slice(i + 2, i + 42), data: '0x' + hex.slice(i + HEAD, end), value: BigInt('0x' + hex.slice(i + 42, i + 106)) });
    i = end;
  }
  return out;
}
