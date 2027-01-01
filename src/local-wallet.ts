/**
 * Local (non-custodial) signing mode.
 *
 * When AGENTWALLET_PRIVATE_KEY or AGENTWALLET_KEYFILE is set, every signing
 * operation happens in this process with a key that never leaves the machine.
 * The AgentWallet API is not called, not consulted, and not trusted for any
 * funds-moving step. Transactions are broadcast straight to an RPC endpoint.
 *
 * This is the mode that makes the custody claim verifiable: an operator can
 * read this file, run the server offline against their own RPC, and confirm the
 * key is never transmitted. Nothing here writes the key to disk, logs it, or
 * puts it in an error message.
 *
 * EVM only for now. Solana local signing is not implemented; those calls stay
 * on the custodial path and say so explicitly rather than silently downgrading.
 */

import { readFileSync, statSync } from 'node:fs';
import {
  createPublicClient,
  createWalletClient,
  http,
  encodeFunctionData,
  decodeAbiParameters,
  parseAbi,
  formatUnits,
  BaseError,
  ContractFunctionZeroDataError,
  ContractFunctionRevertedError,
  ExecutionRevertedError,
  AbiDecodingDataSizeTooSmallError,
  AbiDecodingDataSizeInvalidError,
  keccak256,
  serializeTransaction,
  type PublicClient,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { nonceManager } from 'viem/nonce';
import { lookupTrustedDecimals, maxAuthWindowSeconds } from './x402-payment.js';
import { wrappedNativeAddress, nativeCoinToken, NATIVE_COIN_TOKENS } from './wrapped-native.js';
import { assertOwnBytes, isAggregate, aggregatedCalls, batchPrecompileCalls, isBatchPrecompile, AGGREGATE_MAX_CALLS, ERC3009_SELECTORS, ERC3009_RECEIVE_SELECTORS, NFT_PERMIT_SELECTORS, MULTICALL3, mayActForCaller, MANAGER_GRANT_SELECTORS, SIGNED_GRANT_SELECTORS, SIGNED_TRANSFER_SELECTORS } from './aggregate.js';
import { scrubRpcSecrets } from './rpc-secrets.js';
import { typedDataFor, type Eip3009Authorization } from './x402-eip3009.js';
import { uptoTypedData, type UptoPermit2Authorization } from './x402-permit2.js';
import { openKeyfile, secretFileError } from './keyfile.js';
import { markMaybeLive } from './maybe-live.js';
import { printableLabel, printableLine } from './text.js';
import { assertToolCallLive } from './cancel.js';

/* ── Key loading ─────────────────────────────────────────────────── */

/**
 * Read the key once at startup. Kept module-private: nothing exports the key
 * itself, only an account object that can sign.
 */
let cachedAccount: ReturnType<typeof privateKeyToAccount> | null = null;
let keyLoadError: string | null = null;

function loadKeyMaterial(): string | null {
  const inline = (process.env.AGENTWALLET_PRIVATE_KEY || '').trim();
  if (inline) return inline;

  const file = (process.env.AGENTWALLET_KEYFILE || '').trim();
  if (file) {
    try {
      if (process.platform !== 'win32') {
        const mode = statSync(file).mode & 0o777;
        if (mode & 0o077) console.error(`AgentWallet MCP: warning, AGENTWALLET_KEYFILE ${file} is readable by other users (mode ${mode.toString(8)}); chmod 600 it.`);
      }
      // An encrypted keyfile (see keyfile.ts) is opened with the configured passphrase; a plain one is used as is.
      const key = openKeyfile(readFileSync(file, 'utf8').trim()).trim();
      if (!key) throw new Error('the file is empty.'); // it read "not configured" until 1.14.50
      return key;
    } catch (e) {
      keyLoadError = secretFileError('AGENTWALLET_KEYFILE', file, e, ', and a key belongs in AGENTWALLET_PRIVATE_KEY');
      return null;
    }
  }
  return null;
}

const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
function normalizeKey(raw: string): Hex {
  const hex = raw.startsWith('0x') ? raw.slice(2) : raw;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(
      'Invalid private key. Expected 64 hex characters, with or without a 0x prefix. ' +
      'The value itself is never logged.'
    );
  }
  // Checked here with a fixed message: the curve library's own range error
  // prints the offending value in decimal (2026-10-04 audit).
  const n = BigInt('0x' + hex);
  if (n === 0n || n >= SECP256K1_N) {
    throw new Error('Invalid private key: the value is outside the secp256k1 range. The value itself is never logged.');
  }
  return `0x${hex}` as Hex;
}

/** True when the server is running non-custodially. */
export function isLocalMode(): boolean {
  return Boolean(
    (process.env.AGENTWALLET_PRIVATE_KEY || '').trim() ||
    (process.env.AGENTWALLET_KEYFILE || '').trim()
  );
}

export function getLocalAccount() {
  if (cachedAccount) return cachedAccount;
  if (keyLoadError) throw new Error(keyLoadError);

  const raw = loadKeyMaterial();
  if (keyLoadError) throw new Error(keyLoadError); // the keyfile's own reason, before the generic line
  if (!raw) throw new Error('Local signing mode is not configured.');

  // The nonce manager hands parallel sends consecutive nonces; without it every
  // concurrent send read the same pending nonce and all but one failed (round 3).
  cachedAccount = privateKeyToAccount(normalizeKey(raw), { nonceManager });
  return cachedAccount;
}

/** The address the local key controls. Safe to log. */
export function getLocalAddress(): Address {
  return getLocalAccount().address;
}

/* ── Chains and RPC ──────────────────────────────────────────────── */

/**
 * Public RPC endpoints used only when the operator has not supplied their own.
 * Anyone serious about privacy should set AGENTWALLET_RPC_<chainId>, because
 * a public RPC sees every address you query.
 */
const DEFAULT_RPC: Record<number, string> = {
  1: 'https://eth.llamarpc.com',
  10: 'https://mainnet.optimism.io',
  56: 'https://bsc-dataseed.binance.org',
  137: 'https://polygon-rpc.com',
  8453: 'https://mainnet.base.org',
  42161: 'https://arb1.arbitrum.io/rpc',
  43114: 'https://api.avax.network/ext/bc/C/rpc',
  7777777: 'https://rpc.zora.energy',
  369: 'https://rpc.pulsechain.com',
};

export function resolveRpcUrl(chainId: number): string {
  const perChain = (process.env[`AGENTWALLET_RPC_${chainId}`] || '').trim();
  if (perChain) return assertRpcScheme(perChain, `AGENTWALLET_RPC_${chainId}`);
  const generic = (process.env.AGENTWALLET_RPC_URL || '').trim();
  if (generic) return assertRpcScheme(generic, 'AGENTWALLET_RPC_URL');
  // An operator who named a node for any chain wants control of all of them:
  // a chain they did not name must not fall through to a public endpoint
  // (a devnet default answered a real simulation in round 5).
  if (Object.keys(process.env).some(k => /^AGENTWALLET_RPC_\d+$/.test(k) && (process.env[k] || '').trim())) {
    throw new Error(`No RPC endpoint for chain ${chainId}: AGENTWALLET_RPC_<chainId> is set for other chains, so the public default is not used. Set AGENTWALLET_RPC_${chainId} or AGENTWALLET_RPC_URL.`);
  }
  const fallback = DEFAULT_RPC[chainId];
  if (fallback) return fallback;
  throw new Error(
    `No RPC endpoint for chain ${chainId} in local mode. ` +
    `Set AGENTWALLET_RPC_${chainId} to an endpoint you trust.`
  );
}

/** An RPC over plain http to anything but loopback is the hostile-node model in full; refused like the API URL is. */
function assertRpcScheme(url: string, name: string): string {
  let u: URL;
  // The value is not printed: an RPC URL carries the provider key, and this
  // error is a tool result (1.14.27; a value with its scheme forgotten was
  // quoted whole).
  try { u = new URL(url); } catch { throw new Error(`${name} is not a URL. Set it to a full URL that starts with https:// (the value is not shown because it may hold a provider key).`); }
  const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    throw new Error(`${name} must be https (got ${u.protocol}//${u.host}); plain http is allowed only for localhost.`);
  }
  return url;
}

/**
 * Chain ids each RPC URL has been seen to serve, so an operator pointing
 * AGENTWALLET_RPC_URL at one node for every chain, or mistyping a per-chain
 * URL, cannot have cap pricing (decimals, token-or-router) answered by a
 * different chain than the one the transaction or authorization is bound to.
 */
const verifiedRpcChains = new Map<string, number>();

export async function assertRpcServesChain(chainId: number): Promise<void> {
  const url = resolveRpcUrl(chainId);
  const seen = verifiedRpcChains.get(url);
  if (seen === chainId) return;
  if (seen !== undefined) throw new Error(`RPC for chain ${chainId} (${new URL(url).origin}) serves chain ${seen}. Set AGENTWALLET_RPC_${chainId} to a node on chain ${chainId}.`);
  const actual = await createPublicClient({ transport: http(url) }).getChainId();
  if (actual !== chainId) throw new Error(`RPC for chain ${chainId} (${new URL(url).origin}) answers eth_chainId = ${actual}. Refusing to sign for chain ${chainId} against it; set AGENTWALLET_RPC_${chainId}.`);
  verifiedRpcChains.set(url, actual);
}

/** Has this chain's RPC URL already been seen to serve this chain? Nothing is asked of the node. */
function rpcChainVerified(chainId: number): boolean {
  try { return verifiedRpcChains.get(resolveRpcUrl(chainId)) === chainId; } catch { return false; }
}

function clients(chainId: number) {
  const url = resolveRpcUrl(chainId);
  const transport = http(url);
  // The chain object is deliberately minimal: viem only needs the id for
  // signing, and not pinning a chain definition keeps any EVM network usable.
  const chain = { id: chainId, name: `chain-${chainId}`, nativeCurrency: { name: 'Native', symbol: 'NATIVE', decimals: 18 }, rpcUrls: { default: { http: [url] } } } as const;
  return {
    pub: createPublicClient({ chain, transport }),
    wallet: createWalletClient({ account: getLocalAccount(), chain, transport }),
  };
}

/* ── Spend guards ────────────────────────────────────────────────── */

/** The on/off settings: each is "0" or "1", and index.ts stops the server at startup on any other value (1.14.33). */
export const SWITCH_ENV = ['AGENTWALLET_APPROVALS', 'AGENTWALLET_TOKEN_RISK', 'AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', 'AGENTWALLET_ALLOW_UNLIMITED_APPROVAL', 'AGENTWALLET_PERMIT2_AUTO_APPROVE'] as const;

/**
 * Read an on/off setting. Every read used to be its own string comparison
 * with no check at startup, so "false" left a guard the operator meant to
 * turn off running, and "true" left one they meant to turn on off, without a
 * word (until 1.14.33). Space around the value is ignored and blank is the
 * default. A value that is neither "0" nor "1" stops the server at startup;
 * read here without that check, it leaves the setting at its default.
 */
export function envSwitch(name: (typeof SWITCH_ENV)[number], onByDefault: boolean): boolean {
  const v = (process.env[name] ?? '').trim();
  return onByDefault ? v !== '0' : v === '1';
}

/**
 * Calldata sent to the wallet's own address. An account with no code ignores
 * it. An account with an EIP-7702 delegation runs the delegate's code as the
 * wallet itself, so one call with a value of 0 moved the wallet's own tokens
 * and coin, granted allowances and operator rights, and passed both caps:
 * the native cap read the outer value, and the token cap found a target that
 * declines decimals() and took it for a router that "can only pull what an
 * approval allows" (until 1.14.33). No approval stands behind such a call
 * and nothing here can read what it wraps, so it is refused: with either
 * cap set, under a spend policy, and wherever an unlimited approval is
 * refused. An operator with no cap and no policy who has allowed unlimited
 * approvals has no guard left for it to pass, and it goes out as before.
 *
 * The same call wrapped in a batch is refused on the same terms since
 * 1.14.46. There the batch contract is the caller, so a delegate that asks
 * for the wallet itself turns it away; one that trusts the transaction's
 * origin would not, and no batch has a reason to call the wallet.
 */
export function selfCallRefusal(to: string, data?: string): string | null {
  if (!data || data === '0x' || !selfCallGuarded()) return null;
  const own = getLocalAddress();
  let wrapped = false;
  if (String(to).toLowerCase() !== own.toLowerCase()) {
    try { wrapped = wrapsCallTo(to, data, own); } catch (e) {
      const why = (e as Error).message;
      return why.startsWith('Blocked by local guard') ? why : `Blocked by local guard: ${why}`;
    }
    if (!wrapped) return null;
  }
  return `Blocked by local guard: calldata sent to the wallet's own address (${own})${wrapped ? `, wrapped in a batch sent to ${to},` : ''} is refused. An account with no code ignores it, and an account with an EIP-7702 delegation ` +
    `runs the delegate's code as the wallet itself, moving the wallet's own balances in calls that no cap, spend policy or approval rule here can read. ` +
    `Send to the token or the recipient directly. Nothing was signed.`;
}

/** Is any guard set that a call to the wallet's own address would pass? */
function selfCallGuarded(): boolean {
  const capSet = (process.env.AGENTWALLET_MAX_TX_NATIVE || '').trim() !== '' || (process.env.AGENTWALLET_MAX_TX_TOKEN || '').trim() !== '';
  const policySet = (process.env.AGENTWALLET_POLICY || '').trim() !== '';
  return capSet || policySet || !envSwitch('AGENTWALLET_ALLOW_UNLIMITED_APPROVAL', false);
}

/**
 * Does a batch carry calldata for `account`, at whatever depth? False for a
 * call that wraps nothing. Throws when a batch cannot be decoded, or is
 * nested deeper than is read: what it calls cannot then be ruled out.
 */
export function wrapsCallTo(to: string, data: string, account: string, depth = 0): boolean {
  if (!isAggregate(data) && !isBatchPrecompile(to, data) && !CAP_MULTICALL_SHAPES[data.slice(2, 10).toLowerCase()]) return false;
  if (depth > 2) throw new Error(`the batch sent to ${to} is nested deeper than is read, so a call to the wallet's own address inside it cannot be ruled out; refused. Nothing was signed.`);
  let batch: Array<{ to: string; data: string }> | null;
  try { batch = batchPrecompileCalls(to, data); } catch { throw new Error(`the batch sent to ${to} could not be decoded into the calls it runs, so a call to the wallet's own address inside it cannot be ruled out; refused. Nothing was signed.`); }
  const calls: Array<{ to: string; data: string }> = batch ?? aggregatedCalls(data) ?? multicallList(to, data).map((c) => ({ to, data: c }));
  return calls.some((c) => c.data !== '0x' && (c.to.toLowerCase() === account.toLowerCase() || wrapsCallTo(c.to, c.data, account, depth + 1)));
}

/**
 * Per-transaction ceiling for local mode, in native units (ETH, MATIC...).
 * Custodial mode enforces limits server-side; local mode has no server, so the
 * guard has to live here or it does not exist at all.
 */
function assertWithinNativeCap(valueWei: bigint, what = 'transaction value') {
  const cap = (process.env.AGENTWALLET_MAX_TX_NATIVE || '').trim();
  if (!cap) return;
  if (!/^\d+(\.\d+)?$/.test(cap)) {
    throw new Error(`AGENTWALLET_MAX_TX_NATIVE must be a decimal number, got "${cap}".`);
  }
  const [whole, frac = ''] = cap.split('.');
  const capWei = BigInt(whole + frac.padEnd(18, '0').slice(0, 18));
  if (valueWei > capWei) {
    throw new Error(
      `Blocked by local guard: ${what} exceeds AGENTWALLET_MAX_TX_NATIVE (${cap}), a cap only the operator can change. ` +
      `Do not edit the environment or config to raise it.`
    );
  }
}

/**
 * The native cap for a chain whose coin also moves through a token contract
 * (1.14.42; see NATIVE_COIN_TOKENS). A transfer or an approval there spends
 * the coin with a transaction value of 0, which is all assertWithinNativeCap
 * sees. The cap is per transaction, so everything one transaction takes of
 * the coin is added up: its own value, and each transfer, withdrawal,
 * approval and increase of an allowance, whether it is sent alone, wrapped
 * in a multicall or signed and sent through an aggregator (added up since
 * 1.14.43; until then each was compared with the cap by itself).
 */
async function assertCoinTokenWithinNativeCap(chainId: number, to: string, data: Hex, valueWei: bigint): Promise<void> {
  const capped = Boolean((process.env.AGENTWALLET_MAX_TX_NATIVE || '').trim());
  const listed = Boolean(NATIVE_COIN_TOKENS[chainId]);
  const budgeted = !listed && coinBudgetOn(chainId);
  if (listed ? !capped : Boolean(DEFAULT_RPC[chainId]) || !(capped || budgeted)) return;
  const reading: CoinReading = { chainId, wallet: getLocalAddress().toLowerCase(), probes: new Map(), coins: new Map(), wrapped: 0, notes: new Set() };
  const taken = await coinTakenBy(reading, to, data);
  if (taken > 0n && budgeted && reading.untold) {
    throw new Error(
      `Blocked by local guard: ${untoldCoin(reading.untold, chainId)}, and native_budget.${chainId} does not count what is spent through a contract. Nothing was signed. ` +
      `Send it again once the wallet holds at least that much of the coin, or any of that token.`
    );
  }
  if (taken > 0n && budgeted) {
    throw new Error(
      `Blocked by local guard: the token contract this call uses appears to be the coin of chain ${chainId} itself, since its balanceOf equals the wallet's native balance, ` +
      `and native_budget.${chainId} does not count that contract. Nothing was signed. To send the coin, send it as the transaction's value. ` +
      `A separate token that only happens to have the same balance is told apart as soon as either balance changes.`
    );
  }
  if (taken > 0n) assertWithinNativeCap(valueWei + taken, `what the transaction takes of the chain's coin (${valueWei} wei as its value and ${taken} wei through the coin's token contract${[...reading.notes].map((n) => `; ${n}`).join('')})`);
}

/** Whether the spend policy budgets the coin of a chain; index.ts, which holds the policy, says so. */
let coinBudgetOn: (chainId: number) => boolean = () => false;
export function setCoinBudgetCheck(fn: (chainId: number) => boolean): void { coinBudgetOn = fn; }

/** Polygon's own contract for its coin moves only what is sent along as value, which the caps read already. */
const COIN_MOVED_AS_VALUE = '0x0000000000000000000000000000000000001010';

/** The node ran the call and it failed in a way that is no revert: old contracts end an unknown call with INVALID, and nodes word that each in their own way. */
const executionFailed = (err: unknown): boolean => {
  const e = err as { code?: unknown; message?: string; details?: string; shortMessage?: string };
  return [-32000, -32003, -32015, -32603].includes(Number(e?.code)) &&
    /invalid ?opcode|InvalidFEOpcode|InvalidCode\(|DesignatedInvalid|invalid instruction|invalid ?jump|stack ?underflow|execution (unsuccessful|failed)|VM error occurs while running smart contract/i.test([e?.message, e?.details, e?.shortMessage].filter(Boolean).join(' '));
};

/** Why a contract is taken for the coin's when neither balance can tell (see coinAt). */
const untoldCoin = (token: string, chainId: number): string =>
  `the wallet holds nothing at ${token} and less of the coin of chain ${chainId} than one unit there, so whether that contract moves the coin itself cannot be told`;

/**
 * The chain's coin, when `token` is a contract it moves through. On a chain
 * in NATIVE_COIN_TOKENS that is the entry. A chain the operator added may
 * have such a contract that is not in the table, and is asked: where a
 * contract that shows 6 to 18 decimals has the wallet's native balance as
 * its balance of the wallet, a transfer there takes the coin (1.14.44). The
 * native balance is read before and after, and either may match, so a block
 * in between does not hide the contract; a balance that keeps changing
 * refuses, and so does a node that cannot be asked. A wallet with no balance
 * there and less of the coin than one unit of it (none at all, or the dust a
 * contract with fewer decimals than the coin shows as 0) leaves the question
 * open. An approval made then is good once the wallet is funded, so the
 * contract is taken for the coin's (1.14.50).
 */
async function coinAt(reading: CoinReading, token: string): Promise<{ decimals: number } | undefined> {
  const { chainId, wallet, coins, probes } = reading;
  if (NATIVE_COIN_TOKENS[chainId]) return nativeCoinToken(chainId, token);
  const key = token.toLowerCase();
  if (key === COIN_MOVED_AS_VALUE) return undefined;
  if (coins.has(key)) return coins.get(key);
  const { pub } = clients(chainId);
  const silent = () => new Error(`Blocked by local guard: the RPC for chain ${chainId} could not be reached to tell whether ${token} moves the chain's own coin. Nothing was signed; retry once the node answers.`);
  const ask = async (data: string): Promise<unknown> => {
    try { return await pub.request({ method: 'eth_call', params: [{ to: key, data }, 'latest'] } as never); } catch (e) {
      if (classifyDecimalsError(e) === 'unreachable' && !executionFailed(e)) throw silent();
      return '0x'; // it was asked, and has no such function
    }
  };
  const native = async (): Promise<bigint> => { try { return await pub.getBalance({ address: wallet as Address }); } catch { throw silent(); } };
  const probe = probes.get(key) ?? await probeTokenDecimals(chainId, key as Address);
  probes.set(key, probe);
  if (probe === 'unreachable' && await ask(DECIMALS_SELECTOR) !== '0x') throw silent();
  let coin: { decimals: number } | undefined;
  if (typeof probe === 'number' && probe >= 6 && probe <= 18) {
    const scale = 10n ** BigInt(18 - probe);
    for (let tries = 0; ; tries++) {
      const before = await native();
      const held = await ask(`0x70a08231${wallet.slice(2).padStart(64, '0')}`);
      if (typeof held !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(held)) break;
      const after = await native();
      if (BigInt(held) === before / scale || BigInt(held) === after / scale) {
        coin = { decimals: probe };
        if (BigInt(held) === 0n) {
          reading.untold = key;
          reading.notes.add(`${untoldCoin(key, chainId)}, and what it takes is counted as the coin; send it again once the wallet holds at least that much of the coin, or any of that token`);
        }
        break;
      }
      if (before === after || BigInt(held) === 0n) break;
      if (tries === 3) throw new Error(`Blocked by local guard: the wallet's native balance on chain ${chainId} kept changing while ${token} was compared with it, so whether that contract moves the chain's own coin could not be told. Nothing was signed; retry.`);
    }
  }
  coins.set(key, coin);
  return coin;
}

/**
 * The Batch precompile of the Moonbeam family runs its list as the wallet
 * itself, transfers of the coin and calls to any contract alike, and is sent
 * with a value of 0. Neither cap can hold what it does, so while one is set
 * its calls are sent one by one (1.14.43). Other chains built on the same
 * framework have it too, at an address of their own (peaq at 0x...0805,
 * VFlow at 0x...0808), so on every chain but the built-in ones it is known
 * by its functions at a precompile address (1.14.44).
 */
function assertNoBatchPrecompile(chainId: number, to: string, data: string): void {
  if (DEFAULT_RPC[chainId] || !isBatchPrecompile(to, data)) return;
  const set = ['AGENTWALLET_MAX_TX_NATIVE', ...(envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false) ? [] : ['AGENTWALLET_MAX_TX_TOKEN'])].filter((k) => (process.env[k] || '').trim());
  if (!set.length) return;
  throw new Error(`Blocked by local guard: the Batch precompile of chain ${chainId} runs a list of calls and coin transfers as the wallet itself, which ${set.join(' and ')} cannot hold together; refused. Send each call as its own transaction.`);
}

/** One reading of a transaction: the chain, the wallet, and what each contract said about its decimals and about being the coin, asked once. */
interface CoinReading { chainId: number; wallet: string; probes: Map<string, DecimalsProbe>; coins: Map<string, { decimals: number } | undefined>; /** Calls read out of multicalls so far. */ wrapped: number; /** What a refusal says about how a call was counted (1.14.49). */ notes: Set<string>; /** A contract taken for the coin's because both balances are too small to tell (1.14.50). */ untold?: string }
/** The most calls read out of the multicalls of one transaction. */
const COIN_READ_MAX_CALLS = 2048;
/* The transfers that name the account they take from: transferFrom, transferFromAndCall in both forms, operatorSend. */
const FROM_ANOTHER_ACCOUNT_SELECTORS = new Set(['23b872dd', 'd8fbe994', 'c1d34b89', '62ad1b83']);
/* More calls that take the coin and that CAP_LAYOUTS does not price: a burn at
   the coin's own contract, and calls that carry the wallet's permit (1.14.49).
   `amount` reads the word where it is not an amount as it stands. The
   DAI-style permits have none and are read as unlimited. The short forms of
   the Aave L2 pools pack a 128-bit amount above a 16-bit number that stands for
   the token (`byNumber`): the token may be the coin, and is read as the coin.
   The V2 removeLiquidity...WithPermit calls are not here, since the permit they
   carry is for the pool token, which is never the coin. */
const NO_LIMIT = (1n << 256n) - 1n;
const packedAmount = (word: bigint): bigint => (word >> 16n) & ((1n << 128n) - 1n);
type CoinLayout = CapLayout & { amount?: (word: bigint) => bigint; byNumber?: true };
const COIN_ONLY_LAYOUTS: Record<string, CoinLayout> = {
  '42966c68': { amountIndex: 0, what: 'burn' }, // burn(uint256)
  '8fcbaf0c': { amountIndex: 4, what: 'approval (DAI-style permit)', amount: (allowed) => allowed === 0n ? 0n : NO_LIMIT }, // permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)
  '4659a494': { amountIndex: 1, tokenIndex: 0, what: 'approval (Uniswap selfPermitAllowed)', amount: () => NO_LIMIT },
  a4a78f0c: { amountIndex: 1, tokenIndex: 0, what: 'approval (Uniswap selfPermitAllowedIfNecessary)', amount: () => NO_LIMIT },
  '680dd47c': { amountIndex: 0, what: 'approval (Aave L2 pool supplyWithPermit)', amount: packedAmount, byNumber: true }, // supplyWithPermit(bytes32,bytes32,bytes32)
  '94b576de': { amountIndex: 0, what: 'approval (Aave L2 pool repayWithPermit)', amount: packedAmount, byNumber: true },   // repayWithPermit(bytes32,bytes32,bytes32)
};

/**
 * What a call takes of the chain's coin through its token contract, in wei.
 * A short amount word is refused, as the token cap refuses one, and so is a
 * Permit2 call that cannot be read. receiveWithAuthorization counts only
 * inside an aggregator (`relayed`) or at a contract that is not a known token:
 * sent by the wallet to the token it pays the wallet. What another account
 * signed, or allowed Permit2 to take from it, does not count: it cannot move
 * this wallet's coin.
 *
 * Multicall3 at its usual address calls as itself, so of what it wraps only
 * the signed calls count. Another aggregator may act for its caller (see
 * mayActForCaller in aggregate.ts), so there every call counts as the wallet's own,
 * a plain transfer or approval too (1.14.49). The value it passes on is what
 * the transaction brought, which is counted already.
 */
async function coinTakenBy(reading: CoinReading, to: string, data: Hex, relayed = false, depth = 0): Promise<bigint> {
  const { chainId, wallet } = reading;
  let taken = 0n;
  const signedCalls = signedCallsIn(to, data); // refuses a batch that cannot be read, whichever contract it is sent to
  if (mayActForCaller(to, data)) {
    for (const c of aggregatedCalls(data) ?? []) taken += await coinTakenBy(reading, c.to, c.data as Hex, true);
    if (taken > 0n) reading.notes.add('an aggregator other than Multicall3 at its usual address, and a memo call, may act for its caller, so every call it wraps is counted as the wallet\'s own');
    return taken;
  }
  for (const c of signedCalls) taken += await coinTakenBy(reading, c.to, c.data as Hex, true);
  // The caps refuse a Batch precompile call whole; where the coin budget of a policy asks instead, what it runs is read as the wallet's own calls (1.14.48).
  const batch = depth === 0 ? batchCallsRead(to, data) : null;
  if (batch) {
    for (const c of batch) taken += await coinTakenBy(reading, c.to, c.data as Hex, relayed, depth + 1);
    return taken;
  }
  const selector = data.slice(2, 10).toLowerCase();
  if (CAP_MULTICALL_SHAPES[selector]) {
    // A list inside a list is refused, except at a contract that is not the coin's on a chain that is not in the
    // table: there one level more is read, since such a call went out until 1.14.44. The number of calls read is
    // bounded for the whole transaction.
    const elsewhere = !NATIVE_COIN_TOKENS[chainId] && !(await coinAt(reading, to));
    if (depth > (elsewhere ? 1 : 0)) throw new Error(`Blocked by local guard: a multicall sent to ${to} wraps another multicall${elsewhere ? ' that wraps one more' : ''}; refused rather than read to any depth.`);
    const calls = multicallList(to, data);
    const most = elsewhere ? AGGREGATE_MAX_CALLS : CAP_MULTICALL_MAX_CALLS;
    reading.wrapped += calls.length;
    if (calls.length > most || reading.wrapped > COIN_READ_MAX_CALLS) throw new Error(`Blocked by local guard: the multicall sent to ${to} wraps ${calls.length} calls, more than the ${most} this guard will read in one list or the ${COIN_READ_MAX_CALLS} in one transaction; refused.`);
    for (const c of calls) taken += await coinTakenBy(reading, to, c as Hex, relayed, depth + 1);
    return taken;
  }
  const inWei = (raw: bigint, decimals: number): bigint => raw * 10n ** BigInt(18 - decimals);
  const permit2 = Object.hasOwn(PERMIT2_AMOUNTS, selector) ? PERMIT2_AMOUNTS[selector] : undefined;
  if (permit2) {
    let entries: Permit2Take[];
    try {
      entries = permit2.read(decodeAbiParameters(permit2.params as never, ('0x' + data.slice(10)) as Hex) as readonly unknown[]);
    } catch {
      throw new Error(`Blocked by local guard: the Permit2 call (selector 0x${selector}) sent to ${to} could not be decoded, so what it takes of the chain's coin cannot be compared with AGENTWALLET_MAX_TX_NATIVE; refused.`);
    }
    for (const e of entries) {
      const coin = e.owner.toLowerCase() === wallet ? await coinAt(reading, e.token) : undefined;
      if (coin) taken += inWei(e.amount, coin.decimals);
    }
    return taken;
  }
  const signed = ERC3009_SELECTORS.has(selector) || selector === 'd505accf' || selector === '9fd5a6cf' || selector === '8fcbaf0c';
  if (signed && ('0x' + data.slice(34, 74)).toLowerCase() !== wallet) return taken; // signed by another account
  // A transfer out of another account, on an allowance it gave this wallet, takes nothing from this one (1.14.44).
  const from = data.slice(10, 74);
  if (FROM_ANOTHER_ACCOUNT_SELECTORS.has(selector) && from.length === 64 && '0x' + from.slice(24).toLowerCase() !== wallet) return taken;
  const layout: CoinLayout | undefined = CAP_LAYOUTS[selector] ?? COIN_ONLY_LAYOUTS[selector] ?? (signed ? { amountIndex: 2, what: 'ERC-3009 transfer' } : undefined);
  if (!layout || layout.amountIndex < 0 || layout.wrappedNativeOnly) return taken;
  // Permit2 approve and Aave withdraw name their token in the calldata. A short word is refused, as the amount word is below.
  const tokenWord = layout.tokenIndex === undefined ? undefined : data.slice(10 + layout.tokenIndex * 64, 10 + (layout.tokenIndex + 1) * 64);
  if (tokenWord !== undefined && tokenWord.length !== 64) throw new Error(`Blocked by local guard: calldata for ${layout.what} is truncated (token word has ${tokenWord.length / 2} bytes, expected 32).`);
  let coin = layout.byNumber ? NATIVE_COIN_TOKENS[chainId] : await coinAt(reading, tokenWord === undefined ? to : '0x' + tokenWord.slice(24));
  if (coin && !relayed && ERC3009_RECEIVE_SELECTORS.has(selector)) return taken; // it pays the wallet
  // A signed call acts on the token it reaches, and another contract can pass
  // it on to the coin's. One that does can answer decimals() as a token does,
  // so only a token of the registry or one the operator pinned is taken for
  // the token meant (1.14.50); at any other the amount is read as the coin.
  const mayPassOn = !coin && signed && lookupTrustedDecimals(chainId, to) === null;
  if (mayPassOn) coin = NATIVE_COIN_TOKENS[chainId];
  if (!coin) return taken;
  const word = data.slice(10 + layout.amountIndex * 64, 10 + (layout.amountIndex + 1) * 64);
  if (word.length !== 64) throw new Error(`Blocked by local guard: calldata for ${layout.what} is truncated (amount word has ${word.length / 2} bytes, expected 32).`);
  const raw = BigInt('0x' + word);
  if (layout.byNumber) reading.notes.add('an Aave call that gives its token only by a number is counted as a call for the coin; for another token, use the long form of the call, which names it');
  if (mayPassOn && raw > 0n) reading.notes.add('a permit or a signed transfer sent to a contract that is not a token this server knows is counted as one of the coin, since the contract could pass it on to the coin; the operator can pin the decimals of a real token in AGENTWALLET_TOKEN_DECIMALS');
  return taken + inWei(layout.amount ? layout.amount(raw) : raw, coin.decimals);
}

/* The Permit2 calls that name their tokens inside a struct or a list, with
   how to read what each takes: its permits, and its transfers in all three
   forms. A signed transfer is read at the amount permitted, which is the
   most that can be asked for. approve is in CAP_LAYOUTS. */
const P2_TOKEN = { type: 'tuple', components: [{ type: 'address' }, { type: 'uint256' }] };
const P2_DETAILS = { type: 'tuple', components: [{ type: 'address' }, { type: 'uint160' }, { type: 'uint48' }, { type: 'uint48' }] };
const P2_MOVE = { type: 'tuple', components: [{ type: 'address' }, { type: 'uint256' }] }; // (to, requestedAmount)
const P2_WITNESS = [{ type: 'bytes32' }, { type: 'string' }];
const listOf = (t: { components: unknown[] }) => ({ type: 'tuple[]', components: t.components });
const permitOf = (t: unknown) => ({ type: 'tuple', components: [t, { type: 'uint256' }, { type: 'uint256' }] }); // (permitted, nonce, deadline)
const grantOf = (t: unknown) => ({ type: 'tuple', components: [t, { type: 'address' }, { type: 'uint256' }] });  // (details, spender, sigDeadline)
type Pair = readonly [string, bigint, ...unknown[]];
/** What a Permit2 call takes of one token, and the account it takes it from. */
interface Permit2Take { owner: string; token: string; amount: bigint }
const pairOf = (owner: unknown, p: Pair): Permit2Take => ({ owner: String(owner), token: String(p[0]), amount: BigInt(p[1]) });
/** One token, or a list, in the struct at argument i; the owner is argument o. */
const oneIn = (i: number, o: number) => (a: readonly unknown[]) => [pairOf(a[o], (a[i] as readonly unknown[])[0] as Pair)];
const eachIn = (i: number, o: number) => (a: readonly unknown[]) => ((a[i] as readonly unknown[])[0] as readonly Pair[]).map((p) => pairOf(a[o], p));
const PERMIT2_AMOUNTS: Record<string, { params: readonly unknown[]; read: (a: readonly unknown[]) => Permit2Take[] }> = {
  '2b67b570': { params: [{ type: 'address' }, grantOf(P2_DETAILS), { type: 'bytes' }], read: oneIn(1, 0) },                                    // permit, one token
  '2a2d80d1': { params: [{ type: 'address' }, grantOf(listOf(P2_DETAILS)), { type: 'bytes' }], read: eachIn(1, 0) },                           // permit, a batch
  '002a3e3a': { params: [{ type: 'address' }, grantOf(listOf(P2_DETAILS)), { type: 'bytes' }], read: eachIn(1, 0) },                           // permitBatch
  '36c78516': { params: [{ type: 'address' }, { type: 'address' }, { type: 'uint160' }, { type: 'address' }], read: (a) => [{ owner: String(a[0]), token: String(a[3]), amount: BigInt(a[2] as bigint) }] }, // transferFrom
  '0d58b1db': { params: [{ type: 'tuple[]', components: [{ type: 'address' }, { type: 'address' }, { type: 'uint160' }, { type: 'address' }] }],
    read: (a) => (a[0] as ReadonlyArray<readonly unknown[]>).map((t) => ({ owner: String(t[0]), token: String(t[3]), amount: BigInt(t[2] as bigint) })) },        // transferFrom, a batch
  '30f28b7a': { params: [permitOf(P2_TOKEN), P2_MOVE, { type: 'address' }, { type: 'bytes' }], read: oneIn(0, 2) },                            // permitTransferFrom
  edd9444b: { params: [permitOf(listOf(P2_TOKEN)), listOf(P2_MOVE), { type: 'address' }, { type: 'bytes' }], read: eachIn(0, 2) },             // permitTransferFrom, a batch
  '137c29fe': { params: [permitOf(P2_TOKEN), P2_MOVE, { type: 'address' }, ...P2_WITNESS, { type: 'bytes' }], read: oneIn(0, 2) },             // permitWitnessTransferFrom
  fe8ec1a7: { params: [permitOf(listOf(P2_TOKEN)), listOf(P2_MOVE), { type: 'address' }, ...P2_WITNESS, { type: 'bytes' }], read: eachIn(0, 2) }, // the same, a batch
};

/** The calls a Batch precompile call runs, or null; throws when they cannot be decoded or are too many (1.14.48). */
function batchCallsRead(to: string, data: string): Array<{ to: string; data: string; value: bigint }> | null {
  let calls: Array<{ to: string; data: string; value?: bigint }> | null;
  try { calls = batchPrecompileCalls(to, data); } catch { throw new Error(`Blocked by local guard: the Batch precompile call sent to ${to} could not be decoded into the calls it runs; refused rather than let through unread.`); }
  if (calls && calls.length > AGGREGATE_MAX_CALLS) throw new Error(`Blocked by local guard: the Batch precompile call sent to ${to} runs ${calls.length} calls, more than the ${AGGREGATE_MAX_CALLS} this guard will read; refused.`);
  return calls && calls.map((c) => ({ to: c.to, data: c.data, value: c.value ?? 0n }));
}

/** The calls a multicall wraps; throws when they cannot be decoded. */
function multicallList(to: string, data: string): readonly string[] {
  try {
    const decoded = decodeAbiParameters(CAP_MULTICALL_SHAPES[data.slice(2, 10).toLowerCase()], ('0x' + data.slice(10)) as Hex) as readonly unknown[];
    const calls = decoded[decoded.length - 1] as readonly string[];
    assertOwnBytes(calls.map((c) => ({ data: c })), data);
    return calls;
  } catch {
    throw new Error(`Blocked by local guard: the multicall sent to ${to} could not be decoded into the calls it wraps; refused rather than let through unread.`);
  }
}

/**
 * What an aggregator call wraps that carries the wallet's own signature. An
 * aggregator makes its own calls, each to a target of its own, so what it
 * wraps can only pull what an approval allows, with one exception: a permit
 * or a signed transfer takes effect whoever relays it, and so does a signed
 * grant of a manager (1.14.50). A batch inside the batch is read one level
 * down and a deeper one is refused (1.14.42). Empty for calldata that is not
 * an aggregator call.
 */
function signedCallsIn(to: string, data: string, depth = 0): Array<{ to: string; data: string; of: number }> {
  let calls: Array<{ to: string; data: string }> | null = aggregatedCalls(data);
  if (depth > 0 && CAP_MULTICALL_SHAPES[data.slice(2, 10).toLowerCase()]) calls = multicallList(to, data).map((c) => ({ to, data: c }));
  if (depth > 0 && isBatchPrecompile(to, data)) calls = batchCallsRead(to, data);
  if (!calls) return [];
  if (depth > 1) throw new Error(`Blocked by local guard: an aggregate call wraps a batch that wraps another; refused rather than read to any depth.`);
  if (calls.length > AGGREGATE_MAX_CALLS) throw new Error(`Blocked by local guard: the aggregate call sent to ${to} wraps ${calls.length} calls, more than the ${AGGREGATE_MAX_CALLS} this guard will read; refused.`);
  const count = calls.length;
  return calls.flatMap((c) => {
    const s = c.data.slice(2, 10).toLowerCase();
    return SIGNED_GRANT_SELECTORS.has(s) || SIGNED_TRANSFER_SELECTORS.has(s) || grantsManagerOfWallet(s, c.data) ? [{ ...c, of: count }] : signedCallsIn(c.to, c.data, depth + 1);
  });
}

/** Does this call carry the wallet's own signature on a manager grant? One that takes the grant away, or that another account signed, gives nothing of the wallet's. */
function grantsManagerOfWallet(selector: string, data: string): boolean {
  if (!MANAGER_GRANT_SELECTORS.has(selector)) return false;
  const flag = data.slice(10 + 2 * 64, 10 + 3 * 64);
  return flag.length < 64 || (('0x' + data.slice(34, 74)).toLowerCase() === getLocalAddress().toLowerCase() && !/^0{64}$/.test(flag));
}

/* ── Read operations ─────────────────────────────────────────────── */

export async function localNativeBalance(chainId: number) {
  await assertRpcServesChain(chainId); // reads used to skip the check and report another chain's balance (round 5)
  const { pub } = clients(chainId);
  const address = getLocalAddress();
  const wei = await pub.getBalance({ address });
  return { address, chain_id: chainId, balance_wei: wei.toString(), balance: formatUnits(wei, 18), mode: 'local' };
}

const ERC20_ABI = parseAbi([
  'function balanceOf(address) view returns (uint256)',
  'function decimals() view returns (uint8)',
  'function symbol() view returns (string)',
  'function transfer(address,uint256) returns (bool)',
  'function approve(address,uint256) returns (bool)',
  'function allowance(address,address) view returns (uint256)',
]);

export async function localTokenBalance(chainId: number, token: Address) {
  await assertRpcServesChain(chainId);
  const { pub } = clients(chainId);
  const address = getLocalAddress();
  const [raw, decimalsRaw, symbol] = await Promise.all([
    pub.readContract({ address: token, abi: ERC20_ABI, functionName: 'balanceOf', args: [address] }) as Promise<bigint>,
    pub.readContract({ address: token, abi: ERC20_ABI, functionName: 'decimals' }).catch(() => null) as Promise<number | null>,
    pub.readContract({ address: token, abi: ERC20_ABI, functionName: 'symbol' }).catch(() => '') as Promise<string>,
  ]);
  // A decimals() of 2^20 handed to viem's formatUnits held the whole server for
  // minutes (quadratic trailing-zero trim, round 4): only 0..36 is formatted.
  const d = Number(decimalsRaw);
  const safe = Number.isInteger(d) && d >= 0 && d <= 36 ? d : null;
  return {
    server_text_is_untrusted: true, // the symbol is the contract's own word (1.14.50)
    address, chain_id: chainId, token, symbol: printableLabel(String(symbol)).slice(0, 64), // the same 64-char display bound get_token_info applies (round 6)
    decimals: safe,
    balance_raw: raw.toString(),
    balance: safe === null ? null : formatUnits(raw, safe),
    ...(safe === null ? { warning: 'the token reported decimals outside 0..36 (or none); only the raw balance is shown' } : {}),
    mode: 'local',
  };
}

/* ── Write operations ────────────────────────────────────────────── */

export interface LocalSendResult {
  tx_hash: string;
  from: string;
  to: string;
  value: string;
  chain_id: number;
  mode: 'local';
  signed_locally: true;
  gas?: string; max_fee_per_gas?: string; worst_case_fee?: string; l1_data_fee?: string; operator_fee?: string;
}

/**
 * Sign and broadcast a transaction. viem fills nonce, gas and EIP-1559 fees
 * from the RPC unless they are supplied.
 */
/**
 * Bound ERC-20 movement, which the native cap does not see.
 *
 * A token transfer is `to = tokenContract, value = 0, data = transfer(...)`, so
 * assertWithinNativeCap always passed it. In local mode there is no server-side
 * limit behind this, and the README tells operators the local guard is the only
 * one they have, so a wallet holding USDC was effectively uncapped. Covers
 * transfer, transferFrom and approve, since an unbounded approval is a drain
 * waiting to happen.
 *
 * Opt-in via AGENTWALLET_MAX_TX_TOKEN, expressed in human units of the token.
 *
 * Decimals decide the ceiling, so getting them wrong breaks the guard. They are
 * resolved in this order: the trusted registry, then the token's own decimals()
 * on chain (cached), and finally 0. Assuming 0 for an unresolvable token is the
 * only value that cannot fail open: any real token has decimals >= 0, so a cap
 * evaluated at 0 is never larger than the true one.
 *
 * Do not "assume 6 because it is the smallest in common use". It is not: GUSD
 * and EURS use 2, and some tokens use 0. For a token with d decimals, a ceiling
 * evaluated at 6 is 10**(6-d) times too permissive, which is how AW-001 let a
 * 2-decimal token move 10,000x the configured cap.
 */
const decimalsCache = new Map<string, number>();

/**
 * What a decimals() probe learned about an address. The four outcomes are
 * kept apart on purpose: only `not-a-token` may ever reach an allow branch.
 *
 * - a number: the contract answered decimals() with a usable value
 * - `unusable`: it answered, but with a value no real token has (outside
 *   0..36) or data that does not decode; it IS a contract that implements
 *   decimals(), so treat it as a token and price nothing on trust
 * - `not-a-token`: the call reverted or returned no data, which is how a
 *   router, bridge or plain account answers
 * - `unreachable`: the RPC failed, so nothing is known either way
 *
 * Reported privately 2026-09-26: the previous shape collapsed `unusable` and
 * `unreachable` into the same null as `not-a-token`, so a token whose
 * decimals() returned 77 was classified as "not a token" and unpriced
 * calldata to it went through the cap unrefused. Byte-identical contracts
 * differing only in that immutable were blocked (18) and sent (77).
 */
type DecimalsProbe = number | 'unusable' | 'not-a-token' | 'unreachable';

/**
 * Decimals for `token`: the trusted registry, then the contract's own
 * decimals() (cached on success). See DecimalsProbe for the other outcomes.
 */
export async function probeTokenDecimals(chainId: number, token: Address): Promise<DecimalsProbe> {
  const known = lookupTrustedDecimals(chainId, token);
  if (typeof known === 'number') return known;

  const key = `${chainId}:${token.toLowerCase()}`;
  const cached = decimalsCache.get(key);
  if (typeof cached === 'number') return cached;

  // The raw JSON-RPC envelope is classified here rather than through viem's
  // readContract: viem maps error code -32603 ("Internal error", what an
  // overloaded node or a proxy answers) and an empty envelope to "the contract
  // reverted", which is the one answer this guard treats as evidence of a
  // non-token (2026-10-04 audit). Only an explicit revert counts as that.
  let result: unknown;
  try {
    const { pub } = clients(chainId);
    result = await pub.request({ method: 'eth_call', params: [{ to: token, data: DECIMALS_SELECTOR }, 'latest'] } as never);
  } catch (err) {
    return classifyDecimalsError(err);
  }
  if (result === '0x') return 'not-a-token'; // answered with nothing: no decimals() here
  if (typeof result !== 'string' || !/^0x([0-9a-fA-F]{2})+$/.test(result)) return 'unreachable'; // not an answer at all
  if (result.length !== 66) return 'unusable'; // answered, but not one uint8 word
  const d = Number(BigInt(result));
  // Reject nonsense rather than trusting it; an out-of-range value would
  // widen the ceiling exactly like the old assumption did. Above 18 the RPC is
  // the only witness and a lie there scales the cap by 10^18 (a node saying 36
  // for mainnet WETH, round 4): such tokens must be pinned with
  // AGENTWALLET_TOKEN_DECIMALS.
  if (Number.isInteger(d) && d >= 0 && d <= 18) {
    // Kept only when this URL has been seen to serve this chain. The cache
    // is keyed by chain and token, and localSend asks for decimals before it
    // checks the chain: a node that answered for another chain had its
    // answer cached, the send was refused on the chain check, and once the
    // node served the right chain the wrong figure was still used, so a cap
    // of 1 was read at 18 decimals for a 6-decimal token (reported
    // privately 2026-12-01, 1.14.20). The Solana path has never filled its
    // cache from a node on another cluster.
    if (rpcChainVerified(chainId)) decimalsCache.set(key, d);
    return d;
  }
  return 'unusable';
}

const DECIMALS_SELECTOR = '0x313ce567';
/** An eth_call failure is a revert only when the node says so; every other failure is "could not ask". */
export function classifyDecimalsError(err: unknown): DecimalsProbe {
  const e = err as { code?: unknown; data?: unknown; message?: string; details?: string; shortMessage?: string };
  const code = typeof e?.code === 'number' ? e.code : NaN;
  const text = [e?.message, e?.details, e?.shortMessage].filter(Boolean).join(' ');
  const hasRevertData = typeof e?.data === 'string' && /^0x[0-9a-fA-F]+$/.test(e.data); // "0x" alone is not revert data
  if (code === 3) return 'not-a-token'; // the JSON-RPC "execution error" code
  if ((code === -32000 || code === -32603 || code === -32015) && (/revert/i.test(text) || hasRevertData)) return 'not-a-token';
  return 'unreachable';
}

/**
 * Decimals to price a known transfer or approval at. Anything short of a
 * usable answer is evaluated at 0, the only value that cannot fail open.
 */
function resolvedDecimals(probe: DecimalsProbe): number {
  return typeof probe === 'number' ? probe : 0;
}

/** Canonical Permit2, plus the chains that run a different deployment. */
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const PERMIT2_BY_CHAIN: Record<number, string> = { 324: '0x0000000000225e31d15943971f47ad3022f714fa' }; // zkSync Era
export function permit2AddressFor(chainId: number): string { return PERMIT2_BY_CHAIN[chainId] || PERMIT2; }
/* Permit2's own function selectors. Calldata with one of these aimed at a
   contract that declines decimals() is a Permit2 call on a deployment this
   table does not know, and is refused rather than let through as "a router"
   (2026-10-04 audit). approve, permit (2 shapes), transferFrom (2), lockdown,
   permitTransferFrom (2), permitWitnessTransferFrom (2), invalidateNonces/UnorderedNonces, and
   permitBatch, the name a contract that forwards to Permit2 gives the batch (1.14.40). */
const PERMIT2_SELECTORS = new Set(['87517c45', '2b67b570', '2a2d80d1', '002a3e3a', '36c78516', '0d58b1db', 'cc53287f', '30f28b7a', 'edd9444b', '137c29fe', 'fe8ec1a7', '3ff9dcb1', '65d9723c']);
/* ERC-721 / ERC-1155 approvals and transfers. A collection declines decimals()
   and so read as "not a token" to the cap, which let setApprovalForAll to an
   attacker through uncapped (2026-10-04 round 2, verified on a live
   collection). Nothing prices an NFT, so these are refused outright. */
const NFT_SELECTORS = new Set(['a22cb465', '42842e0e', 'b88d4fde', 'f242432a', '2eb2c2d6', '959b8c3f', // plus ERC-777 authorizeOperator: an unbounded delegation
  ...NFT_PERMIT_SELECTORS, // the signed approvals: one shape since 1.14.38, all of them since 1.14.50
  '558a7297', '426a8493', '095bcdb6', 'fe99049a']); // EIP-6909 setOperator, approve, transfer, transferFrom: a multi-token contract has no decimals() either (1.14.10)
/* ERC-721 declares transferFrom(address,address,uint256) and
   approve(address,uint256) with the same selectors as ERC-20, and there the
   last word is a token id, not an amount. Both are priced below, so a
   collection (which declines decimals()) was evaluated at 0 decimals and a
   transfer of token #42 passed a cap of 1000 whatever the token was worth,
   while safeTransferFrom to the same collection was refused above (reported
   privately 2026-11-08, 1.14.14). On a target that declines decimals() these
   two shapes are NFT calls and refused the same way. Since 1.14.49 that holds
   too where decimals() gives no usable answer or could not be asked: without
   one nothing tells a token id from an amount. transfer(address,uint256) takes
   a token id at NFT contracts that predate ERC-721 (CryptoKitties is one), so
   it is refused too where decimals() is declined (1.14.49) and where it gives
   no usable answer (1.14.50). */
const ERC20_TRANSFER_SELECTOR = 'a9059cbb';
const MAY_CARRY_TOKEN_ID = new Set(['23b872dd', '095ea7b3', ERC20_TRANSFER_SELECTOR]);
/* Protocol calls that carry the wallet's own permit and give the cap nothing
   to compare: the two DAI-style selfPermitAllowed calls have no amount, and
   the V2 removeLiquidity...WithPermit calls and the short forms of the Aave L2
   pools do not name the token the amount is of. The permit takes the place of the approval that the cap would
   have judged, so while the cap is set they are refused (1.14.48). */
const UNPRICED_PERMIT_CALLS: Record<string, string> = {
  '4659a494': 'Uniswap selfPermitAllowed, which carries an unlimited permit',
  a4a78f0c: 'Uniswap selfPermitAllowedIfNecessary, which carries an unlimited permit',
  '2195995c': 'V2 router removeLiquidityWithPermit, which carries a permit of a pool token it does not name',
  ded9382a: 'V2 router removeLiquidityETHWithPermit, which carries a permit of a pool token it does not name',
  '5b0d5984': 'V2 router removeLiquidityETHWithPermitSupportingFeeOnTransferTokens, which carries a permit of a pool token it does not name',
  '680dd47c': 'Aave L2 pool supplyWithPermit, which carries a permit of a token it gives only by a number',
  '94b576de': 'Aave L2 pool repayWithPermit, which carries a permit of a token it gives only by a number',
};
/* The multicall shapes that run a list of calls on the called contract as the
   wallet (OpenZeppelin Multicall and the Uniswap periphery variants). The last
   parameter is the bytes[] of calls. */
const CAP_MULTICALL_SHAPES: Record<string, ReadonlyArray<{ type: string }>> = {
  ac9650d8: [{ type: 'bytes[]' }],
  '5ae401dc': [{ type: 'uint256' }, { type: 'bytes[]' }],
  '1f0464d1': [{ type: 'bytes32' }, { type: 'bytes[]' }],
};
const CAP_MULTICALL_MAX_CALLS = 64;

/* Approvals that ADD to the standing allowance instead of setting it:
   increaseAllowance and the legacy StandardToken increaseApproval. The cap is
   compared with the allowance the call leaves behind, not with the increment.
   increaseApproval was priced from 1.14.10 on but left out of that check, so
   repeated cap-sized calls stacked an allowance of any size (reported
   privately 2026-11-27, 1.14.16). */
const ADDITIVE_APPROVAL_SELECTORS = new Set(['39509351', 'd73dd623']);
/* An increase that passed the check is not on chain until its transaction is
   mined, so a second increase sent before then read the same allowance and
   passed as well: five cap-sized calls fired together left five times the cap
   (reported privately 2026-12-02, 1.14.22). The total a send leaves behind is
   held here for a few minutes, and the next check starts from the larger of
   that and what the node says. A send that fails before anything is broadcast
   gives its hold back. This is one process's memory: two servers that share a
   wallet do not see each other's holds.

   Each spender had one slot, which the latest send overwrote and a failed
   send then deleted whole: after a cap-sized increase had gone out, an
   approve of 0 refused on its fee erased the hold and the next cap-sized
   increase passed, as often as it was repeated. An approve that was only
   sent, and could still fail on chain, lowered the hold the same way, and
   the other calls that set an allowance outright (ERC-1363 approveAndCall,
   EIP-2612 permit) wrote no hold at all. Since 1.14.23 every send keeps its
   own entry, the check starts from the
   largest live one, a failed send takes back only its own, and nothing sent
   lowers what an earlier send holds. An allowance really lowered on chain is
   therefore still counted at the older figure until that hold lapses: the
   guard refuses for a few minutes rather than trust a transaction it cannot
   see mined.

   The window alone ended a hold whether or not its transaction had been
   mined. A send whose fee kept it waiting past the window was forgotten
   while the node still showed the old allowance, so the next cap-sized
   increase passed and the two were mined one behind the other: twice the
   cap, and once more for every further wait. Since 1.14.31 a hold whose
   send took a nonce is kept past its window until the wallet's mined
   transaction count has passed that nonce, which is when the node's
   allowance shows whatever that nonce did. A count that cannot be read
   keeps the hold. */
const ALLOWANCE_HOLD_MS = 5 * 60 * 1000;
/** One send's handle on the holds it wrote; `nonce` is set once the send has taken one, `mined` once the chain has used it. */
export interface AllowanceHoldOwner { nonce?: number; mined?: boolean; /** Set by an allowance increase: the check repeated once the send has its nonce (1.14.38). */ recheck?: (nonce: number) => Promise<void>; /** What the increases of this send add for each token and spender, by hold key (1.14.44). */ added?: Map<string, bigint>; /** A dry run: its holds are kept here, where no send sees them (1.14.44). */ dry?: Map<string, bigint> }
type AllowanceHold = { total: bigint; until: number; owner: AllowanceHoldOwner };
const allowanceHolds = new Map<string, AllowanceHold[]>();
const holdCounts = (h: AllowanceHold, now: number): boolean => h.until > now || (h.owner.nonce !== undefined && !h.owner.mined);
/**
 * Asks the node how many of the wallet's transactions are mined and marks the
 * holds past their window whose nonce is among them. Called before the
 * allowance is read, so a hold is only let go on a count older than the
 * allowance figure that replaces it.
 */
async function settleAllowanceHolds(key: string, chainId: number): Promise<void> {
  const now = Date.now();
  const waiting = (allowanceHolds.get(key) ?? []).filter((h) => h.until <= now && h.owner.nonce !== undefined && !h.owner.mined);
  if (!waiting.length) return;
  let mined: number;
  try {
    const { pub } = clients(chainId);
    mined = await pub.getTransactionCount({ address: getLocalAddress(), blockTag: 'latest' });
  } catch {
    return; // not known to be mined: the holds stay
  }
  if (!Number.isInteger(mined)) return;
  for (const h of waiting) if (h.owner.nonce! < mined) h.owner.mined = true;
}
/* A hold lives in this process. A send still waiting to be mined that this
   process did not make (it was restarted, or a second client signs with the
   same key) holds nothing here, and the node shows the allowance from before
   it, so each further process could add a cap-sized increase behind it. An
   increase is therefore refused while the wallet has a nonce waiting that
   this process did not broadcast (1.14.32). The two counts come from the
   node: one that reports no pending transactions shows no gap, and the
   check then passes as it did before.

   A nonce alone does not say whose transaction is waiting. One the node
   refused, or took and later dropped, leaves its nonce free, and a second
   client can put an increase of its own there; the nonce was still taken for
   this process's, and the next increase passed on top of it. So the hash of
   each transaction is kept with its nonce, and past the first minutes after a
   broadcast the node accepted, or at once after one it did not, the node is
   asked whether it still has that transaction (1.14.46). */
type OwnBroadcast = { hash: string; accepted: number };
const broadcastNonces = new Map<number, Map<number, OwnBroadcast[]>>();
function noteBroadcastNonce(chainId: number, nonce: number, hash: string): OwnBroadcast {
  const byNonce = broadcastNonces.get(chainId) ?? new Map<number, OwnBroadcast[]>();
  const sent = { hash, accepted: 0 };
  const before = byNonce.get(nonce) ?? [];
  byNonce.set(nonce, [...before.filter((s, i) => s.accepted > 0 || i >= before.length - 7), sent]); // one the node took always stays listed
  broadcastNonces.set(chainId, byNonce);
  return sent;
}
/** Is the transaction waiting at a nonce one this process sent there? */
async function isOwnPending(pub: ReturnType<typeof clients>['pub'], sent: OwnBroadcast[] | undefined): Promise<boolean> {
  if (!sent?.length) return false;
  const now = Date.now();
  if (sent.some((s) => s.accepted > 0 && now - s.accepted < ALLOWANCE_HOLD_MS)) return true;
  for (const s of sent) {
    const known = await pub.request({ method: 'eth_getTransactionByHash', params: [s.hash as Hex] });
    if (known) return true;
  }
  return false;
}
/** The lowest nonce waiting to be mined that this process did not broadcast, or null. Throws when the node will not give the counts. */
async function foreignPendingNonce(chainId: number): Promise<number | null> {
  const { pub } = clients(chainId);
  const address = getLocalAddress();
  const [mined, pending] = await Promise.all([
    pub.getTransactionCount({ address, blockTag: 'latest' }),
    pub.getTransactionCount({ address, blockTag: 'pending' }),
  ]);
  if (!Number.isInteger(mined) || !Number.isInteger(pending)) throw new Error('the node gave no usable transaction count');
  const own = broadcastNonces.get(chainId);
  if (own) for (const n of [...own.keys()]) if (n < mined) own.delete(n); // mined: nothing left to compare
  for (let n = mined; n < pending && n < mined + 1024; n++) if (!(await isOwnPending(pub, own?.get(n)))) return n;
  return null;
}
function releaseAllowanceHolds(owner: object): void {
  for (const [key, held] of allowanceHolds) {
    const kept = held.filter((h) => h.owner !== owner);
    if (kept.length === held.length) continue;
    if (kept.length) allowanceHolds.set(key, kept); else allowanceHolds.delete(key);
  }
}
/** The largest total a live hold keeps for this token and spender, 0 when none; entries past their time whose send is mined, or never took a nonce, are dropped. */
function heldAllowance(key: string): bigint {
  const now = Date.now();
  const live = (allowanceHolds.get(key) ?? []).filter((h) => holdCounts(h, now));
  if (live.length) allowanceHolds.set(key, live); else allowanceHolds.delete(key);
  return live.reduce((most, h) => (h.total > most ? h.total : most), 0n);
}
function holdAllowance(key: string, total: bigint, owner: AllowanceHoldOwner): void {
  if (owner.dry) { if (total > (owner.dry.get(key) ?? 0n)) owner.dry.set(key, total); return; }
  heldAllowance(key); // drops what has lapsed, so a key that is only ever written cannot grow without bound
  allowanceHolds.set(key, [...(allowanceHolds.get(key) ?? []), { total, until: Date.now() + ALLOWANCE_HOLD_MS, owner }]);
}
/* Calls that set the wallet's allowance to a spender outright, with the word
   that names the spender: approve and both ERC-1363 approveAndCall shapes at
   word 0, EIP-2612 permit at word 1 (its word 0 is the owner, and only a
   permit for this wallet's own allowance is held). */
const PERMIT_TO_CALLED_CONTRACT = new Set(['f3995c67', 'c2e3140a', '02c205f0', 'ee3e210b']); // selfPermit, selfPermitIfNecessary, supplyWithPermit, repayWithPermit
const ABSOLUTE_APPROVAL_SPENDER_WORD: Record<string, number> = { '095ea7b3': 0, cae9ca51: 0, '3177029f': 0, d505accf: 1, '9fd5a6cf': 1 };

/**
 * Calls the token cap knows how to price: which calldata word holds the
 * amount, and (for Permit2) which holds the token, since there `to` is
 * Permit2 itself rather than the token.
 */
type CapLayout = { amountIndex: number; tokenIndex?: number; what: string; wrappedNativeOnly?: boolean; anyTarget?: boolean };
const CAP_LAYOUTS: Record<string, CapLayout> = {
  // Aave Pool.withdraw(asset, amount, to) redeems the wallet's own deposit and
  // pays the underlying to `to`. No approval stands behind it, so the rule
  // below that an ordinary contract call "can only pull what an approval
  // already allows" does not hold for it: with the cap as the only guard, a
  // position of any size went to any receiver. It is priced on the asset its
  // first word names, at whatever non-token contract it is aimed at (anyTarget),
  // as the spend policy has priced it since 1.14.10 (reported privately
  // 2026-12-01, 1.14.19). An amount of uint256.max means "the whole position"
  // and so is above every cap.
  '69328dec': { amountIndex: 1, tokenIndex: 0, what: 'Aave withdrawal', anyTarget: true }, // withdraw(address,uint256,address)
  // Calls that bring the wallet's permit with them, so no approval stands
  // behind them either: the amount is what the contract called may pull (1.14.42).
  '02c205f0': { amountIndex: 1, tokenIndex: 0, what: 'approval (Aave supplyWithPermit)', anyTarget: true }, // supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)
  ee3e210b: { amountIndex: 1, tokenIndex: 0, what: 'approval (Aave repayWithPermit)', anyTarget: true },    // repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)
  f3995c67: { amountIndex: 1, tokenIndex: 0, what: 'approval (Uniswap selfPermit)', anyTarget: true },      // selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)
  c2e3140a: { amountIndex: 1, tokenIndex: 0, what: 'approval (Uniswap selfPermitIfNecessary)', anyTarget: true },
  a9059cbb: { amountIndex: 1, what: 'token transfer' },                        // transfer(address,uint256)
  '23b872dd': { amountIndex: 2, what: 'token transfer' },                      // transferFrom(address,address,uint256)
  '095ea7b3': { amountIndex: 1, what: 'approval' },                            // approve(address,uint256)
  '39509351': { amountIndex: 1, what: 'allowance increase' },                  // increaseAllowance(address,uint256)
  // ERC-677 and ERC-777 value movers: priced like transfer, so a contract that
  // declines decimals() is evaluated at 0 decimals instead of waved through
  // (transferAndCall(attacker, 1e24) on a not-a-token target, round 5).
  '4000aea0': { amountIndex: 1, what: 'token transfer (transferAndCall)' },    // transferAndCall(address,uint256,bytes)
  cae9ca51: { amountIndex: 1, what: 'approval (approveAndCall)' },             // approveAndCall(address,uint256,bytes)
  '9bd9bbc6': { amountIndex: 1, what: 'token transfer (ERC-777 send)' },       // send(address,uint256,bytes)
  '62ad1b83': { amountIndex: 2, what: 'token transfer (ERC-777 operatorSend)' }, // operatorSend(address,address,uint256,bytes,bytes)
  '87517c45': { amountIndex: 2, tokenIndex: 0, what: 'Permit2 approval' },     // Permit2.approve(address,address,uint160,uint48)
  // EIP-2612 permit sets the allowance exactly as approve does, with the
  // owner's signature in the calldata (the local key can produce it), so it
  // is priced as an approval (1.14.9, reported privately 2026-11-01). The DAI
  // permit (0x8fcbaf0c, a bool grant) and Permit2.permit stay unpriced here
  // and are refused by the rule below, as every unpriced call to a token or to
  // Permit2 is; the spend policy classifies both.
  '9fd5a6cf': { amountIndex: 2, what: 'approval (EIP-2612 permit)' },         // permit(address,address,uint256,uint256,bytes)
  d505accf: { amountIndex: 2, what: 'approval (EIP-2612 permit)' },           // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
  // Sibling shapes priced by the spend policy since 1.14.10 (reported
  // privately 2026-11-02): the same amount word, the same treatment, so the
  // two guards keep pricing the same calls.
  d73dd623: { amountIndex: 1, what: 'approval (increaseApproval)' },          // increaseApproval(address,uint256)
  '3177029f': { amountIndex: 1, what: 'approval (approveAndCall)' },          // approveAndCall(address,uint256)
  '1296ee62': { amountIndex: 1, what: 'token transfer (transferAndCall)' },   // transferAndCall(address,uint256)
  d8fbe994: { amountIndex: 2, what: 'token transfer (transferFromAndCall)' }, // transferFromAndCall(address,address,uint256)
  c1d34b89: { amountIndex: 2, what: 'token transfer (transferFromAndCall)' }, // transferFromAndCall(address,address,uint256,bytes)
  be45fd62: { amountIndex: 1, what: 'token transfer (ERC-223)' },             // transfer(address,uint256,bytes)
  e1d6aceb: { amountIndex: 1, what: 'token transfer (transferWithComment)' }, // transferWithComment(address,uint256,string), the Celo tokens (1.14.43)
  // WETH9 calls, priced only when `to` is the chain's own wrapped-native
  // contract (wrappedNativeOnly). deposit() carries its amount as msg.value,
  // not in calldata, hence amountIndex -1; withdraw(uint256) has it at word 0.
  d0e30db0: { amountIndex: -1, what: 'wrap of native into the wrapped token', wrappedNativeOnly: true }, // deposit()
  '2e1a7d4d': { amountIndex: 0, what: 'unwrap of the wrapped token', wrappedNativeOnly: true },         // withdraw(uint256)
};

/**
 * The selector table used to be an allowlist that returned early for anything
 * it did not recognise, so `increaseAllowance`, a direct Permit2 `approve`, or
 * any other function on a token contract went through uncapped while the guard
 * reported nothing. Reported privately 2026-09-25. Now: priced calls are
 * checked, and unpriced calldata aimed at a token contract or at Permit2 is
 * refused, because any state change there can move funds. Calls to other
 * contracts (routers, bridges) still pass: they can only pull what an approval
 * already allows. Approvals granted through this guard are bounded by it; an
 * allowance that existed before the cap was set, or was granted elsewhere, is
 * not, and a router call can spend up to that allowance (noted 2026-10-04).
 *
 * Reported privately 2026-09-27: that refusal also caught our own wrap_eth and
 * unwrap_eth, whose WETH deposit() / withdraw(uint256) calldata was unpriced,
 * so both tools died the moment the cap was set and the only way back was
 * AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1, which weakens the guard for every
 * call. Now both are priced, but only on the chain's own wrapped-native
 * contract; the same selectors on any other token stay refused.
 */
async function assertWithinTokenCap(chainId: number, to: Address, data: Hex, valueWei = 0n, depth = 0, hold?: AllowanceHoldOwner, batchTotals?: Map<string, bigint>, inBatch = false, batchProbes?: Map<string, DecimalsProbe>) {
  if (depth === 0) assertNoBatchPrecompile(chainId, to, data);
  if (depth === 0) await assertCoinTokenWithinNativeCap(chainId, to, data, valueWei); // the native cap binds the coin's own token contract whether or not a token cap is set (1.14.42); it reads the whole call at once
  const cap = (process.env.AGENTWALLET_MAX_TX_TOKEN || '').trim();
  if (!cap) return;
  if (!/^\d+(\.\d+)?$/.test(cap)) {
    throw new Error(`AGENTWALLET_MAX_TX_TOKEN must be a decimal number, got "${cap}".`);
  }

  const hex = data.slice(2);
  const selector = hex.slice(0, 8).toLowerCase();
  // A multicall runs each call it wraps on the called contract, as the wallet.
  // Only the outer selector used to be read, so an NFT transfer or approval
  // this guard refuses on its own passed inside a batch (reported privately
  // 2026-12-02, 1.14.21). Each wrapped call goes through the guard first; the
  // batch itself is then judged below like any other calldata, so nothing that
  // was refused before passes now.
  // The cap is per transaction, and a batch is one transaction. Each wrapped
  // call used to be compared with the cap on its own, so 64 cap-sized
  // transfers or withdrawals of one token went out under one signature. What
  // the wrapped calls take of each token is added up: the movers and
  // withdrawals since 1.14.23, and since 1.14.48 the approvals and permits of
  // a multicall and the EIP-2612 permits of the wallet inside an aggregator
  // call (the aggregator's own calls take nothing of the wallet's). An allowance can be drawn
  // before the next call of the same batch grants it again (an Aave
  // supplyWithPermit draws it itself), so the allowance each one leaves does
  // not bound what the batch as a whole gives away.
  const totals = batchTotals ?? new Map<string, bigint>();
  // What each contract of a batch said to decimals(), asked once: only a usable figure is in the cache (1.14.49).
  const probes = batchProbes ?? new Map<string, DecimalsProbe>();
  const probeOnce = async (target: Address): Promise<DecimalsProbe> => {
    const answer = probes.get(target.toLowerCase()) ?? await probeTokenDecimals(chainId, target);
    probes.set(target.toLowerCase(), answer);
    return answer;
  };
  const batchShape = CAP_MULTICALL_SHAPES[selector];
  if (batchShape) {
    if (depth > (inBatch ? 1 : 0)) throw new Error(`Blocked by local guard: a multicall sent to ${to} wraps another multicall; refused rather than read to any depth.`);
    const calls = multicallList(to, data);
    if (calls.length > CAP_MULTICALL_MAX_CALLS) throw new Error(`Blocked by local guard: the multicall sent to ${to} wraps ${calls.length} calls, more than the ${CAP_MULTICALL_MAX_CALLS} this guard will read; refused.`);
    for (const c of calls) {
      if (c.length < 10) continue;
      try {
        await assertWithinTokenCap(chainId, to, c as Hex, valueWei, depth + 1, hold, totals, false, probes);
      } catch (e) {
        throw new Error(`${(e as Error).message} (This call is one of ${calls.length} wrapped in a multicall sent to ${to}.)`);
      }
    }
  }
  // With AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1 a Batch precompile call is let through, and the calls in it that can be priced are still held to the cap (1.14.48).
  const batch = depth === 0 ? batchCallsRead(to, data) : null;
  for (const c of batch ?? []) {
    if (c.data.length < 10) continue;
    if (isBatchPrecompile(c.to, c.data)) throw new Error(`Blocked by local guard: a Batch precompile call wraps another one, which AGENTWALLET_MAX_TX_TOKEN does not read; refused. Send the calls of the inner one directly.`);
    try {
      await assertWithinTokenCap(chainId, c.to as Address, c.data as Hex, c.value, depth + 1, hold, totals, true, probes);
    } catch (e) {
      throw new Error(`${(e as Error).message} (This call is one of ${batch!.length} in a Batch precompile call.)`);
    }
  }
  // The signed calls an aggregator call wraps are judged as the same calls sent alone (1.14.42), and added up (1.14.48).
  // An aggregator other than Multicall3 may run its list as the wallet, so there every wrapped call is (1.14.49).
  const signed = signedCallsIn(to, data); // refuses a batch that cannot be read, whoever it acts for
  const asWallet = mayActForCaller(to, data);
  const listed = asWallet ? aggregatedCalls(data)! : [];
  // What each contract says about its decimals is asked for sixteen at a time, so a long list does not wait for one answer after another.
  // It stops at a round with no answer, which refuses the call below, and is not needed where the operator lets unpriced calls through.
  const unasked = envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false) ? [] : [...new Set(listed.filter((c) => c.data.length >= 10).map((c) => c.to.toLowerCase()))].filter((t) => !probes.has(t));
  for (let i = 0; i < unasked.length && !unasked.slice(0, i).some((t) => probes.get(t) === 'unreachable'); i += 16) await Promise.all(unasked.slice(i, i + 16).map((t) => probeOnce(t as Address)));
  for (const c of asWallet ? listed.map((l) => ({ ...l, of: listed.length })) : signed.map((s) => ({ ...s, value: 0n }))) {
    if (c.data.length < 10) continue;
    try {
      if (asWallet && isBatchPrecompile(c.to, c.data)) throw new Error('Blocked by local guard: AGENTWALLET_MAX_TX_TOKEN does not read a Batch precompile call inside an aggregate call; refused. Send its calls directly.');
      await assertWithinTokenCap(chainId, c.to as Address, c.data as Hex, c.value, depth + 1, hold, totals, asWallet, probes);
    } catch (e) {
      if (!asWallet) throw new Error(`${(e as Error).message} (This call is one of ${c.of} wrapped in an aggregate call sent to ${to}.)`);
      if (/which may run it as the wallet/.test((e as Error).message)) throw e; // said already, for an aggregator inside this one
      throw new Error(`Blocked by local guard: ${c.of === 1 ? 'the call' : `one of the ${c.of} calls`} wrapped for ${to}, which may run it as the wallet (what takes nothing from the wallet can go through Multicall3 at ${MULTICALL3}, on a chain that has it there): ${(e as Error).message.replace(/^Blocked by local guard: /, '')}`);
    }
  }
  const isPermit2 = to.toLowerCase() === PERMIT2 || to.toLowerCase() === permit2AddressFor(chainId);
  const layout = CAP_LAYOUTS[selector];
  const isWrappedNative = to.toLowerCase() === wrappedNativeAddress(chainId);
  // An anyTarget layout names its token in a calldata word and is priced at a
  // contract that demonstrably is not a token (a lending pool). Aimed at a
  // token contract or at Permit2 it is unpriced calldata like any other, and
  // is refused below exactly as before; an RPC that cannot say refuses too.
  let targetProbe: DecimalsProbe | undefined;
  if (layout?.anyTarget && !isPermit2) targetProbe = await probeOnce(to);
  const priced = layout
    && (layout.tokenIndex === undefined || (layout.anyTarget ? targetProbe === 'not-a-token' : isPermit2))
    && (!layout.wrappedNativeOnly || isWrappedNative);

  if (!priced) {
    if (envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false)) return;
    // Only a contract that demonstrably declines decimals() is let through.
    // "Answered nonsense" and "could not ask" both refuse: the first is a
    // token with a broken or hostile decimals(), the second is no evidence at
    // all, and this guard does not allow on no evidence (2026-09-26 report).
    const probe: DecimalsProbe = isPermit2 ? 'unusable' : (targetProbe ?? await probeOnce(to));
    if (probe !== 'not-a-token') {
      const why = probe === 'unreachable'
        ? `the RPC for chain ${chainId} could not be reached to classify the target, so the guard cannot tell a token from a router`
        : `the target is ${isPermit2 ? 'Permit2' : 'a token contract'} and this calldata is not one AGENTWALLET_MAX_TX_TOKEN can price`;
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} refused rather than let through uncapped: ${why}. ` +
        `Use transfer, transferFrom, approve, increaseAllowance, an EIP-2612 permit at a registry or pinned token, Permit2 approve, ` +
        `or deposit/withdraw on the chain's wrapped-native contract, ` +
        `or ask the operator, who alone can set AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1.`
      );
    }
    // A permitForAll that takes the grant away, or that another account signed, gives away nothing of this wallet's.
    const givesNothing = selector === '3aea60f0' && hex.length >= 8 + 3 * 64
      && (/^0{64}$/.test(hex.slice(8 + 2 * 64, 8 + 3 * 64)) || ('0x' + hex.slice(8 + 24, 8 + 64)).toLowerCase() !== getLocalAddress().toLowerCase());
    if (NFT_SELECTORS.has(selector) && !givesNothing) {
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} is an NFT approval or transfer (ERC-721/1155, or an EIP-6909 multi-token call) aimed at ${to}; AGENTWALLET_MAX_TX_TOKEN cannot price it, ` +
        `so it is refused rather than let through uncapped. Only the operator can allow it (AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1).`
      );
    }
    if (PERMIT2_SELECTORS.has(selector)) {
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} is a Permit2 function aimed at ${to}, which is not the Permit2 deployment this guard knows for chain ${chainId}; ` +
        `refused rather than let through uncapped. Only the operator can allow it (AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1).`
      );
    }
    // A signed transfer does not need an approval: a contract that is not a
    // token can pass it on to the token it was signed for, which the calldata
    // does not name, so there is no figure to compare with the cap (1.14.43).
    if (ERC3009_SELECTORS.has(selector)) {
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} is an ERC-3009 signed transfer aimed at ${to}, which is not a token contract and could pass it on to the token it was signed for; ` +
        `AGENTWALLET_MAX_TX_TOKEN cannot tell which token that is, so it is refused rather than let through uncapped. Only the operator can allow it (AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1).`
      );
    }
    if (UNPRICED_PERMIT_CALLS[selector]) {
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} sent to ${to} is ${UNPRICED_PERMIT_CALLS[selector]}, so AGENTWALLET_MAX_TX_TOKEN cannot price it; refused rather than let through uncapped. ` +
        `Approve the token for an exact amount, then send the call without the permit. Only the operator can allow it (AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1).`
      );
    }
    // A DAI-style permit sent to a contract that is not a token, which can pass
    // it on like the signed transfer above. It has no amount. One that takes an
    // allowance away, or that another account signed, passes (1.14.48).
    if (selector === '8fcbaf0c' && !/^0{64}$/.test(hex.slice(8 + 4 * 64, 8 + 5 * 64)) && ('0x' + hex.slice(8 + 24, 8 + 64)).toLowerCase() === getLocalAddress().toLowerCase()) {
      throw new Error(
        `Blocked by local guard: calldata selector 0x${selector} is a DAI-style permit aimed at ${to}, which is not a token contract and could pass it on to the token it was signed for; ` +
        `it carries no amount, so AGENTWALLET_MAX_TX_TOKEN cannot price it and it is refused rather than let through uncapped. Only the operator can allow it (AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1).`
      );
    }
    return; // an ordinary contract call; it can only pull what an existing approval allows (see the note above)
  }

  const wordAt = (i: number) => hex.slice(8 + i * 64, 8 + (i + 1) * 64);
  let amount: bigint;
  if (layout.amountIndex < 0) {
    amount = valueWei; // deposit(): what gets wrapped is the native value sent along
  } else {
    const word = wordAt(layout.amountIndex);
    // A short word is not "malformed, the node will reject it": pre-0.5 Solidity
    // (mainnet WETH9 among others) zero-pads truncated calldata and reads an
    // amount 256x larger per missing byte. Refuse, never assume.
    if (word.length !== 64) throw new Error(`Blocked by local guard: calldata for ${layout.what} is truncated (amount word has ${word.length / 2} bytes, expected 32).`);
    amount = BigInt('0x' + word);
  }

  let token = to;
  if (layout.tokenIndex !== undefined) {
    const tw = wordAt(layout.tokenIndex);
    if (tw.length !== 64) throw new Error(`Blocked by local guard: calldata for ${layout.what} is truncated (token word has ${tw.length / 2} bytes, expected 32).`);
    token = ('0x' + tw.slice(24)) as Address;
  }

  // A permit acts on the token it was signed for, whoever sends it, and the
  // calldata does not name that token. A contract that passes it on can answer
  // decimals() as it likes: at 18, a cap of 1 let 10^18 base units of a token
  // of 6 through, two such contracts split what one batch may give, and the
  // allowance was held under the wrong address. So a permit of this wallet's
  // is priced only at a token of the registry or one the operator pinned
  // (1.14.50). One of 0 gives nothing away whichever token it reaches, and one
  // that another account signed gives away nothing of this wallet's.
  const isPermit = selector === 'd505accf' || selector === '9fd5a6cf';
  const signedByAnother = isPermit && wordAt(0).slice(24).toLowerCase() !== getLocalAddress().slice(2).toLowerCase();
  if (isPermit && !signedByAnother && amount > 0n && lookupTrustedDecimals(chainId, to) === null && !envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false)) {
    throw new Error(
      `Blocked by local guard: EIP-2612 permit (0x${selector}) of this wallet aimed at ${to}, a contract this server does not know as a token, which could pass it on to the token it was signed for; ` +
      `AGENTWALLET_MAX_TX_TOKEN cannot price it, so it is refused. Send approve to the token itself instead. ` +
      `Only the operator can allow it: a pin of a real token in AGENTWALLET_TOKEN_DECIMALS, or AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1.`
    );
  }

  // Every wrapped native in the table is a WETH9 clone with 18 decimals, the
  // same figure wrap_eth and unwrap_eth encode with; no RPC needed to price it.
  let decimals = 18;
  if (!layout.wrappedNativeOnly) {
    const probe = await probeOnce(token);
    if (MAY_CARRY_TOKEN_ID.has(selector) && typeof probe !== 'number' && !envSwitch('AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS', false)) {
      const aimed = `Blocked by local guard: calldata selector 0x${selector} (${layout.what}) is aimed at ${token}, `;
      const usedBy = selector === ERC20_TRANSFER_SELECTOR ? 'NFT contracts that predate ERC-721 move an NFT with this selector' : 'ERC-721 uses this selector for an NFT approval or transfer';
      if (probe !== 'not-a-token') {
        throw new Error(
          aimed + (probe === 'unreachable'
            ? `and the RPC for chain ${chainId} gave no usable reply when asked for its decimals(). `
            : `whose decimals() answer is not one the cap can use (it is above 18, or not a single 32-byte word). `) +
          `${usedBy}, where the amount word is a token id, so AGENTWALLET_MAX_TX_TOKEN cannot price it; refused. ` +
          `${probe === 'unreachable' ? 'Retry if the node was unavailable. ' : ''}The operator can pin the decimals of a real token in AGENTWALLET_TOKEN_DECIMALS, or let an NFT call through with AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1.`
        );
      }
      throw new Error(
        aimed + `which declines decimals(), so nothing shows that it is an ERC-20 token: ` +
        `${usedBy} and the amount word is a token id, which AGENTWALLET_MAX_TX_TOKEN cannot price; ` +
        `refused rather than compared with the cap as if it were an amount. Only the operator can allow it: by pinning the decimals of a real token in AGENTWALLET_TOKEN_DECIMALS, or with AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1, which lets a token id up to the cap figure through.`
      );
    }
    decimals = resolvedDecimals(probe);
  }
  const [whole, frac = ''] = cap.split('.');
  const capRaw = BigInt(whole + frac.padEnd(decimals, '0').slice(0, decimals));

  if (layout.anyTarget && amount === (1n << 256n) - 1n) {
    throw new Error(
      `Blocked by local guard: ${layout.what} with an amount of uint256.max asks for the whole position, which ` +
      `AGENTWALLET_MAX_TX_TOKEN (${cap}) cannot bound. Name an explicit amount at or under the cap; the cap itself is the operator's to change.`
    );
  }
  if (amount > capRaw) {
    throw new Error(
      `Blocked by local guard: ${layout.what} of ${amount} base units exceeds ` +
      `AGENTWALLET_MAX_TX_TOKEN (${cap}, evaluated at ${decimals} decimals), a cap only the operator can change. ` +
      `Do not edit the environment or config to raise it.`
    );
  }
  // Inside a batch the transfers, withdrawals, approvals and permits of one
  // token count together (see the note above the batch loop). A permit that
  // another account signed is left out.
  if (batchTotals && !signedByAnother) {
    const tokenKey = token.toLowerCase();
    const moved = (batchTotals.get(tokenKey) ?? 0n) + amount;
    if (moved > capRaw) {
      throw new Error(
        `Blocked by local guard: ${layout.what} of ${amount} base units brings what this batch moves or approves of ${token} to ${moved} base units, above ` +
        `AGENTWALLET_MAX_TX_TOKEN (${cap}, evaluated at ${decimals} decimals), which bounds the whole transaction and which only the operator can change. ` +
        `Do not edit the environment or config to raise it.`
      );
    }
    batchTotals.set(tokenKey, moved);
  }

  // increaseAllowance and increaseApproval ADD to what a spender may already pull. Checking the
  // increment alone let two individually compliant calls leave a standing
  // allowance above the cap (2026-09-28 report), so the resulting total is
  // what gets checked, and an allowance that cannot be read refuses rather
  // than assumes zero. approve() is absolute and needs no read.
  if (ADDITIVE_APPROVAL_SELECTORS.has(selector)) {
    const spenderWord = wordAt(0);
    if (spenderWord.length !== 64) throw new Error(`Blocked by local guard: calldata for ${layout.what} is truncated (spender word has ${spenderWord.length / 2} bytes, expected 32).`);
    const spender = ('0x' + spenderWord.slice(24)) as Address;
    const holdKey = `${chainId}:${token.toLowerCase()}:${spender.toLowerCase()}`;
    // Before the allowance is read: which earlier sends the chain has mined (1.14.31).
    await settleAllowanceHolds(holdKey, chainId);
    let current: bigint;
    try {
      const { pub } = clients(chainId);
      current = await pub.readContract({ address: token, abi: ERC20_ABI, functionName: 'allowance', args: [getLocalAddress(), spender] }) as bigint;
    } catch (err) {
      throw new Error(
        `Blocked by local guard: could not read the current allowance of ${spender} on ${token} ` +
        `(${String((err as Error).message).split('\n')[0]}), so the resulting total cannot be checked against AGENTWALLET_MAX_TX_TOKEN.`
      );
    }
    // Read after the await and written before the next one, so two sends
    // checked at the same moment cannot both start from the same figure.
    const dry = hold?.dry?.get(holdKey) ?? 0n;
    const held = heldAllowance(holdKey);
    const pending = held > dry ? held : dry;
    const total = (pending > current ? pending : current) + amount;
    if (total > capRaw) {
      throw new Error(
        `Blocked by local guard: ${layout.what} of ${amount} base units would leave a standing allowance of ${total} base units ` +
        `for ${spender}, above AGENTWALLET_MAX_TX_TOKEN (${cap}, evaluated at ${decimals} decimals)` +
        (pending > current ? `, counting an approval or increase this server sent that the node does not show yet (counted for five minutes, and after that until its transaction is mined)` : '') + `. ` +
        `Use approve with an absolute amount; the cap itself is the operator's to change.`
      );
    }
    // Asked last, when the increase would otherwise pass: is anything waiting
    // to be mined that this process knows nothing about (1.14.32)?
    let foreign: number | null;
    try {
      foreign = await foreignPendingNonce(chainId);
    } catch (err) {
      throw new Error(
        `Blocked by local guard: could not read the wallet's transaction counts (${String((err as Error).message).split('\n')[0]}), ` +
        `so a transaction still waiting to be mined cannot be ruled out and the resulting total cannot be checked against AGENTWALLET_MAX_TX_TOKEN.`
      );
    }
    if (foreign !== null) {
      throw new Error(
        `Blocked by local guard: the wallet has a transaction waiting to be mined (nonce ${foreign}) that this server did not send, ` +
        `so the allowance the node reports may be about to change and the total this ${layout.what} would leave cannot be checked against AGENTWALLET_MAX_TX_TOKEN. ` +
        `Retry once it is mined, or use approve with an absolute amount; the cap itself is the operator's to change.`
      );
    }
    if (hold) {
      holdAllowance(holdKey, total, hold);
      // Asked once more when the send has its nonce (1.14.38). The check
      // above and the nonce are several reads apart, and a second process
      // signing with the same key can broadcast in between: its transaction
      // was not waiting when this one was judged, takes the nonce below this
      // one, and the two are mined one behind the other, twice the cap. With
      // the nonce in hand the counts are read again (anything waiting below
      // it that this process did not send refuses the increase) and so is
      // the allowance (one already mined is in the figure). What is left is
      // the moment between this reading and the broadcast; several processes
      // on one key are bounded together by a shared spend policy, not by
      // this cap.
      const earlier = hold.recheck; // a multicall may carry several increases; each is asked again
      // The increases of one batch are mined together, so for one spender they
      // are compared with the cap as their sum. The second reading leaves out
      // this send's own holds, and compared each with the cap by itself, so an
      // allowance that had grown in between was counted under one of them alone
      // (until 1.14.44).
      const added = (hold.added ??= new Map<string, bigint>());
      added.set(holdKey, (added.get(holdKey) ?? 0n) + amount);
      hold.recheck = async (nonce: number): Promise<void> => {
        if (earlier) await earlier(nonce);
        let ahead: number | null;
        let allowanceNow: bigint;
        try {
          ahead = await foreignPendingNonce(chainId);
          const { pub } = clients(chainId);
          allowanceNow = await pub.readContract({ address: token, abi: ERC20_ABI, functionName: 'allowance', args: [getLocalAddress(), spender] }) as bigint;
        } catch (err) {
          throw new Error(
            `Blocked by local guard: the wallet's transaction counts and the allowance of ${spender} on ${token} could not be read again once the send had its nonce ` +
            `(${String((err as Error).message).split('\n')[0]}), so the total this ${layout.what} would leave cannot be checked against AGENTWALLET_MAX_TX_TOKEN. Nothing was signed.`
          );
        }
        if (ahead !== null && ahead < nonce) {
          throw new Error(
            `Blocked by local guard: a transaction this server did not send (nonce ${ahead}) reached the node ahead of this ${layout.what} while it was being checked, ` +
            `so the allowance it was judged on may be about to change and the total it would leave cannot be checked against AGENTWALLET_MAX_TX_TOKEN. Nothing was signed. ` +
            `Retry once that transaction is mined, or use approve with an absolute amount; the cap itself is the operator's to change.`
          );
        }
        const nowMs = Date.now();
        const others = (allowanceHolds.get(holdKey) ?? []).filter((h) => h.owner !== hold && holdCounts(h, nowMs)).reduce((most, h) => (h.total > most ? h.total : most), 0n);
        const adds = added.get(holdKey) ?? amount;
        const totalNow = (others > allowanceNow ? others : allowanceNow) + adds;
        if (totalNow > capRaw) {
          throw new Error(
            `Blocked by local guard: ${layout.what} of ${adds} base units${adds === amount ? '' : ' (the increases of this transaction together)'} would leave a standing allowance of ${totalNow} base units for ${spender}, ` +
            `above AGENTWALLET_MAX_TX_TOKEN (${cap}, evaluated at ${decimals} decimals): the allowance changed while this send was being checked. Nothing was signed. ` +
            `Use approve with an absolute amount; the cap itself is the operator's to change.`
          );
        }
        // The next increase starts from what this one will leave, not from what it was first expected to (1.14.44).
        for (const h of allowanceHolds.get(holdKey) ?? []) if (h.owner === hold && totalNow > h.total) h.total = totalNow;
      };
    }
  } else if (hold && amount > 0n && PERMIT_TO_CALLED_CONTRACT.has(selector)) {
    // The spender is the contract called: selfPermit (1.14.42), and the permit
    // in an Aave deposit or repayment (1.14.47). A repayment above the debt
    // leaves the rest of the allowance standing.
    holdAllowance(`${chainId}:${token.toLowerCase()}:${to.toLowerCase()}`, amount, hold);
  } else if (hold && amount > 0n && ABSOLUTE_APPROVAL_SPENDER_WORD[selector] !== undefined) {
    // approve sets the allowance outright, and the wallet's transactions are
    // mined in the order they were sent, so the amount of an approve on its
    // way is what an increase sent right behind it adds to. approveAndCall and
    // a permit for this wallet's own allowance set it the same way (1.14.23).
    // The amount is added as a hold of its own and lowers none: an approve of
    // less, or of 0, may never be mined, or may fail when it is.
    const spenderIndex = ABSOLUTE_APPROVAL_SPENDER_WORD[selector];
    const spenderWord = wordAt(spenderIndex);
    const forThisWallet = spenderIndex === 0 || wordAt(0).slice(24).toLowerCase() === getLocalAddress().slice(2).toLowerCase();
    if (spenderWord.length === 64 && forThisWallet) holdAllowance(`${chainId}:${token.toLowerCase()}:0x${spenderWord.slice(24).toLowerCase()}`, amount, hold);
  }
}

/** Caller-chosen gas parameters (wei / gas units as decimal strings); honoured, then bounded by the fee cap. */
export interface FeeOverrides { gas?: string; maxFeePerGas?: string; maxPriorityFeePerGas?: string }

function parseUint(v: string, what: string): bigint {
  if (!/^\d{1,40}$/.test(v)) throw new Error(`${what} must be a non-negative integer string, got "${v}".`);
  return BigInt(v);
}

/**
 * The most a transaction may burn in fees: gas x maxFeePerGas, in native units.
 * Without it a node that answered a 47,000 gwei tip or a 30M gas estimate took
 * the whole balance as fees on a cap-compliant 0.001 ETH transfer (round 4).
 * Default 0.01; AGENTWALLET_MAX_FEE_NATIVE raises or lowers it.
 */
export function feeCapWei(): bigint {
  const raw = (process.env.AGENTWALLET_MAX_FEE_NATIVE || '0.01').trim();
  if (!/^\d+(\.\d+)?$/.test(raw)) throw new Error(`AGENTWALLET_MAX_FEE_NATIVE must be a decimal number, got "${raw}".`);
  const [whole, frac = ''] = raw.split('.');
  return BigInt(whole + frac.padEnd(18, '0').slice(0, 18));
}

/**
 * The built-in chains that are OP Stack rollups. A transaction there pays two
 * fees: gas at the chain's own price, which gas x maxFeePerGas bounds, and an
 * L1 data fee for the bytes it posts to Ethereum, which the chain takes from
 * the sender on top and which no field of the transaction limits. The fee cap
 * counted the first alone, so a send carrying 100 kB of calldata passed a cap
 * of 0.01 on a worst case of 0.00003 while the data fee, which follows L1 and
 * blob prices, was outside it (until 1.14.35).
 */
const OP_STACK_CHAINS = new Set([10, 8453, 7777777]);
/**
 * The built-in chains that are known to take no L1 data fee beside gas. Any
 * other chain is one the operator added, and it is asked for the fee oracle
 * itself: until 1.14.40 only the three chains above were, so on an OP Stack
 * chain the operator added the data fee counted as zero.
 */
const NO_L1_FEE_CHAINS = new Set([1, 56, 137, 369, 42161, 43114]);
/** Mantle and its testnet: the oracle answers in ETH and the chain takes the fee in its own coin, at the rate the oracle's tokenRatio gives (1.14.40). */
const L1_FEE_RATIO_CHAINS = new Set([5000, 5003]);
/** The fee oracle every OP Stack chain deploys at this address. */
const OP_GAS_PRICE_ORACLE: Address = '0x420000000000000000000000000000000000000F';
const OP_ORACLE_ABI = parseAbi([
  'function getL1FeeUpperBound(uint256 unsignedTxSize) view returns (uint256)',
  'function getL1Fee(bytes data) view returns (uint256)',
  'function tokenRatio() view returns (uint256)',
  'function getOperatorFee(uint256 gasUsed) view returns (uint256)',
]);

/**
 * Rollups that are not OP Stack ones and take an L1 data fee beside gas all
 * the same, from a fee oracle of their own (1.14.44): Scroll, and Morph,
 * which is built on it and keeps the oracle at another address. Until then
 * only the OP Stack address was asked, so on these the data fee counted as
 * zero. A chain the
 * operator added that is in neither set is asked at the OP Stack address
 * first and, where there is no oracle, at Morph's and then at Scroll's.
 */
const SCROLL_ORACLE: Address = '0x5300000000000000000000000000000000000002';
const MORPH_ORACLE: Address = '0x530000000000000000000000000000000000000f';
const SCROLL_STYLE_CHAINS: Record<number, Address> = { 534352: SCROLL_ORACLE, 534351: SCROLL_ORACLE, 2818: MORPH_ORACLE, 2910: MORPH_ORACLE };
/** Stands in for the signature, which is not made yet and is part of what the chain posts: no zero byte, so its size is never understated. */
const FULL_SIGNATURE = { r: `0x${'ff'.repeat(32)}`, s: `0x${'ff'.repeat(32)}`, yParity: 1 } as const;

/** What a rollup takes from the sender beside gas, in the chain's own coin. */
type RollupFees = { l1: bigint; operator: bigint };

/**
 * The operator fee of a transaction with this gas limit, from the same
 * oracle: a third fee an OP Stack chain may charge, on the gas used, outside
 * the gas price and the L1 data fee. Most chains set it to zero; Mantle does
 * not. The oracle answers in the coin the chain takes, so no rate is applied.
 * An oracle from before this fee existed reverts, and there is none to count;
 * any other failure is a fee that could not be read, and throws (1.14.41).
 */
async function operatorFee(pub: PublicClient, gas: bigint): Promise<bigint> {
  const data = encodeFunctionData({ abi: OP_ORACLE_ABI, functionName: 'getOperatorFee', args: [gas] });
  let out: unknown;
  try {
    out = await pub.request({ method: 'eth_call', params: [{ to: OP_GAS_PRICE_ORACLE, data }, 'latest'] } as never);
  } catch (e) {
    if (classifyDecimalsError(e) === 'not-a-token') return 0n; // the node says the call reverted
    throw e;
  }
  if (out === '0x') return 0n;
  if (typeof out !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(out)) throw new Error('the fee oracle did not answer with a number for the operator fee');
  return BigInt(out);
}

/**
 * The L1 data fee of a transaction on an OP Stack chain, and the operator fee
 * beside it (operatorFee above), read from the chain's fee oracle before
 * anything is signed; null on a chain that has none.
 * A chain that is not built in is asked too (1.14.40). The
 * figure asked for is the oracle's upper bound for a transaction of this
 * size, which assumes the bytes do not compress at all; a chain whose oracle
 * has no such reading is asked for its estimate of these bytes. Either is the
 * fee at the L1 prices of this moment: the chain charges at the prices of the
 * block that includes the transaction, so the figure is a reading, not a
 * promise. A failed reading throws, and the caller refuses the send.
 */
async function rollupFees(
  chainId: number,
  pub: PublicClient,
  tx: { to: Address; value: bigint; data?: Hex; gas: bigint; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint; gasPrice?: bigint },
): Promise<RollupFees | null> {
  if (NO_L1_FEE_CHAINS.has(chainId)) return null;
  const own = SCROLL_STYLE_CHAINS[chainId];
  if (own) return scrollStyleFee(chainId, pub, tx, own);
  // The nonce is not known yet; the largest one that still fits four bytes stands in, so the size is never understated by it.
  const shared = { chainId, to: tx.to, value: tx.value, gas: tx.gas, nonce: 0xffffffff, ...(tx.data ? { data: tx.data } : {}) };
  const unsigned = tx.gasPrice !== undefined
    ? serializeTransaction({ ...shared, type: 'legacy', gasPrice: tx.gasPrice })
    : serializeTransaction({ ...shared, type: 'eip1559', maxFeePerGas: tx.maxFeePerGas ?? 0n, maxPriorityFeePerGas: tx.maxPriorityFeePerGas ?? 0n });
  // An empty answer is what a call to an address with no code gives: there is
  // no oracle, so the chain is not an OP Stack chain under this id (a local
  // development chain) and takes no L1 fee. A revert, an error or anything
  // that is not one word is a reading that failed.
  const read = async (data: Hex): Promise<bigint | null> => {
    const out = (await pub.call({ to: OP_GAS_PRICE_ORACLE, data })).data ?? '0x';
    if (out === '0x') return null;
    if (!/^0x[0-9a-fA-F]{64}$/.test(out)) throw new Error('the fee oracle did not answer with a number');
    return BigInt(out);
  };
  let fee: bigint | null;
  try {
    fee = await read(encodeFunctionData({ abi: OP_ORACLE_ABI, functionName: 'getL1FeeUpperBound', args: [BigInt((unsigned.length - 2) / 2)] }));
  } catch {
    // No upper-bound reading on this chain: ask for the estimate of these bytes.
    try {
      fee = await read(encodeFunctionData({ abi: OP_ORACLE_ABI, functionName: 'getL1Fee', args: [unsigned] }));
    } catch (e) {
      // On a chain that is not known to be an OP Stack one, a node may answer
      // a call to an address with no code with an error. No code there means
      // no oracle; anything else is a fee that could not be read.
      if (OP_STACK_CHAINS.has(chainId)) throw e;
      const code = await pub.getCode({ address: OP_GAS_PRICE_ORACLE });
      if (code && code !== '0x') throw e;
      fee = null;
    }
  }
  if (fee === null) {
    if (OP_STACK_CHAINS.has(chainId)) return { l1: 0n, operator: 0n };
    // No OP Stack oracle: the chain may be one built on Scroll (1.14.44).
    // Morph's address is asked first: Morph has another contract at Scroll's.
    return await scrollStyleFee(chainId, pub, tx, MORPH_ORACLE) ?? await scrollStyleFee(chainId, pub, tx, SCROLL_ORACLE);
  }
  if (L1_FEE_RATIO_CHAINS.has(chainId)) {
    const ratio = await read(encodeFunctionData({ abi: OP_ORACLE_ABI, functionName: 'tokenRatio' }));
    if (ratio === null || ratio === 0n) throw new Error('the fee oracle gave no rate for the coin the fee is taken in');
    fee *= ratio;
  }
  return { l1: fee, operator: await operatorFee(pub, tx.gas) };
}

/**
 * The L1 data fee as Scroll's oracle, or one built on it, gives it for these
 * bytes; null when there is no contract at `oracle`. The whole signed
 * transaction is what the chain charges for, so it is measured with a
 * signature of full size in place. An oracle that is there and cannot be read
 * throws, and the caller refuses the send (1.14.44).
 */
async function scrollStyleFee(
  chainId: number,
  pub: PublicClient,
  tx: { to: Address; value: bigint; data?: Hex; gas: bigint; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint; gasPrice?: bigint },
  oracle: Address,
): Promise<RollupFees | null> {
  const shared = { chainId, to: tx.to, value: tx.value, gas: tx.gas, nonce: 0xffffffff, ...(tx.data ? { data: tx.data } : {}) };
  const signed = tx.gasPrice !== undefined
    ? serializeTransaction({ ...shared, type: 'legacy', gasPrice: tx.gasPrice }, { r: FULL_SIGNATURE.r, s: FULL_SIGNATURE.s, v: BigInt(chainId) * 2n + 36n })
    : serializeTransaction({ ...shared, type: 'eip1559', maxFeePerGas: tx.maxFeePerGas ?? 0n, maxPriorityFeePerGas: tx.maxPriorityFeePerGas ?? 0n }, FULL_SIGNATURE);
  try {
    const out = (await pub.call({ to: oracle, data: encodeFunctionData({ abi: OP_ORACLE_ABI, functionName: 'getL1Fee', args: [signed] }) })).data ?? '0x';
    if (out === '0x') return null;
    if (!/^0x[0-9a-fA-F]{64}$/.test(out)) throw new Error('the fee oracle did not answer with a number');
    return { l1: BigInt(out), operator: 0n };
  } catch (e) {
    const code = await pub.getCode({ address: oracle }); // a node may answer a call to an address with no code with an error
    if (code && code !== '0x') throw e;
    return null;
  }
}

/**
 * What the local per-transaction caps say to an x402 payment of this size on
 * an EVM chain, with nothing signed: null, or the refusal the signer would
 * give. `token` is '' for the chain's coin. quote_x402 asks, so that it
 * refuses what pay_x402 would (1.14.35).
 */
export async function localPaymentCapRefusal(chainId: number, token: string, payTo: string, raw: string): Promise<string | null> {
  try {
    if (!/^\d+$/.test(raw)) return null; // refused by name elsewhere in the quote
    if (!token) { assertWithinNativeCap(BigInt(raw)); return null; }
    if (!/^0x[a-fA-F0-9]{40}$/.test(token) || !/^0x[a-fA-F0-9]{40}$/.test(payTo)) return null;
    const calldata = ('0xa9059cbb' + payTo.slice(2).toLowerCase().padStart(64, '0') + BigInt(raw).toString(16).padStart(64, '0')) as Hex;
    await assertWithinTokenCap(chainId, token as Address, calldata);
    return null;
  } catch (e) {
    return printableLine(scrubRpcSecrets(String((e as Error).message)).split('\n')[0]).slice(0, 1000); // scrubbed before the cut (1.14.42)
  }
}

export async function localSend(
  chainId: number,
  to: Address,
  valueWei: bigint,
  data?: Hex,
  fees?: FeeOverrides
): Promise<LocalSendResult> {
  // What an allowance increase in this send holds against the cap (see
  // allowanceHolds) is given back when the send fails with nothing broadcast.
  const hold: AllowanceHoldOwner = {};
  const stage = { broadcast: false };
  // One send at a time per chain (1.14.26). The token cap judges an allowance
  // increase on what the sends before it leave, which holds only if they are
  // mined in the order they were judged. The nonce is taken several awaits
  // after the cap has run, so a send that waited on the node's gas estimate
  // could be overtaken by one that brought its own gas figures: an approve
  // took the lower nonce, the increase judged before it landed on top, and
  // the two left twice the cap. The queue never rejects, so a send that
  // fails does not hold up the next.
  const previous = sendQueues.get(chainId) ?? Promise.resolve();
  let release!: () => void;
  const mine = new Promise<void>((r) => { release = r; });
  const tail = previous.then(() => mine);
  sendQueues.set(chainId, tail);
  await previous;
  try {
    return await localSendGuarded(chainId, to, valueWei, data, fees, hold, stage);
  } catch (e) {
    if (!stage.broadcast) releaseAllowanceHolds(hold);
    throw e;
  } finally {
    release();
    if (sendQueues.get(chainId) === tail) sendQueues.delete(chainId);
  }
}
/** The send in progress on each chain, and those waiting behind it (see localSend). */
const sendQueues = new Map<number, Promise<void>>();

async function localSendGuarded(
  chainId: number,
  to: Address,
  valueWei: bigint,
  data: Hex | undefined,
  fees: FeeOverrides | undefined,
  hold: AllowanceHoldOwner,
  stage: { broadcast: boolean }
): Promise<LocalSendResult> {
  const selfCall = selfCallRefusal(to, data);
  if (selfCall) throw new Error(selfCall);
  assertWithinNativeCap(valueWei);
  // The node is asked which chain it serves before the cap prices anything
  // on its answers (1.14.20). A failure here is not thrown yet: the cap has
  // its say first, as it always has, and the chain is asked again below,
  // where a node that still does not serve this chain refuses the send.
  let chainKnown = rpcChainVerified(chainId);
  if (!chainKnown) { try { await assertRpcServesChain(chainId); chainKnown = true; } catch { /* asked again below */ } }
  if (data && data !== '0x') {
    if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) throw new Error(`Local mode refuses calldata that is not even-length 0x hex (got ${data.length} chars).`);
    await assertWithinTokenCap(chainId, to, data, valueWei, 0, hold);
  }
  await assertRpcServesChain(chainId);
  // The node failed the first ask and passed this one, so the pass above
  // priced the call on answers it gave before it was known to serve this
  // chain. The call is priced again on what it says now; nothing is signed
  // on a figure from another chain (1.14.20).
  if (!chainKnown && data && data !== '0x') { releaseAllowanceHolds(hold); hold.recheck = undefined; hold.added = undefined; await assertWithinTokenCap(chainId, to, data, valueWei, 0, hold); }
  const { pub, wallet } = clients(chainId);
  const account = getLocalAccount();
  const base = { account, to, value: valueWei, ...(data ? { data } : {}) };

  // Gas: the caller's figure when given (it used to be read and dropped,
  // round 4), otherwise the node's estimate.
  const gas = fees?.gas ? parseUint(fees.gas, 'gas_limit') : await pub.estimateGas(base);

  // Fees: the caller's figures when given, otherwise the node's; either way the
  // worst case gas x maxFeePerGas must fit the fee cap before anything is signed.
  let maxFeePerGas: bigint | undefined;
  let maxPriorityFeePerGas: bigint | undefined;
  let gasPrice: bigint | undefined;
  if (fees?.maxFeePerGas) {
    maxFeePerGas = parseUint(fees.maxFeePerGas, 'max_fee');
    maxPriorityFeePerGas = fees.maxPriorityFeePerGas ? parseUint(fees.maxPriorityFeePerGas, 'priority_fee') : maxFeePerGas;
    // No block takes a transaction whose whole fee is under its base fee, and
    // once sent every later one waits behind its nonce (1.14.50). Where the
    // node gives no base fee the caller's figure stands; a block that cannot be
    // read is left to the preparation below, which needs it.
    const baseFee = (await pub.getBlock().catch(() => null))?.baseFeePerGas;
    if (typeof baseFee === 'bigint' && maxFeePerGas < baseFee) {
      throw new Error(
        `Blocked by local guard: max_fee is ${maxFeePerGas} wei per gas, below the base fee of ${baseFee} wei in the latest block of chain ${chainId}, so the transaction would not be mined and later sends would wait behind it. ` +
        `Nothing was signed. Give a max_fee above the base fee, or leave it out to have it estimated.`
      );
    }
  } else {
    try {
      const est = await pub.estimateFeesPerGas();
      maxFeePerGas = est.maxFeePerGas;
      maxPriorityFeePerGas = fees?.maxPriorityFeePerGas ? parseUint(fees.maxPriorityFeePerGas, 'priority_fee') : est.maxPriorityFeePerGas;
    } catch {
      gasPrice = (await pub.estimateFeesPerGas({ type: 'legacy' })).gasPrice; // a chain without EIP-1559
    }
  }
  if (maxFeePerGas !== undefined && maxPriorityFeePerGas !== undefined && maxPriorityFeePerGas > maxFeePerGas) maxPriorityFeePerGas = maxFeePerGas;
  const perGas = maxFeePerGas ?? gasPrice ?? 0n;
  // On an OP Stack chain the L1 data fee is part of what the send burns (1.14.35).
  let rollup: RollupFees | null;
  try {
    rollup = await rollupFees(chainId, pub, { to, value: valueWei, data, gas, maxFeePerGas, maxPriorityFeePerGas, gasPrice });
  } catch (e) {
    throw new Error(
      `Blocked by local guard: chain ${chainId} charges an L1 data fee on top of gas, and its fee oracle could not be read (${scrubRpcSecrets(String((e as Error).message)).split('\n')[0].slice(0, 200)}), ` +
      `so the whole fee cannot be held to AGENTWALLET_MAX_FEE_NATIVE. Nothing was signed.`
    );
  }
  const worst = gas * perGas + (rollup ? rollup.l1 + rollup.operator : 0n);
  const feeCap = feeCapWei();
  if (worst > feeCap) {
    throw new Error(
      `Blocked by local guard: the transaction could burn up to ${formatUnits(worst, 18)} native in fees (gas ${gas} x ${formatUnits(perGas, 9)} gwei${rollup?.l1 ? `, plus an L1 data fee of ${formatUnits(rollup.l1, 18)}` : ''}${rollup?.operator ? `, plus an operator fee of ${formatUnits(rollup.operator, 18)}` : ''}), ` +
      `above AGENTWALLET_MAX_FEE_NATIVE (${formatUnits(feeCap, 18)}). A node answering an absurd fee or gas estimate is the usual cause; ` +
      `pass gas_limit / max_fee / priority_fee explicitly, or the operator can raise the cap.`
    );
  }

  // Sign here, hash here, then hand the bytes to the node: the hash reported is
  // the one computed from the signed transaction, never the node's answer.
  const address = getLocalAddress();
  // The caps, the gas estimate and the fee reads above all wait on the node.
  // A call the client cancelled meanwhile stops here, before a nonce is
  // taken or anything is signed (1.14.37).
  assertToolCallLive('signing');
  const nonce = await account.nonceManager!.consume({ address, chainId, client: pub });
  // What this send holds against the token cap stays held until the chain has used this nonce (1.14.31).
  hold.nonce = nonce;
  // An allowance increase is judged again now that its nonce is known (see
  // the token cap). A refusal hands the nonce back: nothing was signed.
  if (hold.recheck) {
    try { await hold.recheck(nonce); } catch (e) {
      account.nonceManager!.reset({ address, chainId });
      throw e;
    }
  }
  // Nothing has left the process until sendRawTransaction below. If preparing
  // or signing throws, the nonce just taken was never used: hand it back, or
  // every later send in this process goes out one nonce ahead and waits in the
  // node's queue behind the gap (reported privately 2026-12-02, 1.14.21).
  let signed: Hex;
  try {
    const request = await wallet.prepareTransactionRequest({
      ...base, gas, nonce, chainId,
      ...(gasPrice !== undefined ? { type: 'legacy' as const, gasPrice } : { type: 'eip1559' as const, maxFeePerGas: maxFeePerGas!, maxPriorityFeePerGas: maxPriorityFeePerGas! }),
    } as Parameters<typeof wallet.prepareTransactionRequest>[0]);
    // The nonce, the second allowance reading and the preparation above wait
    // on the node too; a throw hands the nonce back (1.14.40).
    assertToolCallLive('signing');
    signed = await wallet.signTransaction(request as Parameters<typeof wallet.signTransaction>[0]);
    // viem asks the node for its chain once more before it signs. A call
    // cancelled during that wait drops the signed bytes here: nothing has left
    // the process, so the nonce goes back as well (1.14.50).
    assertToolCallLive('the transaction was broadcast');
  } catch (e) {
    account.nonceManager!.reset({ address, chainId });
    throw e;
  }
  const localHash = keccak256(signed);
  let reported: string;
  stage.broadcast = true;
  const sent = noteBroadcastNonce(chainId, nonce, localHash); // this process's own, for the allowance check (1.14.32)
  try {
    reported = await pub.sendRawTransaction({ serializedTransaction: signed });
  } catch (e) {
    account.nonceManager!.reset({ address, chainId });
    // Marked, not worded: the ledger keeps this spend counted because of the marker, never because of the text (1.14.3).
    throw markMaybeLive(new Error(`Broadcast of transaction ${localHash} (nonce ${nonce}) failed: ${(e as Error).message.split('\n')[0]}. The transaction is signed and MAY be live if the node forwarded it before answering; check the hash on an explorer before retrying.`), localHash);
  }
  // A node that names another transaction is not taken at its word for this one.
  if (reported.toLowerCase() === localHash.toLowerCase()) sent.accepted = Date.now();
  else {
    throw markMaybeLive(new Error(`Transaction ${localHash} (nonce ${nonce}) was BROADCAST, but the node answered with a different hash (${scrubRpcSecrets(String(reported)).slice(0, 80)}), so it cannot be trusted about its fate. Verify ${localHash} on an explorer before retrying.`), localHash);
  }

  return {
    tx_hash: localHash,
    from: address,
    to,
    value: valueWei.toString(),
    chain_id: chainId,
    mode: 'local',
    signed_locally: true,
    gas: gas.toString(),
    max_fee_per_gas: (maxFeePerGas ?? gasPrice ?? 0n).toString(),
    worst_case_fee: formatUnits(worst, 18),
    ...(rollup ? { l1_data_fee: formatUnits(rollup.l1, 18) } : {}),
    ...(rollup?.operator ? { operator_fee: formatUnits(rollup.operator, 18) } : {}),
  };
}

/**
 * Everything localSend checks and estimates, with nothing signed: the local
 * guards, the node's gas estimate (which reverts when the call would), the
 * worst-case fee against its cap, and the call's return data. A refusal is
 * returned, not thrown, so the agent can read why before deciding.
 */
export async function localSimulate(chainId: number, to: Address, valueWei: bigint, data?: Hex): Promise<Record<string, unknown>> {
  const guards: Record<string, string> = {};
  const refuse = (stage: string, e: unknown) => ({ ok: false, stage, refusal: printableLine(scrubRpcSecrets((e as Error).message).split('\n')[0]).slice(0, 1000), guards, chain_id: chainId, to, value: valueWei.toString(), signed: false, broadcast: false });
  const selfCall = selfCallRefusal(to, data);
  if (selfCall) return refuse('self_call', new Error(selfCall));
  try { assertWithinNativeCap(valueWei); guards.native_cap = 'ok'; } catch (e) { return refuse('native_cap', e); }
  if (data && data !== '0x') {
    if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) return refuse('calldata', new Error(`calldata is not even-length 0x hex (${data.length} chars)`));
    try { await assertWithinTokenCap(chainId, to, data, valueWei, 0, { dry: new Map() }); guards.token_cap = 'ok'; } catch (e) { return refuse('token_cap', e); }
  }
  try { await assertRpcServesChain(chainId); guards.rpc_chain = 'ok'; } catch (e) { return refuse('rpc', e); }
  const { pub } = clients(chainId);
  const account = getLocalAccount();
  const base = { account, to, value: valueWei, ...(data && data !== '0x' ? { data } : {}) };
  let gas: bigint;
  try { gas = await pub.estimateGas(base); } catch (e) { return refuse('estimate_gas (the call would revert or the balance cannot cover it)', e); }
  let returnData = '0x';
  try { returnData = (await pub.call(base)).data ?? '0x'; } catch (e) { return refuse('eth_call', e); }
  // A node that quotes no fee at all is a refusal here, as it is on the send
  // path, where the same failure stops the send. Until 1.14.25 it was read as
  // a fee of 0, which passes every fee cap, and the answer said ok.
  let perGas: bigint;
  try { const est = await pub.estimateFeesPerGas(); perGas = est.maxFeePerGas; } catch {
    try {
      const legacy = (await pub.estimateFeesPerGas({ type: 'legacy' })).gasPrice;
      if (typeof legacy !== 'bigint') throw new Error('the node quoted no gas price');
      perGas = legacy;
    } catch (e) { return refuse('fee_estimate (the node did not quote a fee, so a send would stop here too)', e); }
  }
  // The L1 data fee of an OP Stack chain is part of the worst case, as on the send path (1.14.35).
  let rollup: RollupFees | null;
  try { rollup = await rollupFees(chainId, pub, { to, value: valueWei, data: data && data !== '0x' ? data : undefined, gas, maxFeePerGas: perGas, maxPriorityFeePerGas: perGas }); } catch (e) {
    return refuse('l1_data_fee (the chain charges an L1 data fee on top of gas and its fee oracle could not be read, so a send would stop here too)', e);
  }
  const worst = gas * perGas + (rollup ? rollup.l1 + rollup.operator : 0n);
  const feeCap = feeCapWei();
  guards.fee_cap = worst > feeCap ? `would refuse: ${formatUnits(worst, 18)} > ${formatUnits(feeCap, 18)}` : 'ok';
  let balance: bigint;
  try { balance = await pub.getBalance({ address: account.address }); } catch (e) { return refuse('balance', e); }
  // The balance is part of the verdict since 1.14.25: a send the wallet cannot
  // pay for is not one to go ahead with. It used to be a separate field beside an ok of true.
  const covers = balance >= valueWei + worst;
  guards.balance = covers ? 'ok' : `would fail: the wallet holds ${formatUnits(balance, 18)} and the value plus the worst-case fee is ${formatUnits(valueWei + worst, 18)}`;
  return {
    ok: worst <= feeCap && covers, chain_id: chainId, from: account.address, to, value: valueWei.toString(), signed: false, broadcast: false,
    gas: gas.toString(), max_fee_per_gas: perGas.toString(), worst_case_fee: formatUnits(worst, 18), fee_cap: formatUnits(feeCap, 18),
    ...(rollup ? { l1_data_fee: formatUnits(rollup.l1, 18) } : {}),
    ...(rollup?.operator ? { operator_fee: formatUnits(rollup.operator, 18) } : {}),
    native_balance: formatUnits(balance, 18), balance_covers_value_and_fee: covers,
    return_data: returnData.length > 2000 ? returnData.slice(0, 2000) + '…' : returnData, guards,
  };
}

/** ERC-20 transfer, encoded locally. */
export async function localTransferToken(
  chainId: number,
  token: Address,
  to: Address,
  rawAmount: string
): Promise<LocalSendResult> {
  const data = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'transfer',
    args: [to, BigInt(rawAmount)],
  });
  const res = await localSend(chainId, token, 0n, data);
  return { ...res, to, value: rawAmount };
}

/** ERC-20 approve, encoded locally. */
export async function localApproveToken(
  chainId: number,
  token: Address,
  spender: Address,
  rawAmount: string
): Promise<LocalSendResult> {
  const data = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'approve',
    args: [spender, BigInt(rawAmount)],
  });
  const res = await localSend(chainId, token, 0n, data);
  return { ...res, to: spender, value: rawAmount };
}

/** Sign a message without broadcasting anything. */
export async function localSignMessage(message: string): Promise<{ address: string; message: string; signature: string; mode: 'local' }> {
  const signature = await getLocalAccount().signMessage({ message });
  return { address: getLocalAddress(), message, signature, mode: 'local' };
}

/**
 * One-line summary for tools that report wallet identity. Deliberately mirrors
 * the shape of a custodial wallet record so callers do not need to branch.
 */
export function localWalletRecord() {
  return {
    id: 'local',
    address: getLocalAddress(),
    wallet_type: 'evm',
    mode: 'local',
    custody: 'self',
    note: 'Signed in-process. The private key is never sent to AgentWallet servers.',
  };
}

/* ── x402 "exact": EIP-3009 authorization signed in-process ──────── */

/** The builders clamp the window; this re-checks it here, where the signature is made, so no caller can hand in a longer one. */
function assertWindow(untilSeconds: string, what: string): void {
  if (!/^\d+$/.test(untilSeconds)) throw new Error(`x402 authorization ${what} must be an integer timestamp, got "${untilSeconds}".`);
  const limit = BigInt(Math.floor(Date.now() / 1000) + maxAuthWindowSeconds() + 60);
  if (BigInt(untilSeconds) > limit) throw new Error(`x402 authorization ${what} is more than ${maxAuthWindowSeconds()} seconds in the future; refusing to sign a long-lived claim on funds (AGENTWALLET_X402_MAX_TIMEOUT).`);
}

/**
 * Sign a TransferWithAuthorization for an x402 payment. Nothing is broadcast;
 * the resource server's facilitator settles it on-chain. The amount is put
 * through the same AGENTWALLET_MAX_TX_TOKEN guard as a transfer, because that
 * is exactly what the authorization lets someone else execute.
 */
export async function localSignAuthorization(
  chainId: number,
  asset: Address,
  domain: { name: string; version: string },
  auth: Eip3009Authorization,
): Promise<{ signature: `0x${string}`; from: Address; mode: 'local' }> {
  if (!/^0x[a-fA-F0-9]{40}$/.test(asset)) throw new Error(`Local mode needs an EVM token address for x402, got "${asset}".`);
  if (!/^0x[a-fA-F0-9]{40}$/.test(auth.to)) throw new Error(`Local mode needs an EVM payTo address for x402, got "${auth.to}".`);
  if (!/^\d+$/.test(auth.value)) throw new Error(`x402 authorization value must be integer base units, got "${auth.value}".`);
  assertWindow(auth.validBefore, 'validBefore');
  const calldata = ('0xa9059cbb'
    + auth.to.slice(2).toLowerCase().padStart(64, '0')
    + BigInt(auth.value).toString(16).padStart(64, '0')) as Hex;
  await assertRpcServesChain(chainId);
  await assertWithinTokenCap(chainId, asset, calldata);
  assertToolCallLive('signing');
  const from = getLocalAddress();
  const signature = await getLocalAccount().signTypedData(typedDataFor(chainId, asset, domain.name, domain.version, { ...auth, from }));
  return { signature, from, mode: 'local' };
}

/** Read-only eth_call against the local RPC, same shape as the hosted /eth-call route. */
export async function localEthCall(chainId: number, to: Address, data: Hex): Promise<{ result: string }> {
  await assertRpcServesChain(chainId);
  const client = createPublicClient({ transport: http(resolveRpcUrl(chainId)) });
  const r = await client.call({ to, data });
  const out = r.data ?? '0x';
  if (!/^0x([0-9a-fA-F]{2})*$/.test(out)) throw new Error('The RPC node answered eth_call with data that is not hex; refusing to pass it on.');
  return { result: out };
}

/** Read-only eth_getCode against the local RPC, same shape as the hosted /eth-get-code route. */
export async function localGetCode(chainId: number, address: Address): Promise<{ code: string }> {
  await assertRpcServesChain(chainId);
  const client = createPublicClient({ transport: http(resolveRpcUrl(chainId)) });
  const code = await client.getCode({ address });
  return { code: code ?? '0x' };
}

/** x402 "upto": sign a Permit2 max-authorization in-process. The maximum goes through the token cap like a transfer would. */
export async function localSignPermit2Upto(chainId: number, auth: UptoPermit2Authorization): Promise<{ signature: `0x${string}`; from: Address; mode: 'local' }> {
  const token = auth.permitted.token;
  if (!/^0x[a-fA-F0-9]{40}$/.test(token)) throw new Error(`Local mode needs an EVM token address for x402 upto, got "${token}".`);
  if (!/^\d+$/.test(auth.permitted.amount)) throw new Error(`x402 upto amount must be integer base units, got "${auth.permitted.amount}".`);
  assertWindow(auth.deadline, 'deadline');
  const calldata = ('0xa9059cbb' + auth.witness.to.slice(2).toLowerCase().padStart(64, '0') + BigInt(auth.permitted.amount).toString(16).padStart(64, '0')) as Hex;
  await assertRpcServesChain(chainId);
  await assertWithinTokenCap(chainId, token, calldata);
  assertToolCallLive('signing');
  const from = getLocalAddress();
  const signature = await getLocalAccount().signTypedData(uptoTypedData(chainId, { ...auth, from }));
  return { signature, from, mode: 'local' };
}
