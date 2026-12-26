/**
 * Wrapped-native (WETH9-style) token per EVM chain. Shared by the wrap_eth and
 * unwrap_eth tools and by the local token cap, which prices deposit() and
 * withdraw(uint256) only when they are aimed at this exact contract.
 */
export const WRAPPED_NATIVE: Record<number, { address: string; symbol: string }> = {
  1:       { address: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', symbol: 'WETH' },
  8453:    { address: '0x4200000000000000000000000000000000000006', symbol: 'WETH' },
  42161:   { address: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1', symbol: 'WETH' },
  10:      { address: '0x4200000000000000000000000000000000000006', symbol: 'WETH' },
  137:     { address: '0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270', symbol: 'WPOL' },
  56:      { address: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c', symbol: 'WBNB' },
  43114:   { address: '0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7', symbol: 'WAVAX' },
  7777777: { address: '0x4200000000000000000000000000000000000006', symbol: 'WETH' },
  369:     { address: '0xA1077a294dDE1B09bB078844df40758a5D0f9a27', symbol: 'WPLS' },
};

/** Lowercased wrapped-native address for `chainId`, or undefined when none is configured. */
export function wrappedNativeAddress(chainId: number): string | undefined {
  return WRAPPED_NATIVE[chainId]?.address.toLowerCase();
}

/**
 * Chains whose own coin also moves through a token contract (1.14.42).
 * balanceOf() there is the native balance and transfer() takes it, with a
 * transaction value of 0, so such a transfer is a spend of the coin and not
 * of a separate token. This is not a wrapped coin: nothing is deposited
 * first. Celo, its Sepolia testnet, Metis, Stable and the Arc testnet were
 * read on chain (balanceOf equal to the native balance, transfer callable);
 * the Moonbeam family documents the same contract as a precompile. The rows
 * added in 1.14.44 were read the same way. On a chain that is not here the
 * local guard asks the contract itself (coinAt in local-wallet.ts). Polygon's
 * 0x...1010 is left out, since it moves only what is sent along as value, and
 * so is Mantle's, whose transfer is disabled. `decimals` is the token's own
 * figure: some of them show an 18-decimal coin at 6.
 */
export const NATIVE_COIN_TOKENS: Record<number, { address: string; decimals: number }> = {
  42220:    { address: '0x471EcE3750Da237f93B8E339c536989b8978a438', decimals: 18 }, // Celo
  11142220: { address: '0x471EcE3750Da237f93B8E339c536989b8978a438', decimals: 18 }, // Celo Sepolia
  1088:     { address: '0xDeadDeAddeAddEAddeadDEaDDEAdDeaDDeAD0000', decimals: 18 }, // Metis Andromeda
  1284:     { address: '0x0000000000000000000000000000000000000802', decimals: 18 }, // Moonbeam
  1285:     { address: '0x0000000000000000000000000000000000000802', decimals: 18 }, // Moonriver
  1287:     { address: '0x0000000000000000000000000000000000000802', decimals: 18 }, // Moonbase Alpha
  988:      { address: '0x779Ded0c9e1022225f8E0630b35a9b54bE713736', decimals: 6 },  // Stable
  5042002:  { address: '0x3600000000000000000000000000000000000000', decimals: 6 },  // Arc testnet
  1440000:  { address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', decimals: 18 }, // XRPL EVM (1.14.44, as are the rows below)
  1449000:  { address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', decimals: 18 }, // XRPL EVM testnet
  3338:     { address: '0x0000000000000000000000000000000000000809', decimals: 18 }, // peaq
  9990:     { address: '0x0000000000000000000000000000000000000809', decimals: 18 }, // peaq agung testnet
  5042:     { address: '0x3600000000000000000000000000000000000000', decimals: 6 },  // Arc
  59902:    { address: '0xDeadDeAddeAddEAddeadDEaDDEAdDeaDDeAD0000', decimals: 18 }, // Metis Sepolia
  1408:     { address: '0x0000000000000000000000000000000000000802', decimals: 18 }, // VFlow
  1783:     { address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', decimals: 18 }, // KiiChain
  4207:     { address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', decimals: 18 }, // Layer Edge
  8118:     { address: '0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE', decimals: 18 }, // Shardeum
  2391:     { address: '0xD4949664cD82660AaE99bEdc034a0deA8A0bd517', decimals: 18 }, // TAC Saint Petersburg testnet
  9005:     { address: '0xD4949664cD82660AaE99bEdc034a0deA8A0bd517', decimals: 18 }, // Lithosphere
};

/** Is this a chain whose coin is known to move through a token contract? */
export const coinHasToken = (chainId: number): boolean => Object.hasOwn(NATIVE_COIN_TOKENS, chainId);

/** The entry above when `token` is the contract the chain's own coin moves through, else undefined. */
export function nativeCoinToken(chainId: number, token: string): { address: string; decimals: number } | undefined {
  const hit = NATIVE_COIN_TOKENS[chainId];
  return hit && String(token).toLowerCase() === hit.address.toLowerCase() ? hit : undefined;
}
