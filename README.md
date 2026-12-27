# AgentWallet MCP Server

[![Tested by AddonAudit](https://addonaudit.com/badges/tested.svg)](https://addonaudit.com/addon/io-github-hifriendbot-agentwallet/)

Permissionless wallet infrastructure for AI agents. Create wallets, sign transactions, and broadcast on-chain, on any EVM chain and Solana. Built-in guards. No KYC. Free to use.

**Your keys can stay on your machine.** Set one environment variable and every signature happens in your own process. No server sees the key, no company can freeze the wallet, and you can verify that claim by reading `src/local-wallet.ts` or by running the server with the API pointed at a closed port.

**No KYC. No KYT. No approval process. No transaction monitoring. No one can block your wallet. Free: no fee per operation and no credit card.**

## Two modes

| | Local (self-custody) | Hosted (custodial) |
|---|---|---|
| Who holds the key | You, in your own process | Encrypted on AgentWallet servers |
| Set up | One env var, no account needed | API key |
| Chains | EVM + Solana | EVM + Solana |
| Can anyone freeze it | No | Yes, that is what pause is for |
| Spend guards | `AGENTWALLET_MAX_TX_NATIVE`, `AGENTWALLET_MAX_TX_TOKEN`, `AGENTWALLET_MAX_TX_SOL`, `AGENTWALLET_MAX_AUTOPAY` | Server-side limits, pause, rate limits |
| Paywalls and usage | Needs an API key too | Included |

Run `wallet_mode` at any time and the server will tell you which one you are in, and which address it controls.

### Local signing in one variable

```json
{
  "mcpServers": {
    "agentwallet": {
      "command": "npx",
      "args": ["-y", "agentwallet-mcp"],
      "env": {
        "AGENTWALLET_PRIVATE_KEY": "0xyour_key",
        "AGENTWALLET_RPC_8453": "https://your-own-rpc",
        "AGENTWALLET_MAX_TX_NATIVE": "0.05"
      }
    }
  }
}
```

Use `AGENTWALLET_KEYFILE=/path/to/key` instead if you would rather keep the key out of your shell config (one or the other: the server refuses to start when both are set). The key is read once, never written to disk, never logged, and never included in an error message.

`AGENTWALLET_RPC_<chainId>` (or `AGENTWALLET_RPC_URL` for all chains) points at an endpoint you trust (https; plain http only on localhost). A value that is not a URL (the `https://` forgotten, for example) fails every call that needs the node with an error that names the setting and never repeats the value, since it may hold a provider key, and `wallet_mode` reports the node as not usable (1.14.27). Without it a public RPC is used, and a public RPC can see which addresses you ask about. Decimals for a token outside the registry come from that RPC and are accepted only up to 18; pin anything else with `AGENTWALLET_TOKEN_DECIMALS`.

`AGENTWALLET_MAX_TX_NATIVE` is a per-transaction ceiling in native units (ETH, MATIC and so on). In hosted mode the server enforces limits; in local mode there is no server, so these guards are the only ones there are. Set them.

`AGENTWALLET_MAX_TX_TOKEN` is the equivalent ceiling for ERC-20 movement, in human units of the token. **Set this one too if you hold stablecoins.** The native cap cannot see a token transfer: an ERC-20 send carries `value = 0` with the amount in the calldata, so `AGENTWALLET_MAX_TX_NATIVE` alone leaves a USDC balance uncapped. `AGENTWALLET_MAX_TX_TOKEN` covers `transfer`, `transferFrom`, `approve`, `increaseAllowance`, EIP-2612 `permit`, Permit2 `approve`, and `deposit()` / `withdraw(uint256)` on the chain's own wrapped-native contract (so `wrap_eth` and `unwrap_eth` keep working under the cap), the approvals because an unbounded allowance is a drain waiting to happen. ERC-721 and ERC-1155 calldata (`setApprovalForAll`, `safeTransferFrom`) is refused while the cap is set, since nothing prices an NFT, and so are the ERC-721 `transferFrom` and `approve`, which share their selectors with ERC-20, whenever the target declines `decimals()`, since there the amount word is a token id (1.14.14); without the cap it passes the way an ERC-20 transfer of any size does, except that an operator grant is an unlimited approval and is refused everywhere by default (see `AGENTWALLET_ALLOW_UNLIMITED_APPROVAL`). Any other calldata sent to a token contract or to Permit2 is refused while the cap is set, because the guard cannot price it; set `AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS=1` to allow such calls deliberately. `increaseAllowance` and the legacy `increaseApproval` are judged on the resulting total: the current allowance is read first and the call refuses if it cannot be, so two compliant increments cannot stack a standing allowance above the cap. What this server sent in the last five minutes counts as well, mined or not: an increase, an `approve`, an `approveAndCall` or a `permit` for the wallet's own allowance is held at the total it would leave, and the next increase starts from the largest of those and the figure the node reports. Nothing sent lowers a hold, so an increase sent within five minutes of lowering an allowance can be refused; `approve` with an absolute amount always works (1.14.23). Since 1.14.31 a hold does not end on the five minutes alone: a send that is still waiting to be mined keeps what it holds until the wallet's mined transaction count has passed its nonce, so an increase cannot be stacked behind one whose fee left it pending, and a count the node will not give keeps the hold. A hold lives in the process that made the send, so since 1.14.32 an increase is also refused while the wallet has a transaction waiting to be mined that this server did not send (the server was restarted, or a second client signs with the same key; since 1.14.46 a transaction is told by its hash and not by its nonce alone, so one the node refused does not pass for whatever another client sent in its place, and neither does one it accepted and then dropped, once five minutes have gone by; after that time a node that cannot return a waiting transaction by its hash has the increase refused): the allowance the node reports may be about to change. Retry once it is mined; `approve` with an absolute amount always works, and a node that reports no pending transactions shows no such wait. Local sends on one chain are made one at a time, so nonces follow the order in which the cap judged the sends (1.14.26). Calls to other contracts (routers, bridges) pass, since they can only pull what an approval already allowed; a contract counts as "other" only when it demonstrably declines `decimals()`, so an absurd or malformed answer, or an RPC that cannot be reached, refuses rather than allows. Calldata sent to the wallet's own address is refused (1.14.33), alone or, since 1.14.46, wrapped in a batch sent to another contract, in local and in hosted mode. An account with no code ignores such a call, and an account that carries an EIP-7702 delegation runs the delegate's code as the wallet itself, so one call with a value of 0 could move the wallet's own tokens and coin and grant allowances with nothing in it for either cap to read. The refusal holds with either cap set, under a spend policy, and wherever an unlimited approval is refused; a send to the wallet's own address with no calldata goes out as before. Since 1.14.39 a hosted wallet refuses such a call on the same terms, under a spend policy and wherever an unlimited approval is refused: the wallet's address is read from the API host once, and a send that carries calldata is refused when that read fails. For an agent, use a key whose account carries no delegation: what a delegate accepts from other senders is outside what these guards read. A send with no calldata to the wallet's own address goes out, and on such an account it runs the delegate's receive code, as a send from any other account does. One call to such a contract needs no approval and is priced as well: Aave `Pool.withdraw(asset, amount, to)`, which pays the wallet's own deposit to any receiver, is compared with the cap on the asset it names, and an amount of `uint256.max` (the whole position) is refused (1.14.19). **That is the only redemption the cap can see.** A position held inside another protocol (a liquidity position, a staking deposit, a lending market that is not itself a token) is moved by that protocol's own calls, which no per-transaction cap can price; if the wallet holds such positions, set `AGENTWALLET_POLICY`, which refuses calldata it cannot price unless you list the contract. Decimals are resolved locally from the trusted registry, then the token's own `decimals()`; a token that resolves neither way is evaluated at 0 decimals, the only value that cannot fail open. For a token outside the registry the RPC is the only source of decimals, and an RPC you do not control could scale the amount and the cap together; pin such tokens with `AGENTWALLET_TOKEN_DECIMALS` (for example `8453:0x<token>=6`) and the pin is used everywhere the RPC's answer would have been. In hosted mode the token's answer comes through the API host and is read the same way since 1.14.26: one 32-byte word, taken above 18 only from a pin, and refused otherwise.

### Solana local signing

```json
"env": {
  "AGENTWALLET_SOLANA_KEY": "[12,34...]",
  "AGENTWALLET_SOLANA_RPC": "https://your-own-rpc",
  "AGENTWALLET_MAX_TX_SOL": "1",
  "AGENTWALLET_MAX_TX_TOKEN": "25"
}
```

Accepts whichever format you already have: a `solana-keygen` id.json array, a base58 secret key as exported by Phantom, or base64. Use `AGENTWALLET_SOLANA_KEYFILE` to point at a file instead. Native SOL and SPL token transfers are both signed locally, and a missing associated token account is created for the recipient automatically.

Set either key, or both. They are independent: run EVM locally and Solana hosted, or the reverse.

**An operation with no matching local key is refused, never silently routed to the hosted signer.** If you have an EVM key configured and ask for a Solana transfer with no Solana key, the server stops and tells you which variable is missing. Quietly moving funds onto a key you do not hold, while you believe you are in self-custody, is the worst thing this server could do.

### About the dependency tree

Local signing uses [viem](https://viem.sh) for EVM and `@solana/web3.js` for Solana, plus `bs58` for key parsing. SPL instructions are built by hand rather than with `@solana/spl-token`, because that package pulls in `bigint-buffer`, which carries a high severity buffer overflow advisory. A wallet has no business shipping that to save a dozen lines of instruction encoding.

The release workflow fails on a high or critical advisory, in a checkout and in the tree an install produces, and its list of exceptions is empty (`.github/audit-gate.mjs`). Releases 1.14.20 through 1.14.24 carried one dated exception: viem pinned `ws` 8.21.0 exactly, which GHSA-37g9-w4hg-h9qr covers (a peer can exhaust memory through automatic pong replies), and nothing loaded that copy. As of 1.14.25 this package requires viem 2.58.10 or later, which pins `ws` 8.23.1, so the affected copy is no longer in the tree and the exception is removed. An install differs from a checkout in one way: as of 1.14.13, `npx agentwallet-mcp` carries four medium advisories, three in `stream-json` 1.9 and one in `uuid` 8, both pulled in by `jayson` 4 under `@solana/web3.js` 1.x. The overrides in package.json move them to clean versions inside this repository only; npm ignores a dependency's overrides, and until 1.14.13 this paragraph claimed they held for installs too. None of the four is reachable: `@solana/web3.js` loads only jayson's HTTP client, which uses `uuid` v4 for request ids (the advisory is in v3, v5 and v6 with a caller-supplied buffer), and `stream-json` is loaded by jayson's streaming server parsers, which that client never calls. `jayson` 5 drops both packages, but `@solana/web3.js` 1.x pins jayson 4 and its maintainers have closed the bump as out of scope for 1.x, so the four stay until this package stops depending on `@solana/web3.js` 1.x. Earlier releases carried advisories inside `@modelcontextprotocol/sdk`'s HTTP transport dependencies; this server speaks stdio, so that code never loads. Run the audit yourself, on an install rather than a checkout. Publishing a tree you can inspect is the point.

<p align="center">
  <img src="https://raw.githubusercontent.com/hifriendbot/agentwallet-mcp/main/assets/demo.svg" alt="AgentWallet demo, AI agent pays x402 invoice automatically" width="800">
</p>

## Features

- **40 MCP tools**: create wallets, send transactions, approve tokens, wrap ETH, transfer SPL tokens, quote, discover, pay and accept x402 payments, verify custody mode, and more
- **Spend policy**: rolling daily and monthly budgets, per-host ceilings, host and recipient lists, human approval through MCP elicitation, and a tool allowlist, in one JSON file, enforced from a hash-chained ledger. The key stays yours and the agent still cannot overspend.
- **EVM + Solana**: Ethereum, Base, Polygon, BSC, Arbitrum, Optimism, Avalanche, Zora, PulseChain, Solana, and any other EVM-compatible chain
- **SOL + SPL tokens**: native SOL transfers and SPL token transfers (USDC, USDT, etc.) with automatic account creation
- **Built-in guards**: in hosted mode, daily spending limits, gas price protection, emergency pause and rate limiting are enforced server-side by default. In local mode your protection is the per-transaction caps you set (`AGENTWALLET_MAX_TX_NATIVE`, `AGENTWALLET_MAX_TX_TOKEN`, `AGENTWALLET_MAX_TX_SOL`, `AGENTWALLET_MAX_AUTOPAY`). x402 replay protection and on-chain verification apply either way
- **x402 payments**: pay for x402-enabled APIs automatically, or accept x402 payments on your own endpoints (EVM and Solana)
- **Self-custody option**: run local mode and the key never leaves your machine. In hosted mode, keys are encrypted at rest, decrypted only during signing, and zeroed from memory immediately after. Either way you can export and walk away.
- **Permissionless**: No KYC. No KYT. No identity verification. No approval process. No compliance gatekeeping. Sign up, get an API key, and start transacting immediately.
- **30-second setup**: three lines of config. No SDK to install. No dependencies to manage.

## Pricing

AgentWallet is free.

- **$0 per operation** on hosted wallets
- **$0 per x402 verification** on paywalls
- **Local mode is free and needs no account**: your key, your machine
- No card, no invoice, no tiers
- Fair use: up to 100,000 hosted operations a month per account, which only bounds abuse
- Your wallet pays network gas to the chain, as with any wallet

A comparison with Coinbase is kept at [hifriendbot.com/wallet/vs-coinbase](https://hifriendbot.com/wallet/vs-coinbase/) with the date it was last verified. It lives there rather than here because a published npm README cannot be corrected when someone else changes their product.

## Quick Start

Get your free API key at [hifriendbot.com/wallet](https://hifriendbot.com/wallet), no credit card required, no KYC, no approval wait.

### Claude Desktop / OpenClaw

Add to your config:

```json
{
  "mcpServers": {
    "agentwallet": {
      "command": "npx",
      "args": ["-y", "agentwallet-mcp"],
      "env": {
        "AGENTWALLET_USER": "your_username",
        "AGENTWALLET_PASS": "your_api_key",
        "AGENTWALLET_WALLET_ID": "1"
      }
    }
  }
}
```

> `AGENTWALLET_WALLET_ID` is optional. The hosted service is free and asks for no payment, so today this setting changes nothing. It names the wallet x402 auto-pay would use if the API host ever answered a metered call with a 402, and the limits below bound what could be paid in that case. Only the metered routes (creating a wallet, signing, sending) are paid this way, at most `AGENTWALLET_MAX_AUTOPAY_PER_HOUR` times an hour (default 20; the slot is taken before the payment is sent, so parallel calls cannot overrun it; the count is taken again under the ledger's lock when the payment is reserved, so processes sharing a ledger file share the hour and cannot both take its last payment, while without a ledger file the count is per process), and every automatic payment is reported in the tool result under `autopay_payment`. A 402 on any other route is reported, never paid.
>
> **Auto-pay safety cap.** `AGENTWALLET_MAX_AUTOPAY` (optional, default `1`) is the most one x402 payment may authorize, in stablecoin units: `1` means one dollar. It prices registry stablecoins only (USDC, USDT, USDbC, DAI on the supported chains, USDC and USDT on Solana). A requirement in the chain's native asset or in any other token is refused, because "1" measured in ETH is a few thousand dollars; list such assets in `AGENTWALLET_AUTOPAY_ASSETS` (comma-separated addresses or mints, or the word `native`) to allow them, and the cap then applies in that asset's own units. Any requirement above the cap is rejected instead of paid, so a malformed or tampered payment requirement cannot drain the wallet. This automatic path settles `exact` requirements only; an `upto` offer from the API is refused before any wallet call, because paying a usage maximum upfront is not what the offer means (use `pay_x402`, which signs a Permit2 authorization for it). The cap is the operator's ceiling: a `max_payment` argument can lower it for one call but never raise it. Raise the variable itself if you genuinely need larger automatic payments (for example `"5"` for up to 5 USDC per call).

### Claude Code

```bash
claude mcp add agentwallet \
  -e AGENTWALLET_USER=your_username \
  -e AGENTWALLET_PASS=your_api_key \
  -e AGENTWALLET_WALLET_ID=1 \
  -- npx -y agentwallet-mcp
```

### VS Code

Add to your settings:

```json
{
  "mcp": {
    "servers": {
      "agentwallet": {
        "command": "npx",
        "args": ["-y", "agentwallet-mcp"],
        "env": {
          "AGENTWALLET_USER": "your_username",
          "AGENTWALLET_PASS": "your_api_key",
          "AGENTWALLET_WALLET_ID": "1"
        }
      }
    }
  }
}
```

## Tools

| Tool | Description |
|------|-------------|
| `create_wallet` | Create a new EVM or Solana wallet |
| `list_wallets` | List all your wallets |
| `get_wallet` | Get wallet details by ID |
| `get_balance` | Check native token balance on any chain |
| `get_token_balance` | Check ERC-20 or SPL token balance |
| `get_token_info` | Get ERC-20 token name, symbol, and decimals |
| `transfer` | Send native tokens (ETH, SOL, POL, BNB, etc.) |
| `transfer_token` | Send ERC-20 or SPL tokens (USDC, USDT, etc.) |
| `send_transaction` | Sign and broadcast a raw transaction. `data` is EVM calldata and is refused beside a Solana chain id (1.14.25; it used to be left out and the value sent as a plain transfer), whether the call names the chain or it comes from `AGENTWALLET_CHAIN_ID` (1.14.26). A `chain_id` below 1 is refused on every spend tool (1.14.39; 0 on this tool and on `sign_transaction` still means the default chain), and an amount, value, fee field or `max_payment` longer than such a number can be is refused by its length before anything is computed (1.14.39) |
| `sign_transaction` | Sign a transaction without broadcasting. The same rule for `data` on a Solana chain applies. Hosted wallets only: a local key signs a transaction as part of sending it, and the refusal writes nothing to the ledger (1.14.42) |
| `call_contract` | Read-only contract call (eth_call) |
| `approve_token` | Approve ERC-20 token spending for DeFi |
| `get_allowance` | Check ERC-20 token allowance |
| `wrap_eth` | Wrap native tokens to WETH/WAVAX/etc. |
| `unwrap_eth` | Unwrap WETH back to native tokens |
| `pay_x402` | Pay x402 invoices (exact via EIP-3009, upto via Permit2), with approvals above the cap |
| `quote_x402` | What an x402 endpoint charges and whether the cap, policy and budgets would allow it; nothing signed |
| `discover_x402` | Find x402-paid APIs by subject in the public x402 index (the Bazaar) |
| `list_payments` | Spends on the ledger with their outcomes, newest first |
| `export_receipts` | The ledger as CSV or JSONL for expense records |
| `spend_policy` | The policy in force, its sha256, budgets spent and remaining, ledger integrity |
| `simulate_transaction` | Dry-run an EVM transaction: guards, policy, gas estimate, fee, return data, nothing signed. Since 1.14.25 `ok` is false when the node quotes no fee or the balance cannot cover the value plus the worst-case fee. For a hosted wallet the call is made from the wallet's address with the value named (1.14.37; until then it was a zero-value call from no sender), `simulated_as` says so, and `ok` is null when the call that was made is not the send |
| `check_approval` | Status of a human approval created by an over-cap `pay_x402` |
| `approve_permit2` | One-time token approval to Permit2 for `upto` endpoints |
| `check_token_risk` | Honeypot, tax, owner-power and holder-concentration flags for a token |
| `create_paywall` | Create an x402 paywall to charge for a resource |
| `list_paywalls` | List all your x402 paywalls |
| `get_paywall` | Get paywall details by ID |
| `update_paywall` | Update paywall pricing, resource, or status. A new price is scaled by the paywall's own token decimals; a `token_decimals` that disagrees with them is refused, and a paywall recorded with decimals that are wrong for a coin or token the server knows has to be created again before its price can change (1.14.42), and `create_paywall` refuses one that disagrees with a token it knows |
| `delete_paywall` | Delete a paywall |
| `get_paywall_payments` | View payment history for a paywall |
| `get_x402_revenue` | Aggregate revenue stats across all paywalls |
| `wallet_mode` | Report whether signing is local (self-custody) or hosted, and which address is in use |
| `export_wallet_key` | How to export a hosted wallet key and move to self-custody |
| `buy_verification_credits` | Reports that there is nothing to buy: verifications carry no fee. Spends nothing; kept so existing agent configurations do not break |
| `get_usage` | The month's operation count against the fair-use ceiling |
| `get_chains` | List all supported chains |
| `pause_wallet` | Emergency pause a wallet |
| `unpause_wallet` | Ask to resume a paused wallet. The hosted API refuses this from an API key: the owner unpauses in the dashboard. `pause_wallet` works with a key |
| `delete_wallet` | Delete a wallet. A delete made with an API key hides the wallet and keeps its key on the server, so the owner can have it restored; deleting from the dashboard erases the key (server 1.7.19) |

## Supported Chains

| Chain | ID | Native Token | Stablecoin |
|-------|-----|-------------|------------|
| Ethereum | 1 | ETH | USDC |
| Base | 8453 | ETH | USDC |
| Polygon | 137 | POL | USDC |
| BSC | 56 | BNB | USDT |
| Arbitrum | 42161 | ETH | USDC |
| Optimism | 10 | ETH | USDC |
| Avalanche | 43114 | AVAX | USDC |
| Zora | 7777777 | ETH | USDC |
| PulseChain | 369 | PLS | USDC |
| Solana | 900 | SOL | USDC |
| Solana Devnet | 901 | SOL | USDC |

## Use Case: GuessMarket

Pair with [guessmarket-mcp](https://www.npmjs.com/package/guessmarket-mcp) to let your AI agent trade prediction markets:

1. Create a wallet on Base
2. Approve USDC spending
3. Buy YES/NO shares on prediction markets
4. Provide liquidity and earn trading fees
5. Claim winnings

All on-chain. All through MCP. No frontend needed.

## x402 Payments

AgentWallet speaks the [x402 open payment standard](https://x402.org) the way the spec defines it. When your Ai agent hits an API that answers HTTP 402, `pay_x402` does the whole flow:

1. Fetches the URL and reads the payment requirements, from the v2 `PAYMENT-REQUIRED` header or the v1 JSON body.
2. Picks an `exact` option (you can steer it with `prefer_chain`).
3. Signs an **EIP-3009 `TransferWithAuthorization`** for exactly that amount. Nothing is broadcast and no gas is paid by the payer; the endpoint's facilitator settles it on-chain.
4. Retries the request with the payment header (`PAYMENT-SIGNATURE` for v2, `X-PAYMENT` for v1).
5. Returns the response, the settlement receipt (`PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE`) and, if the endpoint declined, its stated reason in `retry_error`.

Verified against Coinbase's public facilitator (`isValid: true` for v1 and v2 payloads) and live x402 servers on Base. Works in both custody modes: the local key signs in-process; hosted wallets sign through `POST /wallets/{id}/x402/authorize`, a narrow endpoint that only ever signs this one struct and runs the same pause and token-cap checks as a transfer.

```
pay_x402(
  url="https://api.example.com/premium-data",
  wallet_id=1,
  max_payment="1.00"
)
```

`max_payment` lowers the cap for one call. It cannot raise it: `AGENTWALLET_MAX_AUTOPAY` (default `1`) is the operator's ceiling, and a `max_payment` above it is ignored and reported back as `max_payment_ignored`, so neither a malicious 402 endpoint nor a prompt-injected agent can authorize more than the operator allowed. Hosted wallets can go above the ceiling only through an emailed owner approval (below); local mode raises the variable. In local mode `AGENTWALLET_MAX_TX_TOKEN` applies to authorizations too, because an authorization is a transfer somebody else executes. Authorizations are valid for at most `AGENTWALLET_X402_MAX_TIMEOUT` seconds (default 3600) however long the endpoint asks for, and a repeat `pay_x402` call for the same endpoint, amount and recipient inside that window re-sends the earlier signature instead of signing a second one (its nonce is single-use, so a server that withheld the resource after settling cannot be paid twice; pass `fresh_authorization=true` to force a new one). An authorization a fresh one replaced is still remembered until it expires, and a call that arrives while a fresh one is being signed waits for it (1.14.42). A payment made as a broadcast transfer (the chain's own coin, Solana, an AgentWallet receipt paywall) has no window to end: its hash is kept until the endpoint answers it with the resource, so a repeat call re-sends that hash however much later it comes, and only `fresh_authorization=true` pays again (1.14.34; the entry used to lapse with the window, and the next identical call broadcast a second transfer). A transfer that failed after it may have gone out is kept the same way (1.14.39): when the failure names the transaction, its hash is the receipt and a repeat call re-sends it; when it names none, a repeat call pays nothing more and says the earlier outcome is unknown, until `fresh_authorization=true`. Once the endpoint has delivered, the purchase is finished and the same call after the window is a new one. The label shown for the asset comes from the registry or the chain, never from the 402 body.

**Schemes.** `exact` (EIP-3009, gasless for the payer) is preferred and works on every EVM chain AgentWallet knows. `upto` (a Permit2 maximum the seller settles at actual usage) is signed as a `PermitWitnessTransferFrom` bound to the endpoint's facilitator; it needs a one-time `approve_permit2` per token (or `AGENTWALLET_PERMIT2_AUTO_APPROVE=1`, which approves exactly the payment's maximum; under a spend policy that approval is sent under the payment's own reservation, made before the approval is broadcast, so the pair is one ledger line and nothing is broadcast for a payment the budget refuses, since 1.14.17). An `upto` option without `extra.facilitatorAddress` is refused, never approximated with an upfront transfer. Native-asset and Solana requests, and AgentWallet's own paywalls, are paid by an on-chain transfer proved by transaction hash, which is what those servers verify.

**Approvals above the cap.** On a hosted wallet, a payment above the cap does not have to fail. With `request_approval` (default on; `AGENTWALLET_APPROVALS=0` turns it off, and since 1.14.41 nothing the agent passes turns it back on: no approval is requested and an `approval_id` is not used) the wallet owner gets an email with approve and deny links, `pay_x402` returns an `approval_id`, and the agent retries with it once `check_approval` says approved. An approval is bound to one wallet, chain, asset, recipient and maximum, expires in 24 hours, and is consumed by one signature. Since 1.14.28 it also covers only the URL it was requested for (host and path; the query is not part of it): `pay_x402` refuses an `approval_id` that was requested for another URL, and the agent asks for a new one. Since 1.14.30 that holds for a path with an `@` in it as well (the request sends it as `%40`, so the server keeps the URL), and an approval stored with no URL covers no payment. Since 1.14.37 the URL being paid is compared as written: a path that holds a character the approval record does not keep (an escaped line break, `%0A` or `%0D`) gets no approval, and an approval for `/pay` does not cover `/pa%0Ay`. Local mode has no approval channel: the caps in your environment are the policy, and an `approval_id` passed there is refused.

**Asset risk.** `check_token_risk` (and every `approve_token` result) reports honeypot, tax, owner-power, verified-source, holder-concentration and liquidity flags from GoPlus Security, with an on-chain fallback. Since 1.14.45 that includes ownership that can be taken back, a creator who made a honeypot, a token that cannot be bought, limits the contract can change, a whitelist, and one account holding most of the pool liquidity GoPlus lists, unlocked; under the trust list these do not raise the score either, except the token that cannot be bought (1.14.46). A creator linked to a honeypot is named but does not by itself make a warning (1.14.46), because GoPlus says it of some tokens in wide use. A token on the GoPlus trust list reads low when its only flags are owner powers a well-known token carries; a record flagged as a honeypot, an imitation or, since 1.14.29, an airdrop scam or a token that cannot be sold in full keeps its score there, and since 1.14.38 so does one with a buy or sell tax above 10%; holder concentration and liquidity stay under the trust list, because a well-known token is often held mostly by one custodian. The imitation marker is read in both shapes GoPlus sends it in (1.14.38). A warning for the caller to weigh, never a block.

**Proof.** Real settlements are listed in [PAYMENTS.md](https://github.com/hifriendbot/agentwallet-mcp/blob/main/PAYMENTS.md); the first is a 0.02 USDC `exact` payment on Base with the facilitator paying the gas. The same list, rendered with Basescan links, is at [hifriendbot.com/wallet/payments](https://hifriendbot.com/wallet/payments/), and a five-minute walkthrough from install to a real settlement is at [hifriendbot.com/wallet/quickstart](https://hifriendbot.com/wallet/quickstart/). Security policy, fixed disclosures and the release history: [hifriendbot.com/security](https://hifriendbot.com/security/) and [hifriendbot.com/changelog](https://hifriendbot.com/changelog/).

## Pay any x402 API from Claude in three steps

1. Add the server (one of the snippets under Quick Start). Self-custody: set `AGENTWALLET_PRIVATE_KEY` to a key that holds USDC on Base. Hosted: `AGENTWALLET_USER` and `AGENTWALLET_PASS` from hifriendbot.com/wallet.
2. Ask: *"Use pay_x402 to POST https://api.ozdreamtools.de/api/holidays with body {"year":2026,"state":"BY"} and a max_payment of 0.05."*
3. Read the result: `payment_made: true`, the amount, `payment_method`, and `settlement.transaction`, the on-chain hash. No ETH needed for `exact`: the endpoint's facilitator pays the gas.


**Token domains.** The EIP-712 domain comes from a short registry of USDC deployments, then the token contract's own `name()` / `version()`, and only when the contract answers neither, from the endpoint's `extra.name` / `extra.version`. A declared pair that contradicts the registry or the contract is refused. If none of those answer, the payment is refused rather than signed with a guessed domain. `quote_x402` makes the same reading, so it no longer answers `would_pay` for an offer `pay_x402` refuses over its domain (1.14.42).

**Delegated payers.** If the paying address is an EIP-7702 delegated account, `pay_x402` reports it in `payer_delegation` (the delegate and whether it answers ERC-1271). A delegate without ERC-1271 is declined by facilitators that check account code before recovering the signer, and the reason they return reads like a signature fault; the warning names the real cause. Pay from a plain EOA for reliable settlement.

## x402 Acceptance

AgentWallet also lets you **accept** x402 payments. Create a paywall, point it at any resource, and get a public URL that charges agents automatically:

```
create_paywall(
  wallet_id=1,
  name="Premium API",
  amount="0.01",
  token_name="USDC",
  token_address="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  chain_id=8453,
  resource_url="https://your-api.com/data"
)
```

When an agent hits the paywall URL:
1. Gets back HTTP 402 with payment requirements
2. Pays on-chain using `pay_x402` (or any x402-compatible client)
3. Retries with proof of payment
4. Receives the protected content

On-chain verification ensures every payment is real. Replay protection prevents double-spending. Revenue tracking shows you who paid, how much, and when. Paywall verifications are free.

## How We Compare

| | Coinbase Agentic Wallets | AgentWallet |
|---------|-------------|-------------|
| Setup | CLI or MCP server | **3 lines of MCP config** |
| Sign-in | Email one-time code | **Local mode: none. Hosted: a free account** |
| Where the private key lives | Coinbase infrastructure | **Your machine in local mode. Hosted keys are encrypted and exportable** |
| Fully local signing | No | **Yes, on EVM and Solana** |
| Spending limits | Caps per session and per transaction | **A policy file: rolling budgets, per-endpoint ceilings, recipient lists, approval above a threshold, hash-chained ledger** |
| Price of wallet operations | See Coinbase's pricing page | **$0** |
| Selling over x402 | Facilitator: 1,000 onchain transactions free a month, then $0.001 each | **Paywalls with on-chain verification: free** |
| Chains | Base, Polygon and Solana for payments | **Any EVM chain + Solana** |
| MCP Server | Yes | **Yes, 40 tools** |

Coinbase details are from the Coinbase Developer Platform documentation, last verified November 12, 2026. Coinbase wrote the x402 standard and has the wider distribution; AgentWallet speaks the same standard with any server. The dated, maintained version of this table is at [hifriendbot.com/wallet/vs-coinbase](https://hifriendbot.com/wallet/vs-coinbase/).

## Free, With No Card

There is nothing to pay AgentWallet for. Hosted operations and paywall verifications carry no fee, so there is no card to add, no invoice and no credits to buy (`buy_verification_credits` now answers that there is nothing to purchase). `get_usage` reports the month's operation count against the fair-use ceiling.

## Built-in Guards

Which guards apply depends on who holds the key.

**Hosted mode** (the server holds the key): every guard below is active by default, no configuration required.

- **Encrypted at rest**: private keys encrypted before storage and never leave the server
- **Memory zeroing**: keys wiped from memory immediately after every signing operation
- **Daily spending limits**: set a per-wallet daily cap in USD, enforced by the server on every transaction. The limit counts the chain's own coin and the listed dollar stablecoins. A transfer or an approval of any other token is refused while the wallet has a daily limit, because the limit could not count it; a wallet with no limit moves such a token under the per-transaction token limit, as before (server 1.7.19). A stablecoin approval counts against it when it is granted, since the spender can then move the tokens without another signature from the wallet; an approval to Permit2 itself does not, because each Permit2 approval and payment behind it is counted on its own. An API key can lower a limit, or give one to a wallet that has none, and cannot raise or remove one: that takes the dashboard
- **Gas price protection**: transactions blocked when gas prices spike above safe thresholds
- **Emergency pause**: instantly freeze any wallet or all wallets with one click
- **Rate limiting**: API requests capped per minute to prevent abuse and brute force attacks

**Local mode** (you hold the key): there is no server in the signing path, so the server-side limits and pause above cannot see or stop a locally signed transaction, and nobody (including us) can freeze a local wallet. Your protection is the per-transaction caps enforced inside your own process before anything is signed. Set them before you fund the wallet; an unset cap means no limit.

- `AGENTWALLET_MAX_TX_NATIVE`: ceiling per transaction in native units (ETH, MATIC, and so on). On a chain whose coin also moves through a token contract (CELO on Celo, METIS on Metis, GLMR on Moonbeam, USDC on Arc, XRP on the XRPL EVM sidechain, PEAQ on peaq and others) it bounds a transfer or an approval made there too, alone, inside a `multicall`, or signed and sent through an aggregator; an increase of an allowance is judged by the amount it adds (1.14.42). The cap is per transaction, so what one transaction takes of the coin is added up: its own value and every such transfer, withdrawal or approval it wraps. The Permit2 calls that name that contract (its permits, its transfers and its signed transfers, one or a batch) count the same way, and a signed transfer or permit sent to a contract that is not a token is counted as one of the coin (1.14.43). A contract that answers `decimals()` is taken as a token here, an approval of Permit2 and the Permit2 permit behind it both count, and what another account signed does not. On the Moonbeam family the Batch precompile runs its list as the wallet, so while this cap or `AGENTWALLET_MAX_TX_TOKEN` is set its calls have to be sent one by one (1.14.43); the same holds on every other chain you add that has one, peaq and VFlow among them (1.14.44). A chain you add yourself with `AGENTWALLET_RPC_<chainId>` may have such a contract that this package does not list: there the contract is asked, and one that shows 6 to 18 decimals and whose balance of the wallet equals the wallet's native balance counts as the coin (1.14.44). On such a chain only a call that reaches that contract or names it is counted, not a signed one that another contract passes on. A batch this cap cannot read is refused: an aggregator call of more than 512 calls or nested two levels deep, a `multicall` that cannot be decoded, and one inside another (on a chain you add, at a contract that is not the coin's, one level of that is read)
- `AGENTWALLET_MAX_FEE_NATIVE`: the most one transaction may burn in fees, gas x max fee per gas, in native units (default `0.01`). The value cap alone did not bound fees: a node answering an absurd tip or gas estimate could take the whole balance as priority fee on a cap-compliant transfer. Caller-supplied `gas_limit` / `max_fee` / `priority_fee` are honoured and then bounded by this cap. On Base, Optimism and Zora the chain also takes an L1 data fee for the bytes a transaction posts to Ethereum, which no field of the transaction limits; since 1.14.35 that fee is read from the chain's fee oracle before signing and counts toward this cap, `send_transaction` and `simulate_transaction` report it as `l1_data_fee`, and a send is refused when the oracle cannot be read. Since 1.14.40 a chain you add yourself with `AGENTWALLET_RPC_<chainId>` is asked for the same oracle: where there is one its fee counts the same way (on Mantle at the oracle's rate for the chain's own coin), and where there is none nothing is added. Since 1.14.44 the oracles of Scroll and Morph, and of a chain built on either, are read as well. Since 1.14.41 the operator fee is counted too: a third fee some of these chains take on the gas used (Mantle does; Base, Optimism and Zora had it at zero in December 2026), read from the same oracle for the gas limit of the transaction and reported as `operator_fee` when it is not zero. On an OP Stack chain the reading is the oracle's upper bound for a transaction of that size, where it offers one; on Scroll, Morph and a chain built on either it is the oracle's own figure for the bytes of the transaction, and the chain can take more (the Hoodi testnet of Morph does for a small transaction). Both are at the L1 prices of that moment; the chain charges at the prices of the block that includes the transaction. On Solana the cap bounds the network fee of a send, 5000 lamports for its one signature (1.14.46); this package adds no priority fee, so a cap below `0.000005` refuses every Solana send
- `AGENTWALLET_MAX_TX_TOKEN`: ceiling per ERC-20 transfer or approval, and per Aave `Pool.withdraw`, in human units of the token. Positions held inside other protocols (a Uniswap or Balancer position, a Morpho market) are outside it: a call that pays one out to another address passes the cap unpriced. `AGENTWALLET_POLICY` covers those. A `multicall` is read call by call, so a transfer or approval the cap refuses on its own is refused inside a batch as well (1.14.21), and the transfers and withdrawals of one token inside a batch are added up and held to the cap together, since a batch is one transaction (1.14.23). Since 1.14.42 a call that brings the wallet's permit with it (Aave `supplyWithPermit` and `repayWithPermit`, the Uniswap `selfPermit` and `selfPermitIfNecessary`) is held to the cap as an approval; `selfPermitAllowed` and a V2 `approveMax` carry no amount to compare, and the refusal of unlimited approvals covers them. A call to an aggregator (the Multicall3 family, `multiSend(bytes)`) is read for what the wallet has signed: a permit wrapped in it is judged as it is alone, a wrapped ERC-3009 or Permit2 signature transfer is refused, and so is a batch that cannot be decoded, wraps more than 512 calls, carries a delegatecall entry (1.14.46), has entries that share their bytes (1.14.46) or nests two levels deep; any other wrapped call passes, since an aggregator that calls as itself can only pull what an approval allows. One that a token trusts to name its caller (ERC-2771) is outside the cap. A collection that answers `decimals()` (an ERC-404 style hybrid) is priced as the token it says it is: there the cap compares the number in the call with the ceiling and cannot tell a token id from an amount. An ERC-3009 signed transfer sent to a contract that is not a token is refused, since that contract can pass it on to the token it was signed for and the calldata does not name it (1.14.43).
- `AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS`: set to `1` to let calldata the token cap cannot price reach a token contract or Permit2 (refused by default while the cap is set)
- `AGENTWALLET_ALLOW_UNLIMITED_APPROVAL`: set to `1` to let an unlimited ERC-20 allowance (`approve_token` with `"max"`, `approve_permit2` with no amount) or an NFT operator grant (`setApprovalForAll`) through while no spend policy is set; refused by default, and always refused under a policy. The default holds inside a `multicall` too (1.14.23): with no policy set a batch is read for such a grant, and a batch that cannot be read for one (it does not decode, wraps more than 64 calls, or nests a multicall two levels deep) is refused. Since 1.14.42 a batch sent through an aggregator contract (the Multicall3 family, `multiSend(bytes)`) is read for a signed one as well, up to 512 calls; a plain `approve` sent through Multicall3 at its usual address is the aggregator's own and passes, and through any other aggregator it is refused when unlimited. The default also covers a call that carries an unlimited permit in its own arguments (Uniswap V2 `removeLiquidity...WithPermit` with `approveMax`, Aave `supplyWithPermit`, Uniswap `selfPermit`); sent through Multicall3 at its usual address such a call permits for Multicall3 and not for the wallet, so it passes there. Since 1.14.40 it also holds for a signed Permit2 permit, single or batch, sent to any contract that can forward it to Permit2 (the Uniswap V4 position manager is one), alone or inside a `multicall`; with no policy set a bounded one goes out as before. With the variable set to `1` a batch is not read at all
- `AGENTWALLET_TOKEN_DECIMALS`: pin decimals for tokens outside the registry (`8453:0x<token>=6,<mint>=9`; a mint may carry a Solana chain id, `900:<mint>=9`, and then applies on that cluster only; two entries that pin one token at different decimals stop the server, 1.14.21); a pin is used for amounts and caps instead of asking the RPC
- `AGENTWALLET_MAX_TX_SOL`: ceiling per native SOL transfer (also charged for the rent of a recipient token account an SPL send has to create). It does not cover SPL token amounts: `AGENTWALLET_MAX_TX_TOKEN` does, on Solana as on EVM
- `AGENTWALLET_MAX_AUTOPAY`: ceiling per x402 auto-payment in stablecoin units (default `1`); `AGENTWALLET_AUTOPAY_ASSETS` opts native or non-stable assets in; `AGENTWALLET_X402_MAX_TIMEOUT` bounds how long a signed authorization stays valid (default 3600 seconds)
- `AGENTWALLET_SOLANA_RPC_<chainId>` (or `AGENTWALLET_SOLANA_RPC` for all clusters): the RPC's genesis hash is checked against the chain id before anything is sent, and an EVM RPC's `eth_chainId` likewise, so one URL cannot silently serve a different network than the one requested
- `AGENTWALLET_TOKEN_RISK=0`: skip the GoPlus lookup `approve_token` performs (a third-party call that reveals which token you are about to approve). Write `0`; any other spelling stops the server (1.14.33)
- `AGENTWALLET_CHAIN_ID`: the chain used when a call names none (default 8453). Decimal digits only; any other value stops the server at startup (1.14.20). A Solana chain id (900, 901, 902) makes such a call a Solana transfer, and `data` beside it is refused (1.14.26)
- `AGENTWALLET_LEGACY_PAYWALL_ORIGINS`: comma-separated https origins whose legacy-shaped 402 may be settled by an on-chain transfer proved by hash; every other host gets a signed authorization

- `AGENTWALLET_POLICY`: a spend policy file (see below) that bounds sums, hosts, recipients, chains, assets and tools; `AGENTWALLET_LEDGER` names the ledger it is enforced from (an absolute path, or one relative to the policy file)
- `AGENTWALLET_KEYFILE_PASSPHRASE` or `AGENTWALLET_KEYFILE_PASSPHRASE_FILE`: opens an encrypted keyfile (see below)
- `AGENTWALLET_WEBHOOK_URL` (https, or http on localhost; a URL with a user or password in it stops the server at startup since 1.14.27, because such a URL cannot be fetched) and `AGENTWALLET_WEBHOOK_SECRET`: every ledger line is POSTed as JSON, signed `X-AgentWallet-Signature: sha256=<hmac>` when a secret is set; a webhook never delays or fails a signature

Every `AGENTWALLET_*` variable is validated at startup: a malformed cap stops the server rather than reading as "no limit", and an unrecognised name (a misspelled cap) stops it too. The on/off settings (`AGENTWALLET_APPROVALS`, `AGENTWALLET_TOKEN_RISK`, `AGENTWALLET_ALLOW_UNKNOWN_TOKEN_CALLS`, `AGENTWALLET_ALLOW_UNLIMITED_APPROVAL`, `AGENTWALLET_PERMIT2_AUTO_APPROVE`) take `0` or `1`. Since 1.14.33 any other spelling (`false`, `true`, `off`, `yes`) stops the server with an error that names the setting; until then `AGENTWALLET_TOKEN_RISK=false` left the lookup running and `AGENTWALLET_APPROVALS=false` left approval requests on, without a word. Space around the value is ignored and a blank value is the default. `wallet_mode` reports every guard with its parsed value. Tool arguments are strict: an unknown argument name (a typo in `max_payment`) is an error, never silently ignored. `pay_x402` signs one live authorization per resource; a second, different requirement for the same resource (another amount, recipient, asset, scheme or chain, or for `upto` another facilitator) is refused until the first expires unless `fresh_authorization` is passed. The headers the caller passes are part of the purchase, as the method and the body are (1.14.32): a call that differs only in a header (an account, a tenant or an item named there) signs its own authorization and passes the policy, the cap and the confirmation again, where it used to be sent the first call's authorization. Header names are compared without regard to case, and since 1.14.34 the headers are compared as they are sent: space around a value, two spellings of one name, and an `Accept: application/json` written out are the same request and the same purchase. Since 1.14.35 that holds in any case of the name: a caller's `accept` or `content-type` replaces the default this tool would have sent, where it used to be sent beside it and counted as another purchase. A Solana recipient or mint keeps its case in that comparison (1.14.35), since there a letter in the other case is another address. `quote_x402` refuses what `pay_x402` would; since 1.14.32 that includes an `exact` requirement in a token with no EIP-3009, and since 1.14.35 an amount above the local per-transaction cap for its asset (`AGENTWALLET_MAX_TX_TOKEN`, `AGENTWALLET_MAX_TX_NATIVE`, `AGENTWALLET_MAX_TX_SOL`) and a requirement too large to echo into the payment header. Since 1.14.36 a hosted wallet's quote for a broadcast payment above the cap (the chain's own coin, Solana, an AgentWallet receipt paywall) is a refusal: an emailed approval covers a signed authorization only, and the quote used to name it as the way through. What only the signing step can know (whether the node answers at that moment, the balance, a confirmation the human declines, the paying wallet's allowance to Permit2 for an `upto` payment) is still for `pay_x402` to report; a quote for an `upto` option says so in `needs_permit2_allowance`, since it names no wallet. Once `pay_x402` has sent a signed authorization or broadcast a transfer, an endpoint's refusal (a 402, a 5xx, `success: false`) is reported with `payment_made: null` and a `payment_note`, where it used to read `false` (1.14.32): the endpoint holds the authorization and can settle it until it expires. An answer too large or too deeply nested to show no longer costs the result; `response_error` says why the body is missing. When the retry that follows an automatic payment to the API host fails, the error names the payment that was already made (1.14.32). A resource is the URL's origin, path and query: the host in its canonical form (without a trailing dot, and since 1.14.36 an IPv6 address that only wraps an IPv4 one is that IPv4 address, as it is to the host lists), the path with its percent-encoding normalised (`/it%65m` is `/item`, since 1.14.23), and the query with its percent-encoding normalised the same way (`?id=%31` is `?id=1`, since 1.14.42; `+` and `%20` stay two spellings), its order as written, so the same parameters in another order are another resource, because a server may give the order a meaning. The request itself goes out as the caller wrote it. Nothing past that normalisation is treated as the same resource: `/item` and `//item`, `/item` and `/item/`, or `/Item` on a server that ignores case are each a resource of their own, as they are to the URL standard, and every payment to any of them is held to the caps and the budget. The resource is the URL the call names: a URL that redirects to another on the same origin before the endpoint asks for payment is a resource of its own too, so two URLs that redirect to one paid page are two resources. `pay_x402` and `quote_x402` refuse a URL with a user or password in it (`https://user:password@host/`), on the first URL and on a redirect target, before anything is sent (1.14.27), and the user and password of any URL are removed from every tool error. `AGENTWALLET_DASHBOARD_URL` (the hosted dashboard link `export_wallet_key` shows; default `https://hifriendbot.com/wallet/`) must be https, or http on localhost, with no credentials, like `AGENTWALLET_API_URL`; any other value stops the server at startup (1.14.27). That guard is kept in the memory of one process: two agentwallet-mcp processes asked to pay the same resource at the same time, or one process restarted while an authorization is still valid, each sign their own authorization, and the budget counts both. A tool call the client cancels (MCP `notifications/cancelled`) goes no further than its reads: since 1.14.37 every tool that sends or signs checks for the cancellation before anything is reserved or signed, as `pay_x402` has since 1.13.16, and what was reserved for a cancelled call is released. Since 1.14.38 the same holds on the hosted paths that are not a plain send or sign: the x402 signing routes, the request that emails the owner for an approval, the retry behind an automatic 402 payment, and creating, pausing or deleting a wallet. A request the hosted signer already has, or a transaction a node already has, cannot be called back. Node.js 22.19 or newer is required.

### Spend policy: bounding sums, not just single payments

A per-transaction cap bounds one signature. It cannot see that the five hundredth payment of 0.99 under a cap of 1 is the five hundredth. A spend policy can. Point `AGENTWALLET_POLICY` at a JSON file:

```json
{
  "version": 1,
  "name": "research agent",
  "budget": { "daily": "5", "monthly": "50" },
  "native_budget": { "8453": { "daily": "0.01" } },
  "hosts": { "allow": ["*.example.com", "api.ozdreamtools.de"], "deny": ["evil.example.com"] },
  "per_host": { "*.example.com": { "daily": "2", "per_payment": "0.25" } },
  "recipients": { "deny": ["0x0000000000000000000000000000000000000000"] },
  "chains": { "allow": [8453, 900] },
  "contracts": { "allow": ["8453:0x2626664c2603336E57B271c5C0b26F421741e481"] },
  "approval": { "above": "0.50", "max": "20" },
  "tools": { "allow": ["pay_x402", "quote_x402", "discover_x402", "get_balance", "list_payments", "spend_policy", "wallet_mode"] }
}
```

- **`budget`**: rolling dollar budgets (last 24 hours, last 30 days, lifetime) across every chain, counting x402 payments, stablecoin transfers and stablecoin approvals in registry stablecoins. A `budget` with none of `daily`, `monthly` and `total` in it, or a `per_host` entry with none of `daily`, `monthly` and `per_payment`, stops the server (1.14.30): it would bound nothing while reading as a limit. A spend no dollar limit can price (a token outside the registry) is refused while a `budget` or a `per_host` entry is set, unless `"unpriced_spends": "allow"`; a `per_host` entry refuses it for payments to the hosts it matches (until 1.14.16 only a `budget` set that default, so a policy of `per_host` ceilings alone let such payments through uncounted). That is the default. `"unpriced_spends": "refuse"` written in the file holds everywhere (1.14.35): every spend no dollar limit can price is refused, with or without a `budget`, to any host or to none, and so is the coin of a chain that has no `native_budget` entry. Until then the word was applied like the default, so beside a `native_budget` alone it refused nothing while `spend_policy` reported it. The chain's own coin is such a spend to a host with a `per_host` entry, whether or not the chain has a `native_budget` (1.14.17). An SPL send is priced at the mint's own decimals; a `token_decimals` hint that disagrees with the mint is refused before any request is made, and a send that names none goes out at the mint's own (a local send assumed 6 until 1.14.31, which refused every other mint). A `native_budget` is not a dollar limit: a policy that sets one and no `budget` bounds the chain's own coin and leaves token spends unbounded, so add a `budget` or an `assets.allow` list to bound those.
- **`native_budget`**: the same per chain, in the chain's own coin. It counts value, not fees: the gas a transaction pays is outside it and outside the dollar budget, and is bounded per transaction by `AGENTWALLET_MAX_FEE_NATIVE`. It counts native transfers, native x402 payments and the native value sent into any contract (`wrap_eth`, `send_transaction` with value and calldata), transfers and approvals made through the token contract a chain gives its own coin (Celo, Metis, the Moonbeam family, Stable and the Arc testnet since 1.14.42; Arc, the XRPL EVM sidechain, peaq, Shardeum, KiiChain, Layer Edge, Lithosphere, VFlow, the TAC testnet and testnets of some of these since 1.14.44; in local mode, on any other chain you add that has a budget here, a transfer through a contract recognised as the coin's, in the way described at `AGENTWALLET_MAX_TX_NATIVE`, is refused, since this budget would not count it), including value carried on a token transfer or approval call (a payable token contract keeps it, so it is a second spend, to that contract) and the rent an SPL send pays to create the recipient's token account (the recipient owns that account and can close it for the lamports; the ledger records it as its own line, method `rent`, to the recipient, and `assets.allow` does not need to list `native` for it; in local Solana mode the signer creates the account only on the rent that was reserved, so if the account is closed between the policy's reading and the send, the send is refused and nothing is signed). `quote_x402` judges that rent line as `pay_x402` does (1.14.39): for an SPL payment to a recipient with no token account it makes the same reading, answers `would_pay: false` when the policy refuses the SOL, and names the rent in `token_account_rent` when it would pay. A hosted wallet pays that rent too, on a send and on a signed transaction the caller broadcasts, so since 1.14.34 a hosted SPL send or sign reserves it the same way whenever the policy counts or refuses SOL on that chain (a `native_budget` entry for it, or the unpriced rule at refuse). The reading is made by this process through `AGENTWALLET_SOLANA_RPC_<chainId>`, `AGENTWALLET_SOLANA_RPC` or the public endpoint; if it fails the send is refused, and the custodian reads the account again on its side when it builds the transaction. The dollar budget has no price for the chain's coin, so on a chain with no `native_budget` entry a native spend is an unpriced spend: refused while a `budget` or a `per_host` ceiling is set, unless `"unpriced_spends": "allow"`. Give every chain the wallet spends on an entry. An entry does not open a host with a `per_host` ceiling to payment in the coin (1.14.17): that ceiling is in dollars and the host names the asset it is paid in, so an x402 payment in the chain's coin to such a host is refused unless `"unpriced_spends": "allow"`, under which `native_budget` counts it. Until 1.14.17 an entry for the chain let such a payment through, held by `native_budget` alone. A key is the chain id in plain decimal (`"8453"`); a key spelled any other way, such as `"08453"`, matched no chain and bounded nothing, and since 1.14.17 stops the server at startup.
- **Approvals are spends.** An ERC-20 allowance (`approve_token`, `approve_permit2`, `increaseAllowance`, `increaseApproval`, either `approveAndCall`, Permit2 `approve`, a signed `permit` in its EIP-2612, DAI or Permit2 shape, or the same calldata through `send_transaction`) is what the spender will take later, so it is priced, checked and reserved on the ledger when it is granted, the spender is checked against the recipient lists, and an unlimited approval (2^128 base units or more) is refused, since no budget can count it; grant an exact amount. An operator grant (`setApprovalForAll`, ERC-777 `authorizeOperator`, EIP-6909 `setOperator`) is unbounded by construction and refused the same way. The signed approval of one NFT, `permit(address,uint256,uint256,uint8,bytes32,bytes32)` as the Uniswap V3 position manager defines it, is an NFT approval like ERC-721 `approve`: unpriced, held to `assets.allow` by the contract called, refused inside a `multicall`, and its spender is checked against the recipient lists (1.14.38; from 1.14.21 only the spender was read). Taking such a grant away (`setApprovalForAll(x, false)`, `setOperator(x, false)`, a DAI-style `permit` with `allowed` false) reserves nothing, and under a policy it is a call the policy cannot price like any other: it goes out at a contract in `contracts.allow` (or with `unknown_calls` set to `"allow"`), and it is refused when it carries an address in `recipients.deny` (1.14.24; it used to go out at any contract). Every token mover the standards define is a spend to its recipient: ERC-20 `transfer` and `transferFrom`, the ERC-677 and ERC-1363 `transferAndCall` and `transferFromAndCall` shapes, the ERC-223 `transfer` with data, the ERC-3009 `transferWithAuthorization` (1.14.42), ERC-777 `send` and `operatorSend`, and the ERC-721, ERC-1155 and EIP-6909 transfers, which no budget can price and so are refused under a dollar budget unless `unpriced_spends` is `"allow"`, with the recipient checked either way. A redemption of the wallet's own position is a spend too: ERC-4626 `redeem` and `withdraw` are spends of the vault to the receiver (unpriced, like an NFT), and Aave `Pool.withdraw` is a transfer of the underlying to the receiver, priced only at a pool the operator listed in `contracts.allow` (or under `"unknown_calls": "allow"`): the call names its token in the calldata, and the policy cannot tell a pool from any other contract that would read those words (1.14.16). The calls that pay into such a position, or draw on it, name the account they credit or pay, and that account is checked against the recipient lists (1.14.20): ERC-4626 `deposit` and `mint`; Aave `supply`, `deposit`, `supplyWithPermit`, `repay` and `repayWithPermit`; Morpho Blue `supply`, `supplyCollateral`, `repay`, `borrow`, `withdraw`, `withdrawCollateral` and `setAuthorization`; and Compound III `supplyTo`, `supplyFrom`, `withdrawTo`, `withdrawFrom`, `transferAsset`, `transferAssetFrom` and `allow` (a revocation of either grant is not checked). Since 1.14.37 a manager grant itself is refused under a policy, whoever it names: Morpho `setAuthorization` and `setAuthorizationWithSig`, Compound III `allow` and `allowBySig`, and Balancer `setRelayerApproval`, with the flag true, have no amount and cover whatever the wallet holds there now and later, so no budget can count them, as with an operator grant. Until then such a grant was held to the recipient lists alone. Taking one away still passes. The same check reads the recipient of the calls a router, a position manager or a vault is usually listed for: the Uniswap V3 router's `exactInputSingle`, `exactOutputSingle`, `exactInput` and `exactOutput` in both router versions, `unwrapWETH9` and `sweepToken` with their fee variants (both recipients), the V2 router's swaps and its `addLiquidity` and `removeLiquidity` family, the V3 position manager's `mint` and `collect`, and the Balancer V2 vault's `joinPool`, `exitPool`, `swap` and `batchSwap`. Where a router reads a recipient of 1 as the caller, the wallet is the recipient and the call passes; where it reads a word as the router itself (2 on SwapRouter02, 0 on the original V3 router), the router is checked as the recipient, because it then holds the proceeds for whoever sweeps them. Any other value is checked as the address it is, 0 on SwapRouter02 included, which pays the zero address. A `multicall` (`multicall(bytes[])` and the two Uniswap periphery variants) is read call by call: a wrapped call the policy prices, such as a `redeem`, a `transfer` or an approval, is refused, because it is counted only when sent as its own transaction, and the account check applies to each wrapped call. Calls wrapped in an aggregator (Multicall3 `aggregate`, `aggregate3`, `aggregate3Value`, `tryAggregate` and the two `blockAndAggregate` forms, and `multiSend(bytes)`) are read the same way, up to 512 of them, each against its own target, and a target the aggregator passes native value on to is checked as a recipient (1.14.42). The calls that pay into a position stay unpriced calls (the two Aave `WithPermit` ones apart, see below): the contract must be listed, and nothing is reserved for them, because what a deposit or a repayment pulls is what an approval already counted. If the agent deposits for the wallet itself and `recipients.allow` is set, the wallet's own address has to be in it, as it does for a redemption, and for a `WithPermit` call the pool as well, as for an approval. A call to any other contract (a router, a bridge, a protocol whose payout shape is not listed here) is refused under a policy unless the contract is in `contracts.allow` or `unknown_calls` is `"allow"`, since 1.14.11: the policy cannot tell what such a call moves, so the operator decides which contracts may receive one. A listed contract's unpriced call reserves nothing beyond the native value it carries: it can only pull what an approval already granted, or pay out a position in a shape the policy does not know. Listing a contract therefore vouches for every call it accepts. `recipients.allow` binds the shapes named in this paragraph and no others; for any other shape the one list check is that its arguments carry no address in `recipients.deny` (1.14.20), applied to each call a `multicall` wraps as well. Since 1.14.30 the calldata is read at every byte, so a denied address is found in an argument word whatever the other 12 bytes hold, in a dynamic argument at an offset that is not a multiple of 32, and packed with no padding inside a `bytes` argument such as a swap path; an address that is not in the calldata as its 20 bytes (one a contract derives or looks up) is not seen. Since 1.14.35 the same reading is made for `contracts.deny`: a contract denied on the chain is refused anywhere in the arguments of such a call, so a denied token cannot be the loan token of a borrow, the asset of a withdrawal or a hop of a swap path at a listed contract. Since 1.14.38 `contracts.deny` also binds the other party of a call the policy prices: a denied contract is refused as the spender of an approval and as the recipient of a token transfer or an x402 payment. And the token a call in this paragraph takes from the wallet or pays out of its position is held to `assets.allow`, as a transfer of it is: the reserve of an Aave `supply`, `deposit` or `repay` and the reserves of a `flashLoan`; the loan token of a Morpho `supply`, `repay`, `borrow` or `withdraw` and the collateral token of `supplyCollateral` or `withdrawCollateral`; the asset of the Compound III supply, withdraw and transfer calls; the token a Uniswap V3 or V2 swap sells (the first token of its path, or the last for an exact output); both tokens of the V2 liquidity calls and of a V3 position `mint`; and every asset of a Balancer `joinPool`, `exitPool`, `batchSwap` or `manageUserBalance` and the one a `swap` sells. Since 1.14.36 the same holds for the rest of that family: the token a `sweepToken` pays out, the collateral a Compound III `buyCollateral` buys, the asset of the two-argument Compound `supply` and `withdraw`, and the chain's own coin where a call pays it out with no value of its own (`unwrapWETH9`, and the coin leg of the V2 `removeLiquidityETH` calls), which needs `native` on the list. Three shapes move a token their calldata does not name: an ERC-4626 `deposit` or `mint` takes the vault's underlying, a V3 position `collect` or `increaseLiquidity` moves the position's two tokens, and a `buyCollateral` pays in the market's base asset. Each is held to the list by the contract called (the vault, the position manager, the market): put that contract's address in `assets.allow`, as a redemption from the same vault already needs, and the call is refused until it is there. `unwrap_eth` takes the wrapped coin from the wallet, so the wrapped token has to be on the list (1.14.36); a short amount word in an unwrap is refused with or without a policy. The token a swap buys is not held to the list; it is paid to the recipient, who is checked, unless it leaves through a `sweepToken` or an `unwrapWETH9`, which name what they pay. A call in this list whose token cannot be decoded is refused while `assets.allow` is set. A shape that is not in this list is not read for a token: listing its contract in `contracts.allow` vouches for the whole call. List only the contracts whose every function the agent may call, and keep the approvals granted to them small. A signed Permit2 `permit` sent to a contract that forwards it is counted like one sent to Permit2 itself: reserved as an approval, with its spender and its token held to their lists, at a contract in `contracts.allow` (or with `unknown_calls` set to `"allow"`); a batch permit sent there is refused, bounded or not, alone or inside a `multicall` (1.14.41). Since 1.14.42 Permit2's own `approve` sent to such a contract is counted the same way, and the Permit2 calls that move tokens (`transferFrom`, `permitTransferFrom`, `permitWitnessTransferFrom` and their batch forms) are refused at every contract, as they are at Permit2 itself. A protocol call that carries the wallet's EIP-2612 permit in its own arguments is read for it too (1.14.42): Aave `supplyWithPermit` and `repayWithPermit` are reserved as an approval of the asset to the pool and the Uniswap `selfPermit` calls as one of the token to the router, and a permit that leaves an unlimited allowance (`approveMax` on the V2 router `removeLiquidity...WithPermit` calls, an unlimited amount on the Aave ones and on `selfPermit`, either `selfPermitAllowed`) is refused under a policy, and by default without one (`AGENTWALLET_ALLOW_UNLIMITED_APPROVAL`). Permit2 is never admitted this way: a call to it that the policy cannot price (`permitBatch`, `transferFrom`, `permitTransferFrom`, `lockdown`, nonce invalidation, or an unknown selector) is refused under a policy whatever the lists say, since each moves tokens or changes what may be moved. With no policy set, a `permitBatch` that grants an unlimited allowance is refused by default, as Permit2 `approve` and the single `permit` are (1.14.38). An EIP-2612 permit or an ERC-3009 signed transfer names no token: it acts on the token it is sent to. Under a policy it is refused at a contract that does not answer as a token, listed or not. A signed transfer at a token this server does not know needs that contract in `contracts.allow` or `assets.allow` (or `unknown_calls` set to `"allow"`), and so does a signed permit, the one for a single NFT included, while `contracts.deny` names a contract on that chain. On a chain this package lists as having a token contract for its coin (Celo, for one) a permit needs it as well while `native_budget` covers that chain (1.14.45); on another chain you add yourself, a permit of the coin that a contract passes on is recorded under that contract and not counted there. A `receiveWithAuthorization` wrapped in a `multicall` is refused unless the contract is a token this server knows (1.14.43).
- **`hosts`**, **`per_host`**: which endpoints `pay_x402` may pay, and how much per host per day, per month and per payment. A denied host is never contacted, not even for a quote, and not through a redirect: every hop of a quote or a payment is checked against `hosts.allow` and `hosts.deny` before it is contacted (1.14.23). Under `hosts.allow` that means an allowed endpoint that redirects to a host outside the list (its `www` name, a CDN, a login page) is refused until that host is listed. An entry names a host on every port, and one written with a port stops the server. A host is matched by its canonical DNS name (lowercase, the root label's trailing dot removed), so `api.example.com.` and its percent-encoded spelling are `api.example.com` to every list and to the ledger's per-host sums. Every `per_host` entry that matches a host binds it, whichever is listed first, and the lowest `per_payment` among them applies. `per_payment` binds every payment that names the host, including the automatic payment a hosted wallet makes when the API host answers 402 (since 1.14.17; before that only `pay_x402` checked it). The ceilings are in dollars: a payment in an asset they cannot price is refused unless `unpriced_spends` is `"allow"`, and is then compared with `per_payment` in the asset's own units; the `daily` and `monthly` ceilings of the entry add up dollars only, so such a payment is not counted toward them (`native_budget` counts the chain's coin). A wildcard entry such as `*.example.com` is one ceiling shared by all the subdomains it matches (since 1.14.16; before that each subdomain had the whole ceiling to itself), and it does not match the apex `example.com`, which needs its own entry. An entry is written the way a URL writes the host (1.14.35). An IPv4 address is in dotted decimal: `0x08080808`, `134744072` and `010.0.0.1` are addresses a URL writes another way, so such an entry matched nothing, and it now stops the server with the spelling to write. An IPv6 address is in brackets in its shortest form, such as `[2606:4700:4700::1111]`; no entry could name one before. An IPv6 address that only wraps an IPv4 one (`[::ffff:203.0.113.7]`) is that IPv4 host to every list and to the per-host sums. An ISATAP address such as `[2600::5efe:808:808]` is not: anyone who holds an IPv6 prefix can form one with any IPv4 address in it, so it is a host of its own and an entry has to name it. A deny entry or a ceiling names one host: the same server reached under another name or another address is another host, which is what `hosts.allow` is for.
- **`recipients`**: where funds may go (transfers, x402 `payTo`, approval spenders, contracts that receive native value). The allow list covers those funds destinations; the contract a call is aimed at (a token being approved, a router) is checked against the deny list, the chain list and the `contracts` lists. An EVM address is written with its `0x`. Forty hex digits without it stop the server (1.14.32), here and in `contracts` and `assets`: an entry with no zero digit used to load as a Solana address and match nothing.
- **`chains`**, **`assets`**: allow lists; an asset entry can be scoped `"8453:0x..."` or be the word `native`.
- **`contracts`**, **`unknown_calls`**: what the wallet may call with calldata the policy cannot price. The policy prices the token movers, approvals, permits and redemptions listed under "Approvals are spends" below; any other calldata (a swap, a bridge, a protocol call) is refused under a policy unless the contract is in `contracts.allow` (entries scoped `"8453:0x..."` or bare), because a shape the policy does not know could be moving anything. `"unknown_calls": "allow"` restores the pre-1.14.11 behaviour of passing such calls as zero-value contract calls, with their native value still counted. `contracts.deny` refuses every call to a contract, priced or not, including a send with no calldata, which still runs the contract's receive or fallback code (1.14.20), and a call that names its token in the calldata (Aave `Pool.withdraw`, Permit2 `approve` and `permit`), where the contract called is the pool or Permit2 and the token is checked as well (1.14.16). The deny lists also bind what `pay_x402` signs for, which never passes through a send: the token of an `exact` or `upto` payment, and for `upto` Permit2, the x402 proxy that spends the authorization and the endpoint's facilitator; and they bind the mint of an SPL send (1.14.17). A priced call that names its token in the calldata and is not tied to one known contract (Aave `Pool.withdraw`) also needs its contract in `contracts.allow`, like an unpriced call; Permit2 is one known address per chain and does not. Listing a contract admits every call to it: the recipient lists still bind the account or recipient that the ERC-4626, Aave, Morpho Blue, Compound III, Uniswap and Balancer calls listed under "Approvals are spends" name, a `multicall` may not wrap a call the policy prices, and `recipients.deny` refuses any unpriced call that carries a denied address as an argument word, but a receiver inside a shape the policy does not know is not checked against `recipients.allow` (1.14.20). Without a policy nothing is refused on this ground; the default refusal of an unlimited approval, alone or inside a `multicall`, is a separate rule and applies with or without one. So is the refusal of calldata sent to the wallet's own address in local mode (1.14.33): listing that address in `contracts.allow` does not lift it, and neither does `"unknown_calls": "allow"`.
- **`approval`**: above `above`, every x402 payment is put to the human at the MCP client through [elicitation](https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation) (the client shows the amount, token, recipient and resource and asks yes or no; a client that declared no elicitation support cannot answer, so the payment is refused). The question quotes the endpoint's own description as one printable line: since 1.14.29 control characters, terminal escape sequences and text-direction overrides are removed from endpoint text before a person or the agent reads it, and since 1.14.35 so are the characters that draw nothing (the Unicode tag block, zero-width characters, direction marks and variation selectors), which a person cannot see and a model can read. In local mode an accepted answer may admit a payment above the per-payment cap, up to `max`. `above` is a dollar figure: a payment in an asset the policy cannot price in dollars (the chain's own coin, or a token outside the registry that `AGENTWALLET_AUTOPAY_ASSETS` opted in) is always put to the human while `above` is set (1.14.23). `max` is compared in the asset's own units, as the per-payment cap is, and since 1.14.38 the question names the asset beside both figures. The threshold covers x402 payments only, including, since 1.14.30, the automatic payment a hosted wallet makes when the API host answers 402 (until then only `pay_x402` asked): `transfer`, `transfer_token`, `send_transaction` and `approve_token` are bounded by the budgets and the lists and never ask. Since 1.14.30 every string in every tool result is printable too, whichever tool built it: a token's name and symbol, a Bazaar listing, a ledger line and a simulation's refusal included. Budgets are never lifted by anyone's approval.
- **`tools`**: the tools the model sees. A payer-only deployment exposes seven; the rest are not registered. `wallet_mode` and `spend_policy` are always present so the operator can see what the server is. An entry that names no tool this server has (a misspelling) stops the server and lists the tools (1.14.32); it used to load and hide nothing. The same holds for a list entry that could never match (1.14.34): a chain prefix of `0` or one too large to be a chain id, an EVM address under a Solana chain id or a Solana address under any other, text that is not a Solana address (it does not decode to 32 bytes), a Solana address in `contracts.allow` (which lists EVM contracts; `contracts.deny` does take a mint), and an `approval` block with neither `above` nor `max`.

An unknown key stops the server, so a misspelled `budgets` cannot run unbounded. So does a key written twice in one object (1.14.36): JSON keeps only the last of two equal keys, so a second `budget` or `recipients` further down the file used to replace the first without a word, and the error now names the field. `spend_policy` reports the file, its sha256 (compare it with the file you reviewed), what each budget has spent and has left, and which tools the policy hid. `quote_x402` answers "would this be paid?" for a URL before anything is signed.

**The ledger.** Budgets are enforced from an append-only, hash-chained JSONL file (`AGENTWALLET_LEDGER`, or the policy's `ledger`, or `agentwallet-ledger.jsonl` beside the policy when a budget needs one). A relative path, in either place, is read from the policy file's directory, and `spend_policy`, `wallet_mode` and `list_payments` report the ledger's full path. Until 1.14.46 a relative `AGENTWALLET_LEDGER` was read from the directory the server was started in, so a client that starts it in the open project kept one budget per project; if a ledger with entries is found there and the one beside the policy is missing or empty, the server stops at startup and names both files, so that what was spent still counts. If both hold entries it starts, and says on stderr which file is not counted. With no policy there is no such directory: a relative path is still read from the directory of the start, and the server says so on stderr. A spend is reserved on it before the signature exists; a reservation whose signing fails is voided by a later line; the endpoint's or chain's answer is settled onto it afterwards. A spend that may already be on the wire (a broadcast that failed after the bytes left, a hosted request the API host took and then dropped or answered with a 5xx or, since 1.14.25, with a redirect, which is never followed, any host answer that carries a transaction hash) is kept counted as `unknown` rather than voided; a failure before anything left this process, including a policy or local-mode refusal, or a 4xx refusal from the host, is voided, or never written (a local `sign_transaction`, 1.14.42), and never consumes budget. In local Solana mode a failed broadcast is read the same way (1.14.16): the node's own refusal (a JSON-RPC error from its preflight simulation, or an HTTP 4xx) is voided, except the answer that the transaction has already been processed, which means the cluster has it (1.14.42); that, a 5xx, a timeout or a dropped connection after the signed transaction was handed over are kept counted as `unknown`, with the signature in the error. The two hosted routes that sign an x402 authorization are read the same way since 1.14.39: a 4xx is the host's refusal and voids the payment's line, and no answer after the request went out, a redirect, a 5xx, or a 2xx that cannot be read or holds no valid signature keeps it counted as `unknown`, because the signer may have signed and used an approval it was given. A hosted send is forwarded with the chain the policy priced it on (`chain_id`, else `AGENTWALLET_CHAIN_ID`, else 8453), and a custodian answer naming another chain is written onto the ledger line as a mismatch. The chain is verified on every read, and a ledger that does not verify refuses every spend until the operator has looked at it. Several agentwallet-mcp processes may share one ledger (two MCP clients on one wallet): the file is re-read before every check, and the check-and-append step holds an exclusive lock file (`<ledger>.lock`) across processes, so the budget is one budget however many processes enforce it; a lock older than 30 seconds is treated as left by a dead process and reclaimed in one step through `<ledger>.lock.reclaim`, and a release removes only the lock it took. A process still reading the file when its lock passes that age (a very large ledger on a slow or loaded host) can have the lock taken over while it is alive; it looks at the lock again before it writes, and when the lock is no longer its own it writes nothing on what it read and starts its check over from a fresh read (1.14.24). A transaction signed without being broadcast (`sign_transaction`) is reserved and counted like a send, since whoever holds it can broadcast it. A call that moves two things (a token transfer that also carries native value) is two lines, reserved in turn and released together when either is refused. An x402 authorization the endpoint answered with a refusal stays counted: the endpoint holds a valid signature until it expires, and its answer does not prove what it did with it. A paid request the endpoint redirected to another origin is recorded as `unknown` for the same reason (1.14.23; it used to read `not_delivered`). `list_payments` reads it, `export_receipts` turns it into CSV or JSONL (a payment answered `paid` keeps that outcome when a re-sent request is answered otherwise later; `list_payments` and the JSONL show the later answer as `last_retry`, 1.14.23), and `AGENTWALLET_WEBHOOK_URL` receives every line as it is written. The ledger is a file the server's own user can write. The chain shows a line changed or removed in the middle, and a running server notices its file being rewritten, but lines removed from the end while no server is running leave a shorter chain that still verifies. Anything with that file access can also read the key or the API credentials and edit the policy, so a policy does not bound it; the webhook is the record kept off the machine. An error answer that carries the signature or the signed transaction, or that cannot be read to the end, is not a refusal, whatever its status: the spend stays counted, and a 402 of that kind is not paid (1.14.43).

### Encrypted keyfiles

A plaintext key in a shell config or a file is readable by anything that can read the disk. Seal it:

```bash
npx agentwallet-mcp encrypt-keyfile ./plain.key ./agent.keyfile
```

The passphrase is asked for on the terminal (or taken from `AGENTWALLET_KEYFILE_PASSPHRASE` for scripted use); scrypt derives the key and AES-256-GCM seals the material, with Node's own crypto and no new dependency. Point `AGENTWALLET_KEYFILE` or `AGENTWALLET_SOLANA_KEYFILE` at the result, set `AGENTWALLET_KEYFILE_PASSPHRASE` or `AGENTWALLET_KEYFILE_PASSPHRASE_FILE`, confirm with `wallet_mode` that the same address appears, then delete the plaintext. A wrong passphrase fails with a fixed message that never includes the key. A passphrase file that other users of the machine can read draws a warning at startup, as a keyfile does, and so does a spend ledger that already existed with such a mode (1.14.38; not on Windows, where the mode bits say nothing). A keyfile that names weaker scrypt parameters than this tool writes (N=2^17, r=8, p=1), or far more work than that, is refused (1.14.20).

**Either mode**, for x402 paywalls you run through the hosted API:

- **Replay protection**: every x402 payment verified on-chain with unique transaction tracking
- **On-chain verification**: x402 payments verified directly on the blockchain with finalized commitment

Bug bounty program: $50 to $500 for responsible disclosure ([details](https://hifriendbot.com/wallet)).

## Links

- **Website:** [hifriendbot.com/wallet](https://hifriendbot.com/wallet)
- **npm:** [agentwallet-mcp](https://www.npmjs.com/package/agentwallet-mcp)
- **Security:** [security@hifriendbot.com](mailto:security@hifriendbot.com), policy and disclosure history in [SECURITY.md](https://github.com/hifriendbot/agentwallet-mcp/blob/main/SECURITY.md)


## Security

`pay_x402` validates the target URL before every outbound request and again on
each redirect hop. IP literals are canonicalized (including IPv4-mapped IPv6
such as `[::ffff:127.0.0.1]` and, since 1.14.28, ISATAP addresses such as
`[2600::5efe:7f00:1]`) and hostnames are resolved, with loopback,
private, link-local, carrier-grade NAT, multicast and cloud-metadata
destinations refused. Since 1.14.29 the documentation, benchmarking and other
special-purpose ranges that hold no public endpoint are refused as well.

Validation and connection use the same DNS answer. Each hop resolves once, and
the socket is pinned to an address from that answer, so a hostname cannot
resolve public for the check and private for the connection. The hostname is
still used for the `Host` header and for TLS SNI and certificate validation, so
pinning is invisible to legitimate endpoints.

Credentials stay with the origin they were given to. If an endpoint redirects
`pay_x402` to a different origin, the caller-supplied `Authorization`, `Cookie`
and `X-PAYMENT` headers, and every other custom header, are dropped before the
next hop; only content-negotiation headers (`Accept`, `Accept-Language`,
`Accept-Encoding`, `User-Agent`, `Content-Type`) are carried. A redirect that
turns a POST into a GET also sheds the body headers. Same-origin redirects keep
everything, as a browser would.

Report security issues privately to security@hifriendbot.com.

## License

MIT
