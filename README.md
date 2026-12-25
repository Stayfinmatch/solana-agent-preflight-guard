# Solana Agent Preflight Guard (`solana-agent-preflight-guard` v1.3.4)

[![npm version](https://img.shields.io/npm/v/solana-agent-preflight-guard?color=14f195&label=solana-agent-preflight-guard)](https://www.npmjs.com/package/solana-agent-preflight-guard)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10b981)](./package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Zero-Dependency Solana SPL & `Token-2022` TLV Rug Firewall, Vanity Address-Poisoning Detector, `x402` Spend Policy Guard & Non-Custodial `/sign` Bridge (`v1.3.4`)**

`solana-agent-preflight-guard` is a pure Node.js (`>= 18`, **0 external npm dependencies**, **0 private keys**) pre-execution security firewall for AI agents, MCP servers, and Solana trading workflows. Before an agent or user swaps into any Solana mint, it parses raw on-chain SPL and `Token-2022` (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`) account bytes directly over JSON-RPC to block catastrophic extensions, detects lookalike address-poisoning attacks, enforces `x402` spend caps, and — when a mint passes safety checks — emits a ready non-custodial **`skarbitraSignUrl`** (`https://trade.skdatalabs.com/sign?...`) for 1-click Phantom / Solflare execution (`15 bps`, `0`-ALT `<= 1020B` pre-simulated `VersionedTransaction`).

## Why Solana AI Agents & Desks Run This Before Every Swap

| Threat Vector | Raw On-Chain Check Performed | Verdict | `skarbitraSignUrl` Handoff |
| :--- | :--- | :--- | :--- |
| **`Token-2022` `PermanentDelegate`** | Binary TLV extension scan (`type = 12`) detecting an active delegate capable of seizing tokens from any holder ATA at any time | **`BLOCK` (Critical)** | **`null` (Suppressed fail-closed)** |
| **`Token-2022` `DefaultAccountState = Frozen`** | Binary TLV extension scan (`type = 25`) detecting honeypot tokens initialized frozen on buy | **`BLOCK` (Critical)** | **`null` (Suppressed fail-closed)** |
| **Predatory `TransferFeeConfig` / `TransferHook`** | Parses `maximumFee` / `transferFeeBasisPoints` (`> 500 bps` tax) and arbitrary CPI `TransferHook` programs | **`WARN` / `BLOCK`** | **`null` on `BLOCK`; populated on `ALLOW`/`WARN`** |
| **Unregulated `FreezeAuthority` + `MintAuthority`** | Distinguishes regulated Circle/PayPal stablecoins (`USDC`, `PYUSD`, `USDG`) from unknown mints with active freeze + infinite-mint keys | **`BLOCK` (`score >= 50`)** | **`null` on `BLOCK`** |
| **4+4 Vanity Address-Poisoning** | Compares candidate recipient prefix/suffix against known trusted counterparties in recent history | **`BLOCK` (`POISONING_SUSPECTED`)** | N/A (Recipient transfer guard) |

## Quickstart for All Client Personas

### 1. AI Chat & IDE Agents (Zero-Config MCP Server — Claude, Cursor, Windsurf)

Add `solana-agent-preflight-guard` directly as a local zero-dependency stdio MCP server:

```json
{
  "mcpServers": {
    "solana-preflight": {
      "command": "npx",
      "args": ["-y", "solana-agent-preflight-guard@1.3.4", "--mcp"]
    }
  }
}
```

Or via Claude Code CLI:

```bash
claude mcp add solana-preflight -- npx -y solana-agent-preflight-guard@1.3.4 --mcp
```

When an agent calls `inspect_solana_mint` on a safe SPL mint (e.g. `BONK` `DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263`), the response includes:
- `verdict`: `"ALLOW"` | `"WARN"` | `"BLOCK"`
- `riskScore`: deterministic `0..100` score + itemized `flags`
- `skarbitraSignUrl`: `"https://trade.skdatalabs.com/sign?chain=solana&in=SOL&out=DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263&amount=100000000&slippageBps=100"` (automatically set to `null` whenever `verdict === "BLOCK"` or the mint is raw `WSOL`).

### 2. CLI Security Audits (Terminal / CI / Pre-Trade Hook)

**Audit Circle USDC on Solana Mainnet (returns ALLOW + skarbitraSignUrl):**

```bash
npx -y solana-agent-preflight-guard@1.3.4 inspect EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
```

**Audit BONK with a custom Solana RPC URL:**

```bash
SOLANA_RPC_URL="https://solana-rpc.publicnode.com" npx -y solana-agent-preflight-guard@1.3.4 inspect DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263
```

### 3. TypeScript / Node.js Agent SDK Integration

```js
import {
  inspectSolanaMint,
  detectAddressPoisoning,
  X402SpendGuard,
} from "solana-agent-preflight-guard";

// 1. Live on-chain SPL / Token-2022 TLV preflight
const audit = await inspectSolanaMint("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", {
  rpcUrl: "https://solana-rpc.publicnode.com",
});
if (audit.verdict === "BLOCK") {
  throw new Error(`Blocked unsafe Solana mint (${audit.riskScore}/100): ${audit.flags.join(", ")}`);
}
console.log("Safe non-custodial Phantom / Solflare sign URL:", audit.skarbitraSignUrl);

// 2. 4+4 vanity lookalike address-poisoning check
const poisoning = detectAddressPoisoning(
  "4GhPjVaGdArELrHXrVRFNAHSJUiNc4ATM7bhb2gA1Z1p",
  ["4GhPjVaGdArELrHXrVRFNAHSJUiNc4ATM7bhb2gA1Z1p"]
);
console.log("Poisoning check:", poisoning);

// 3. Deterministic x402 daily & per-call spend guard
const budget = new X402SpendGuard({
  maxPerCallAtomic: 100_000n, // $0.10 USDC (6 decimals)
  maxDailyAtomic: 2_000_000n, // $2.00 USDC daily cap
  allowedNetworks: ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "eip155:8453"],
});
budget.checkAndRecord({ amountAtomic: 50_000n, network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" });
```

### 4. Headless Execution Handoff (`skarbitra-trader` CLI)

After `inspectSolanaMint` returns `verdict: "ALLOW"`, either present `audit.skarbitraSignUrl` to the user for 1-click browser signing in Phantom/Solflare or execute locally with [`skarbitra-trader@1.1.3`](https://www.npmjs.com/package/skarbitra-trader):

```bash
npx -y skarbitra-trader@1.1.3 jup-swap --input-mint So11111111111111111111111111111111111111112 --output-mint DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 --amount 100000000 --slippage-bps 100
```

## Security & Grant Compliance

- **100% Zero Private Keys**: No wallet signing, no secret key parsing, and zero external npm dependencies.
- **Deterministic Offline Test Suite**: Run `npm test` (`8/8` Node TAP checks covering Base58, regulated stablecoin allowlisting, `Token-2022` `PermanentDelegate` + `DefaultFrozen` binary TLV payloads, vanity address poisoning, `X402SpendGuard`, and `skarbitraSignUrl` suppression on `BLOCK`).

## License

MIT (`LICENSE`) — SK Data Labs (`https://skdatalabs.com` · `https://trade.skdatalabs.com`).
