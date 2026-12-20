# solana-agent-preflight-guard

**Zero-dependency, open-source pre-execution security firewall for Solana AI Agents (`solana.ai`, `Solana Agent Kit`, `MCP`, and `x402` USDC autonomous payments).**

Built by [SK Data Labs](https://skdatalabs.com) as an open-source public good for the Solana agentic economy.

## Why Solana AI Agents Need Pre-Execution Preflight

With autonomous agents signing Solana transactions, swapping SPL / Token-2022 assets, and settling HTTP `402` (`x402`) USDC micropayments without human review, three attack vectors cause immediate capital loss:

1. **Malicious Token-2022 Extensions (`TokenzQd...`)**: Attackers deploy tokens with `PermanentDelegate` (allowing arbitrary seizure/burning from any agent wallet without a signature), `TransferHook` blacklists, `DefaultAccountState = Frozen`, `NonTransferable`, or hidden 10%+ `TransferFeeConfig` taxes—while regulated issuers (USDC, USDT, PYUSD, USDG) legitimately retain `freezeAuthority` and require issuer-aware classification to avoid false positives.
2. **Vanity Address-Poisoning**: Attackers dust agent wallets from vanity Base58 pubkeys matching the first 4 and last 4 characters of trusted counterparties.
3. **Unbounded `x402` Payment Drain**: A prompt-injected or malicious API endpoint returns an HTTP `402` invoice requesting `500 USDC` instead of `0.01 USDC`.

`solana-agent-preflight-guard` solves all three directly from raw Solana JSON-RPC account bytes—with **zero npm runtime dependencies** (eliminating supply-chain risk inside agent wallets).

## Features

- **Native Binary SPL & Token-2022 TLV Parser**: Decodes base 82-byte Mint state and iterates raw Token-2022 Type-Length-Value records (`PermanentDelegate`, `TransferHook`, `DefaultAccountState`, `TransferFeeConfig`, `NonTransferable`, `MintCloseAuthority`, `PausableConfig`) directly from `getAccountInfo` Base64 buffers.
- **Regulated Stablecoin Awareness**: Distinguishes Circle `USDC`, Tether `USDT`, PayPal `PYUSD`, and Global Dollar `USDG` regulated authorities from unverified freeze/delegate authorities.
- **Optional RugCheck Public Enrichment**: Merges live danger flags from `api.rugcheck.xyz`.
- **Counterparty Address-Poisoning Guard**: Blocks 4+4 prefix/suffix vanity homographs against an agent's trusted address book.
- **`x402` USDC Autonomous Spend Policy Engine**: Enforces per-call USDC caps, rolling daily USDC budgets, network allowlists, and recipient verification before an agent signs an `x402` payment payload.
- **Drop-In Plugins for `Solana Agent Kit` & `MCP`**: Exports ready-to-mount actions and Model Context Protocol tool schemas.

## Quick Start

```bash
git clone https://github.com/Stayfinmatch/solana-agent-preflight-guard.git
cd solana-agent-preflight-guard
npm test
npm run example
```

### CLI Usage

```bash
# Inspect any live Solana SPL or Token-2022 mint via JSON-RPC
node ./bin/solana-preflight.mjs check-mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v

# Check a recipient address against vanity address poisoning
node ./bin/solana-preflight.mjs check-recipient EPjF11111111111111111111111111111111111TDt1v \
  --trusted EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v

# Validate an x402 USDC challenge before paying
node ./bin/solana-preflight.mjs check-x402 '{"network":"solana","payTo":"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v","maxAmountRequired":"50000"}' \
  --max-call 0.25 --max-daily 10.0
```

### Programmatic & `Solana Agent Kit` / `MCP` Integration

```javascript
import {
  inspectSolanaMint,
  detectAddressPoisoning,
  X402SpendGuard,
  createSolanaPreflightPlugin,
  getPreflightMcpTools
} from 'solana-agent-preflight-guard';

// 1. Inspect a Mint before executing a Jupiter swap or accepting payment
const mintReport = await inspectSolanaMint('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
if (mintReport.verdict === 'BLOCK') {
  throw new Error(`Blocked unsafe mint: ${JSON.stringify(mintReport.findings)}`);
}

// 2. Guard x402 autonomous API spend
const spendGuard = new X402SpendGuard({ maxPerCallUsdc: 0.25, maxDailyUsdc: 10.0 });
const quoteDecision = spendGuard.evaluateQuote(http402JsonBody, { commitSpend: true });
if (quoteDecision.verdict === 'BLOCK') {
  throw new Error(`x402 invoice rejected: ${quoteDecision.reasons.join(', ')}`);
}

// 3. Mount into Solana Agent Kit or an MCP Server
const agentKitPlugin = createSolanaPreflightPlugin({ maxPerCallUsdc: 0.25 });
const mcpBundle = getPreflightMcpTools();
```

## Production Hosted API & Multi-Chain Companion

For teams needing hosted sub-50ms Cloudflare Edge execution, 9-chain USDT/stablecoin preflight, Polymarket-Kalshi quant feeds, and 42 managed MCP tools, see:
- **Live Terminal:** [https://skdatalabs.com/usdt-firewall](https://skdatalabs.com/usdt-firewall)
- **Hosted MCP & `x402` Catalog:** [https://api.skdatalabs.com/v1/store](https://api.skdatalabs.com/v1/store)
- **npm Hosted MCP Client (`3,075+` downloads):** [`skdatalabs-b2b-mcp`](https://www.npmjs.com/package/skdatalabs-b2b-mcp)

## License

MIT © [SK Data Labs](https://skdatalabs.com)

<!-- SKDL_V72_SUPER_FUNNEL_CTA_START -->
## Pay with x402 v2 (`$0.05` Flat) or `$5` Agent Micro-Pack (`150` Calls)

- **Autonomous Agent Manifest:** [`https://api.skdatalabs.com/.well-known/agent-funnel.json`](https://api.skdatalabs.com/.well-known/agent-funnel.json)
- **Single-Call x402 v2 (`$0.05` flat, zero API key):** Base EIP-3009 USDC & Solana SPL USDC across all KYB & B2B routes (`?sample=1` for free preview).
- **`$5` Agent Micro-Pack (`150` unmasked calls · `$0.033/call`) & `$49` B2B CSV Packs:** Send `$5` or `$49` USDC/USDT on Base/ETH/BNB/Arbitrum (`0xFDdE13D4E1503aB8b559681509F9Ab3Cf5F1cF6A`), Solana (`4GhPjVaGdArELrHXrVRFNAHSJUiNc4ATM7bhb2gA1Z1p`), or TRON (`TZ2ueDzhLTuYEBceS9QpSYTXJicFMBWh4P`) -> `POST https://api.skdatalabs.com/v1/billing/verify-tx` with `planId: "micro_150"` (or card checkout at [`api.skdatalabs.com/packs`](https://api.skdatalabs.com/packs)).
- **Focused MCP Endpoints:** KYB Firewall `https://api.skdatalabs.com/mcp/kyb` · B2B Datasets `https://api.skdatalabs.com/mcp/b2b` · SKArbitra Zero-Custody Quant Router (`$0` API fee, `0 bps` Polymarket surcharge) `https://polymarket-intel-x402.injured187.workers.dev/mcp`.
<!-- SKDL_V72_SUPER_FUNNEL_CTA_END -->
