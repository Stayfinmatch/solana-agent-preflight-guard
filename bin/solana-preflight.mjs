#!/usr/bin/env node
import { inspectSolanaMint } from '../src/rpc-inspector.mjs';
import { detectAddressPoisoning } from '../src/address-poisoning.mjs';
import { X402SpendGuard } from '../src/x402-policy.mjs';

const [, , cmd, ...args] = process.argv;

function printHelp() {
  console.log(`solana-preflight v1.3.4 — Pre-Execution Security Firewall for Solana AI Agents

Usage:
  solana-preflight check-mint <MINT_PUBKEY> [--rpc <SOLANA_RPC_URL>] [--no-rugcheck]
  solana-preflight check-recipient <TARGET_PUBKEY> --trusted <PUBKEY_1,PUBKEY_2,...>
  solana-preflight check-x402 '<JSON_REQUIREMENT>' [--max-call 1.0] [--max-daily 25.0]
`);
}

async function main() {
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'check-mint') {
    const mint = args[0];
    if (!mint) throw new Error('Missing <MINT_PUBKEY>');
    const rpcIdx = args.indexOf('--rpc');
    const rpcUrl = rpcIdx !== -1 ? args[rpcIdx + 1] : undefined;
    const includeRugCheck = !args.includes('--no-rugcheck');
    const report = await inspectSolanaMint(mint, { rpcUrl, includeRugCheck });
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.verdict === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'check-recipient') {
    const target = args[0];
    const trustedIdx = args.indexOf('--trusted');
    const trusted = trustedIdx !== -1 && args[trustedIdx + 1] ? args[trustedIdx + 1].split(',') : [];
    const result = detectAddressPoisoning(target, trusted);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.verdict === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'check-x402') {
    const raw = args[0];
    if (!raw) throw new Error('Missing JSON x402 requirement string');
    const maxCallIdx = args.indexOf('--max-call');
    const maxDailyIdx = args.indexOf('--max-daily');
    const guard = new X402SpendGuard({
      maxPerCallUsdc: maxCallIdx !== -1 ? Number(args[maxCallIdx + 1]) : 1.0,
      maxDailyUsdc: maxDailyIdx !== -1 ? Number(args[maxDailyIdx + 1]) : 25.0
    });
    const result = guard.evaluateQuote(JSON.parse(raw));
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.verdict === 'BLOCK' ? 2 : 0);
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(JSON.stringify({ error: err.message }));
  process.exit(1);
});
