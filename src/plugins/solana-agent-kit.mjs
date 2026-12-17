import { inspectSolanaMint } from '../rpc-inspector.mjs';
import { detectAddressPoisoning } from '../address-poisoning.mjs';
import { X402SpendGuard } from '../x402-policy.mjs';

/**
 * Drop-in action bundle compatible with Solana Agent Kit (solana.ai) autonomous agent workflows.
 *
 * @param {{
 *   rpcUrl?: string,
 *   trustedCounterparties?: string[],
 *   x402Policy?: ConstructorParameters<typeof X402SpendGuard>[0]
 * }} [config]
 */
export function createSolanaPreflightPlugin(config = {}) {
  const spendGuard = new X402SpendGuard(config.x402Policy);
  const trusted = config.trustedCounterparties ?? [];

  return {
    name: 'solana-agent-preflight-guard',
    version: '1.0.0',
    actions: [
      {
        name: 'PREFLIGHT_CHECK_SOLANA_MINT',
        description:
          'Inspect a Solana SPL or Token-2022 mint before swapping, paying, or accepting tokens. Detects PermanentDelegate, TransferHook, DefaultFrozen, active FreezeAuthority, and RugCheck risks.',
        schema: {
          type: 'object',
          properties: {
            mintAddress: { type: 'string', description: 'Base58 Solana token mint address' }
          },
          required: ['mintAddress']
        },
        handler: async ({ mintAddress }) =>
          inspectSolanaMint(mintAddress, { rpcUrl: config.rpcUrl })
      },
      {
        name: 'PREFLIGHT_VERIFY_RECIPIENT',
        description:
          'Verify a Solana recipient public key against vanity prefix/suffix address-poisoning attacks before sending SOL or SPL stablecoins.',
        schema: {
          type: 'object',
          properties: {
            recipient: { type: 'string', description: 'Candidate Base58 recipient address' },
            trustedAddresses: {
              type: 'array',
              items: { type: 'string' },
              description: 'Optional list of known counterparty addresses'
            }
          },
          required: ['recipient']
        },
        handler: async ({ recipient, trustedAddresses }) =>
          detectAddressPoisoning(recipient, trustedAddresses ?? trusted)
      },
      {
        name: 'PREFLIGHT_EVALUATE_X402_INVOICE',
        description:
          'Validate an HTTP 402 (x402) USDC payment challenge against per-call and daily agent budget policies before signing a payment.',
        schema: {
          type: 'object',
          properties: {
            requirement: { type: 'object', description: 'Parsed x402 JSON payment requirement' },
            commitSpend: { type: 'boolean', description: 'Record spend against daily budget when allowed' }
          },
          required: ['requirement']
        },
        handler: async ({ requirement, commitSpend = false }) =>
          spendGuard.evaluateQuote(requirement, { commitSpend })
      }
    ]
  };
}
