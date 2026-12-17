import { isValidSolanaAddress } from './base58.mjs';

/**
 * Detect Solana address-poisoning / vanity lookalike attacks against an agent's trusted counterparty book.
 * Attackers generate vanity Solana addresses matching the first 3-5 and last 3-5 Base58 characters
 * of a frequent recipient and dust the agent's transaction history.
 *
 * @param {string} targetAddress - Candidate recipient address about to receive funds
 * @param {string[]} trustedAddresses - Known legitimate counterparty addresses for this agent
 * @param {{ prefixChars?: number, suffixChars?: number }} [opts]
 */
export function detectAddressPoisoning(targetAddress, trustedAddresses = [], opts = {}) {
  const prefixChars = opts.prefixChars ?? 4;
  const suffixChars = opts.suffixChars ?? 4;

  if (!isValidSolanaAddress(targetAddress)) {
    return {
      validAddress: false,
      verdict: 'BLOCK',
      riskScore: 100,
      reason: 'INVALID_SOLANA_PUBKEY',
      matchedTrustedAddress: null
    };
  }

  if (trustedAddresses.includes(targetAddress)) {
    return {
      validAddress: true,
      verdict: 'ALLOW',
      riskScore: 0,
      reason: 'EXACT_TRUSTED_COUNTERPARTY',
      matchedTrustedAddress: targetAddress
    };
  }

  const targetPre = targetAddress.slice(0, prefixChars);
  const targetSuf = targetAddress.slice(-suffixChars);

  for (const trusted of trustedAddresses) {
    if (!isValidSolanaAddress(trusted) || trusted === targetAddress) continue;

    const preMatch = trusted.slice(0, prefixChars) === targetPre;
    const sufMatch = trusted.slice(-suffixChars) === targetSuf;
    const pre3Match = trusted.slice(0, 3).toLowerCase() === targetAddress.slice(0, 3).toLowerCase();
    const suf3Match = trusted.slice(-3).toLowerCase() === targetAddress.slice(-3).toLowerCase();

    if (preMatch && sufMatch) {
      return {
        validAddress: true,
        verdict: 'BLOCK',
        riskScore: 95,
        reason: 'VANITY_PREFIX_SUFFIX_POISONING_MATCH',
        matchedTrustedAddress: trusted
      };
    }

    if (pre3Match && suf3Match) {
      return {
        validAddress: true,
        verdict: 'WARN',
        riskScore: 65,
        reason: 'NEAR_HOMOGRAPH_COUNTERPARTY_SIMILARITY',
        matchedTrustedAddress: trusted
      };
    }
  }

  return {
    validAddress: true,
    verdict: 'ALLOW',
    riskScore: 0,
    reason: 'NO_LOOKALIKE_CONFLICT',
    matchedTrustedAddress: null
  };
}
