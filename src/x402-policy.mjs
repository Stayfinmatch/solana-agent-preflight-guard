import { isValidSolanaAddress } from './base58.mjs';

/**
 * Policy engine guarding autonomous AI agents before paying HTTP 402 (x402) USDC challenges on Solana or Base.
 * Prevents prompt-injected or malicious endpoints from draining an agent's USDC wallet via oversized x402 invoices.
 */
export class X402SpendGuard {
  /**
   * @param {{
   *   maxPerCallUsdc?: number,
   *   maxDailyUsdc?: number,
   *   allowedNetworks?: string[],
   *   allowedPayTo?: string[],
   *   blockedPayTo?: string[]
   * }} [policy]
   */
  constructor(policy = {}) {
    this.maxPerCallUsdc = policy.maxPerCallUsdc ?? 1.0;
    this.maxDailyUsdc = policy.maxDailyUsdc ?? 25.0;
    this.allowedNetworks = new Set(policy.allowedNetworks ?? ['solana', 'solana-mainnet', 'base', 'eip155:8453']);
    this.allowedPayTo = policy.allowedPayTo ? new Set(policy.allowedPayTo) : null;
    this.blockedPayTo = new Set(policy.blockedPayTo ?? []);
    this.dailySpendByDay = new Map();
  }

  _todayKey(now = new Date()) {
    return now.toISOString().slice(0, 10);
  }

  getDailySpentUsdc(now = new Date()) {
    return this.dailySpendByDay.get(this._todayKey(now)) ?? 0;
  }

  /**
   * Parse and evaluate an x402 payment requirement payload (from HTTP 402 JSON body or X-PAYMENT-REQUIRED header).
   * Supports USDC 6-decimal atomic amounts (`maxAmountRequired` / `amount`) or decimal USD strings (`priceUsd`).
   *
   * @param {object} requirement
   * @param {{ commitSpend?: boolean, now?: Date }} [options]
   */
  evaluateQuote(requirement, options = {}) {
    const now = options.now ?? new Date();
    const commitSpend = options.commitSpend ?? false;
    const reasons = [];

    if (!requirement || typeof requirement !== 'object') {
      return { verdict: 'BLOCK', amountUsdc: 0, reasons: ['INVALID_X402_REQUIREMENT_PAYLOAD'] };
    }

    const candidate = Array.isArray(requirement.accepts) ? requirement.accepts[0] : requirement;
    if (!candidate) {
      return { verdict: 'BLOCK', amountUsdc: 0, reasons: ['EMPTY_X402_ACCEPTS_ARRAY'] };
    }

    const network = String(candidate.network || 'solana').toLowerCase();
    const payTo = String(candidate.payTo || candidate.recipient || '');

    let amountUsdc = NaN;
    if (candidate.maxAmountRequired !== undefined) {
      // Standard x402 atomic units for 6-decimal USDC
      amountUsdc = Number(candidate.maxAmountRequired) / 1_000_000;
    } else if (candidate.amountAtomic !== undefined) {
      amountUsdc = Number(candidate.amountAtomic) / 1_000_000;
    } else if (candidate.priceUsd !== undefined || candidate.amountUsdc !== undefined) {
      amountUsdc = Number(candidate.priceUsd ?? candidate.amountUsdc);
    }

    if (!Number.isFinite(amountUsdc) || amountUsdc <= 0) {
      reasons.push('INVALID_OR_NON_POSITIVE_X402_AMOUNT');
    }

    if (!this.allowedNetworks.has(network)) {
      reasons.push(`DISALLOWED_X402_NETWORK:${network}`);
    }

    if (!payTo) {
      reasons.push('MISSING_X402_PAYTO_RECIPIENT');
    } else {
      if (network.startsWith('solana') && !isValidSolanaAddress(payTo)) {
        reasons.push('INVALID_SOLANA_PAYTO_ADDRESS');
      }
      if (this.blockedPayTo.has(payTo)) {
        reasons.push('BLOCKED_X402_RECIPIENT');
      }
      if (this.allowedPayTo && !this.allowedPayTo.has(payTo)) {
        reasons.push('RECIPIENT_NOT_IN_ALLOWLIST');
      }
    }

    if (Number.isFinite(amountUsdc)) {
      if (amountUsdc > this.maxPerCallUsdc) {
        reasons.push(`EXCEEDS_PER_CALL_CAP:${amountUsdc.toFixed(4)}>${this.maxPerCallUsdc.toFixed(4)}`);
      }
      const spentToday = this.getDailySpentUsdc(now);
      if (spentToday + amountUsdc > this.maxDailyUsdc) {
        reasons.push(`EXCEEDS_DAILY_BUDGET:${(spentToday + amountUsdc).toFixed(4)}>${this.maxDailyUsdc.toFixed(4)}`);
      }
    }

    const verdict = reasons.length === 0 ? 'ALLOW' : 'BLOCK';
    if (verdict === 'ALLOW' && commitSpend) {
      const dayKey = this._todayKey(now);
      this.dailySpendByDay.set(dayKey, this.getDailySpentUsdc(now) + amountUsdc);
    }

    return {
      verdict,
      network,
      payTo,
      amountUsdc: Number.isFinite(amountUsdc) ? Number(amountUsdc.toFixed(6)) : 0,
      remainingDailyUsdc: Number(Math.max(0, this.maxDailyUsdc - this.getDailySpentUsdc(now)).toFixed(6)),
      reasons
    };
  }
}
