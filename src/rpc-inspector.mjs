import { isValidSolanaAddress } from './base58.mjs';
import { parseMintAccountBuffer, buildSkarbitraSignUrl } from './token2022-parser.mjs';

const DEFAULT_SOLANA_RPC = 'https://api.mainnet-beta.solana.com';
const RUGCHECK_SUMMARY_URL = 'https://api.rugcheck.xyz/v1/tokens';

/**
 * Inspect a live Solana SPL or Token-2022 Mint via standard Solana JSON-RPC `getAccountInfo`
 * and optional RugCheck public summary enrichment.
 *
 * @param {string} mintAddress
 * @param {{
 *   rpcUrl?: string,
 *   includeRugCheck?: boolean,
 *   fetchImpl?: typeof fetch,
 *   timeoutMs?: number
 * }} [options]
 */
export async function inspectSolanaMint(mintAddress, options = {}) {
  if (!isValidSolanaAddress(mintAddress)) {
    throw new Error(`Invalid Solana mint public key: "${mintAddress}"`);
  }

  const rpcUrl = options.rpcUrl || process.env.SOLANA_RPC_URL || DEFAULT_SOLANA_RPC;
  const includeRugCheck = options.includeRugCheck ?? true;
  const fetchFn = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 8000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const rpcResp = await fetchFn(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getAccountInfo',
        params: [mintAddress, { encoding: 'base64' }]
      }),
      signal: controller.signal
    });

    if (!rpcResp.ok) {
      throw new Error(`Solana RPC HTTP ${rpcResp.status}`);
    }

    const rpcJson = await rpcResp.json();
    const accountValue = rpcJson?.result?.value;
    if (!accountValue || !Array.isArray(accountValue.data)) {
      throw new Error(`Mint account not found on Solana RPC: ${mintAddress}`);
    }

    const rawBytes = Uint8Array.from(Buffer.from(accountValue.data[0], 'base64'));
    const report = parseMintAccountBuffer(rawBytes, accountValue.owner, mintAddress);

    if (includeRugCheck) {
      try {
        const rcResp = await fetchFn(`${RUGCHECK_SUMMARY_URL}/${mintAddress}/report/summary`, {
          method: 'GET',
          headers: { accept: 'application/json' },
          signal: controller.signal
        });
        if (rcResp.ok) {
          const rcData = await rcResp.json();
          report.rugCheck = {
            score: rcData.score ?? null,
            risks: Array.isArray(rcData.risks) ? rcData.risks : []
          };
          for (const risk of report.rugCheck.risks) {
            if (risk?.level === 'danger') {
              report.riskScore = Math.min(100, report.riskScore + 25);
              report.findings.push({
                code: 'RUGCHECK_DANGER_SIGNAL',
                severity: 'HIGH',
                message: `RugCheck danger flag: ${risk.name || 'High risk'} (${risk.description || ''})`.trim()
              });
            }
          }
          report.verdict = report.riskScore >= 50 ? 'BLOCK' : report.riskScore >= 25 ? 'WARN' : 'ALLOW';
        }
      } catch {
        report.rugCheck = { unavailable: true };
      }
    }

    report.skarbitraSignUrl = buildSkarbitraSignUrl(mintAddress, report.verdict);
    return report;
  } finally {
    clearTimeout(timer);
  }
}
