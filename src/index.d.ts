export function encodeBase58(bytes: Uint8Array): string;
export function decodeBase58(str: string): Uint8Array;
export function isValidSolanaAddress(address: string): boolean;

export const SPL_TOKEN_PROGRAM_ID: string;
export const TOKEN_2022_PROGRAM_ID: string;

export interface PreflightFinding {
  code: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  message: string;
}

export interface MintInspectionReport {
  mint: string | null;
  program: 'spl-token' | 'spl-token-2022';
  ownerProgram: string;
  isInitialized: boolean;
  decimals: number;
  supply: string;
  mintAuthority: string | null;
  freezeAuthority: string | null;
  extensions: Array<{ typeId: number; name: string; length: number; details: Record<string, unknown> }>;
  riskScore: number;
  verdict: 'ALLOW' | 'WARN' | 'BLOCK';
  findings: PreflightFinding[];
  skarbitraSignUrl: string | null;
}

export function buildSkarbitraSignUrl(mintAddress: string | null | undefined, verdict: 'ALLOW' | 'WARN' | 'BLOCK'): string | null;

export function parseMintAccountBuffer(
  data: Uint8Array,
  ownerProgram?: string,
  mintAddress?: string
): MintInspectionReport;

export function detectAddressPoisoning(
  targetAddress: string,
  trustedAddresses?: string[],
  opts?: { prefixChars?: number; suffixChars?: number }
): {
  validAddress: boolean;
  verdict: 'ALLOW' | 'WARN' | 'BLOCK';
  riskScore: number;
  reason: string;
  matchedTrustedAddress: string | null;
};

export class X402SpendGuard {
  constructor(policy?: {
    maxPerCallUsdc?: number;
    maxDailyUsdc?: number;
    allowedNetworks?: string[];
    allowedPayTo?: string[];
    blockedPayTo?: string[];
  });
  getDailySpentUsdc(now?: Date): number;
  evaluateQuote(
    requirement: Record<string, unknown>,
    options?: { commitSpend?: boolean; now?: Date }
  ): {
    verdict: 'ALLOW' | 'BLOCK';
    network?: string;
    payTo?: string;
    amountUsdc: number;
    remainingDailyUsdc?: number;
    reasons: string[];
  };
}

export function inspectSolanaMint(
  mintAddress: string,
  options?: { rpcUrl?: string; includeRugCheck?: boolean; timeoutMs?: number }
): Promise<MintInspectionReport>;
