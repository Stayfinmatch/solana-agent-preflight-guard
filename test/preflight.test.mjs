import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodeBase58,
  decodeBase58,
  isValidSolanaAddress,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  parseMintAccountBuffer,
  detectAddressPoisoning,
  X402SpendGuard,
  inspectSolanaMint,
  getPreflightMcpTools
} from '../src/index.mjs';

const SAMPLE_USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SAMPLE_AUTHORITY = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';

function buildBaseMint({ mintAuthority = null, freezeAuthority = null, decimals = 6, extraTlv = new Uint8Array(0) } = {}) {
  const baseLen = extraTlv.length > 0 ? 166 + extraTlv.length : 82;
  const buf = new Uint8Array(baseLen);
  if (mintAuthority) {
    buf[0] = 1;
    buf.set(decodeBase58(mintAuthority), 4);
  }
  buf[36] = 0x40;
  buf[37] = 0x42;
  buf[38] = 0x0f; // supply = 1,000,000
  buf[44] = decimals;
  buf[45] = 1; // initialized
  if (freezeAuthority) {
    buf[46] = 1;
    buf.set(decodeBase58(freezeAuthority), 50);
  }
  if (extraTlv.length > 0) {
    buf[165] = 1; // AccountType::Mint
    buf.set(extraTlv, 166);
  }
  return buf;
}

test('Base58 roundtrip & Solana pubkey validation', () => {
  const bytes = decodeBase58(SAMPLE_USDC_MINT);
  assert.equal(bytes.length, 32);
  assert.equal(encodeBase58(bytes), SAMPLE_USDC_MINT);
  assert.equal(isValidSolanaAddress(SAMPLE_USDC_MINT), true);
  assert.equal(isValidSolanaAddress('0xInvalidEthereumAddress'), false);
});

test('Known regulated stablecoin (Circle USDC) allows regulated freezeAuthority without false-positive BLOCK', () => {
  const buf = buildBaseMint({
    mintAuthority: SAMPLE_AUTHORITY,
    freezeAuthority: SAMPLE_AUTHORITY
  });
  const report = parseMintAccountBuffer(buf, SPL_TOKEN_PROGRAM_ID, SAMPLE_USDC_MINT);
  assert.equal(report.verdict, 'ALLOW');
  assert.equal(report.riskScore, 0);
  assert.equal(report.knownIssuer.symbol, 'USDC');
});

test('Unknown SPL token with active freezeAuthority + mintAuthority triggersBLOCK (score 55)', () => {
  const unknownMint = 'So11111111111111111111111111111111111111112';
  const buf = buildBaseMint({
    mintAuthority: SAMPLE_AUTHORITY,
    freezeAuthority: SAMPLE_AUTHORITY
  });
  const report = parseMintAccountBuffer(buf, SPL_TOKEN_PROGRAM_ID, unknownMint);
  assert.equal(report.verdict, 'BLOCK');
  assert.equal(report.riskScore, 55);
  assert.ok(report.findings.some((f) => f.code === 'ACTIVE_FREEZE_AUTHORITY'));
});

test('Token-2022 PermanentDelegate + DefaultFrozen TLV extensions trigger CRITICAL BLOCK', () => {
  const tlv = new Uint8Array(4 + 32 + 4 + 1);
  // Extension 1: PermanentDelegate (type 12, len 32)
  tlv[0] = 12;
  tlv[2] = 32;
  tlv.set(decodeBase58(SAMPLE_AUTHORITY), 4);
  // Extension 2: DefaultAccountState = Frozen (type 6, len 1, val 2)
  tlv[36] = 6;
  tlv[38] = 1;
  tlv[40] = 2;

  const buf = buildBaseMint({ extraTlv: tlv });
  const report = parseMintAccountBuffer(buf, TOKEN_2022_PROGRAM_ID);
  assert.equal(report.program, 'spl-token-2022');
  assert.equal(report.verdict, 'BLOCK');
  assert.equal(report.riskScore, 100);
  assert.ok(report.findings.some((f) => f.code === 'TOKEN2022_PERMANENT_DELEGATE'));
  assert.ok(report.findings.some((f) => f.code === 'TOKEN2022_DEFAULT_FROZEN'));
});

test('Address-poisoning detector catches 4+4 prefix/suffix vanity lookalike', () => {
  const trusted = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const poisoned = 'EPjF11111111111111111111111111111111111TDt1v';
  const res = detectAddressPoisoning(poisoned, [trusted]);
  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.matchedTrustedAddress, trusted);
});

test('X402SpendGuard enforces per-call cap, network allowlist, and cumulative daily budget', () => {
  const guard = new X402SpendGuard({
    maxPerCallUsdc: 0.5,
    maxDailyUsdc: 1.0,
    allowedNetworks: ['solana']
  });
  const fixedNow = new Date('2026-12-17T20:00:00Z');

  const ok1 = guard.evaluateQuote(
    { accepts: [{ network: 'solana', payTo: SAMPLE_USDC_MINT, maxAmountRequired: '400000' }] },
    { commitSpend: true, now: fixedNow }
  );
  assert.equal(ok1.verdict, 'ALLOW');
  assert.equal(ok1.amountUsdc, 0.4);
  assert.equal(ok1.remainingDailyUsdc, 0.6);

  const overPerCall = guard.evaluateQuote(
    { network: 'solana', payTo: SAMPLE_USDC_MINT, maxAmountRequired: '750000' },
    { commitSpend: true, now: fixedNow }
  );
  assert.equal(overPerCall.verdict, 'BLOCK');
  assert.ok(overPerCall.reasons.some((r) => r.startsWith('EXCEEDS_PER_CALL_CAP')));

  const ok2 = guard.evaluateQuote(
    { network: 'solana', payTo: SAMPLE_USDC_MINT, maxAmountRequired: '450000' },
    { commitSpend: true, now: fixedNow }
  );
  assert.equal(ok2.verdict, 'ALLOW');

  const overDaily = guard.evaluateQuote(
    { network: 'solana', payTo: SAMPLE_USDC_MINT, maxAmountRequired: '200000' },
    { commitSpend: true, now: fixedNow }
  );
  assert.equal(overDaily.verdict, 'BLOCK');
  assert.ok(overDaily.reasons.some((r) => r.startsWith('EXCEEDS_DAILY_BUDGET')));
});

test('inspectSolanaMint + MCP dispatcher work end-to-end with mocked Solana RPC', async () => {
  const buf = buildBaseMint({ decimals: 6 });
  const b64 = Buffer.from(buf).toString('base64');

  const mockFetch = async (url) => {
    if (String(url).includes('rugcheck.xyz')) {
      return {
        ok: true,
        async json() {
          return { score: 10, risks: [] };
        }
      };
    }
    return {
      ok: true,
      async json() {
        return {
          jsonrpc: '2.0',
          id: 1,
          result: {
            value: {
              owner: SPL_TOKEN_PROGRAM_ID,
              data: [b64, 'base64']
            }
          }
        };
      }
    };
  };

  const report = await inspectSolanaMint(SAMPLE_USDC_MINT, { fetchImpl: mockFetch });
  assert.equal(report.verdict, 'ALLOW');
  assert.equal(report.decimals, 6);

  const mcp = getPreflightMcpTools({ trustedCounterparties: [SAMPLE_USDC_MINT] });
  assert.equal(mcp.tools.length, 3);
  const mcpRes = await mcp.callTool('preflight_verify_recipient', {
    recipient: 'EPjF11111111111111111111111111111111111TDt1v'
  });
  assert.equal(mcpRes.structuredContent.verdict, 'BLOCK');
});

test('skarbitraSignUrl is populated for ALLOW/WARN mints and suppressed (null) on BLOCK or WSOL', async () => {
  const { inspectSolanaMint, buildSkarbitraSignUrl } = await import('../src/index.mjs');
  const bonkMint = 'DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263';
  const cleanBuf = new Uint8Array(82);
  cleanBuf[44] = 5; // decimals = 5
  cleanBuf[45] = 1; // isInitialized = true
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    async json() {
      return {
        result: {
          value: {
            owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
            data: [Buffer.from(cleanBuf).toString('base64'), 'base64'],
          },
        },
      };
    },
  });
  const rep = await inspectSolanaMint(bonkMint, { includeRugCheck: false, fetchImpl: mockFetch });
  assert.equal(rep.verdict, 'ALLOW');
  assert.equal(
    rep.skarbitraSignUrl,
    'https://trade.skdatalabs.com/sign?chain=solana&in=SOL&out=DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263&amount=100000000&slippageBps=100&src=preflight_guard'
  );
  assert.equal(buildSkarbitraSignUrl(bonkMint, 'BLOCK'), null);
  assert.equal(buildSkarbitraSignUrl('So11111111111111111111111111111111111111112', 'ALLOW'), null);
});
