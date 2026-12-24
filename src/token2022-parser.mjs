import { encodeBase58 } from './base58.mjs';

export const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

export const KNOWN_SAFE_MINTS = new Map([
  ['EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', { symbol: 'USDC', issuer: 'Circle', regulatedFreezeExpected: true }],
  ['Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', { symbol: 'USDT', issuer: 'Tether', regulatedFreezeExpected: true }],
  ['2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo', { symbol: 'PYUSD', issuer: 'PayPal / Paxos', regulatedFreezeExpected: true }],
  ['2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH', { symbol: 'USDG', issuer: 'Global Dollar Network', regulatedFreezeExpected: true }]
]);

/**
 * Official spl-token-2022 ExtensionType u16 identifiers.
 */
export const EXTENSION_TYPES = {
  0: 'Uninitialized',
  1: 'TransferFeeConfig',
  2: 'TransferFeeAmount',
  3: 'MintCloseAuthority',
  4: 'ConfidentialTransferMint',
  5: 'ConfidentialTransferAccount',
  6: 'DefaultAccountState',
  7: 'ImmutableOwner',
  8: 'MemoTransfer',
  9: 'NonTransferable',
  10: 'InterestBearingConfig',
  11: 'CpiGuard',
  12: 'PermanentDelegate',
  13: 'NonTransferableAccount',
  14: 'TransferHook',
  15: 'TransferHookAccount',
  16: 'ConfidentialTransferFeeConfig',
  17: 'ConfidentialTransferFeeAmount',
  18: 'MetadataPointer',
  19: 'TokenMetadata',
  20: 'GroupPointer',
  21: 'TokenGroup',
  22: 'GroupMemberPointer',
  23: 'TokenGroupMember',
  24: 'ConfidentialMintBurn',
  25: 'ScaledUiAmount',
  26: 'PausableConfig'
};

function readU16LE(buf, offset) {
  return buf[offset] | (buf[offset + 1] << 8);
}

function readU32LE(buf, offset) {
  return (
    buf[offset] |
    (buf[offset + 1] << 8) |
    (buf[offset + 2] << 16) |
    (buf[offset + 3] * 0x1000000)
  );
}

function readU64LE(buf, offset) {
  const lo = BigInt(readU32LE(buf, offset));
  const hi = BigInt(readU32LE(buf, offset + 4));
  return (hi << 32n) | lo;
}

function isAllZero(buf) {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

/**
 * Parse raw binary account data of an SPL Token or Token-2022 Mint account,
 * including all Token-2022 TLV extensions after byte 166.
 *
 * @param {Uint8Array} data - Raw account bytes (minimum 82 bytes)
 * @param {string} ownerProgram - Account owner program ID
 * @param {string} [mintAddress] - Optional mint Base58 address for known-issuer lookup
 */
export function parseMintAccountBuffer(data, ownerProgram = SPL_TOKEN_PROGRAM_ID, mintAddress = '') {
  if (!(data instanceof Uint8Array) || data.length < 82) {
    throw new Error(`Invalid SPL Mint buffer length: expected >= 82 bytes, got ${data?.length ?? 0}`);
  }

  const mintAuthorityOption = readU32LE(data, 0);
  const mintAuthority = mintAuthorityOption === 1 ? encodeBase58(data.subarray(4, 36)) : null;
  const supply = readU64LE(data, 36).toString();
  const decimals = data[44];
  const isInitialized = data[45] === 1;
  const freezeAuthorityOption = readU32LE(data, 46);
  const freezeAuthority = freezeAuthorityOption === 1 ? encodeBase58(data.subarray(50, 82)) : null;

  const isToken2022 = ownerProgram === TOKEN_2022_PROGRAM_ID || data.length > 82;
  const extensions = [];
  const findings = [];
  let riskScore = 0;

  const knownIssuer = KNOWN_SAFE_MINTS.get(mintAddress) || null;

  if (freezeAuthority) {
    if (knownIssuer?.regulatedFreezeExpected) {
      findings.push({
        code: 'REGULATED_FREEZE_AUTHORITY',
        severity: 'INFO',
        message: `${knownIssuer.symbol} (${knownIssuer.issuer}) retains regulated freezeAuthority (${freezeAuthority}).`
      });
    } else {
      riskScore += 35;
      findings.push({
        code: 'ACTIVE_FREEZE_AUTHORITY',
        severity: 'HIGH',
        message: `Active freezeAuthority (${freezeAuthority}) can freeze agent token accounts arbitrarily.`
      });
    }
  }

  if (mintAuthority && !knownIssuer) {
    riskScore += 20;
    findings.push({
      code: 'ACTIVE_MINT_AUTHORITY',
      severity: 'MEDIUM',
      message: `Active mintAuthority (${mintAuthority}) allows unlimited supply dilution.`
    });
  }

  // Parse Token-2022 TLV records starting at byte 166 (byte 165 is AccountType = 1 for Mint)
  if (data.length >= 166) {
    let offset = 166;
    while (offset + 4 <= data.length) {
      const extType = readU16LE(data, offset);
      const extLen = readU16LE(data, offset + 2);
      offset += 4;

      if (extType === 0 && extLen === 0) {
        break;
      }
      if (offset + extLen > data.length) {
        findings.push({
          code: 'MALFORMED_TLV_EXTENSION',
          severity: 'HIGH',
          message: `Malformed Token-2022 TLV extension type=${extType} length=${extLen} exceeds account buffer.`
        });
        riskScore += 30;
        break;
      }

      const extBytes = data.subarray(offset, offset + extLen);
      const extName = EXTENSION_TYPES[extType] || `UnknownExtension(${extType})`;
      const extRecord = { typeId: extType, name: extName, length: extLen, details: {} };

      if (extType === 12 && extLen >= 32) {
        // PermanentDelegate: NonZeroPubkey (32 bytes)
        if (!isAllZero(extBytes.subarray(0, 32))) {
          const delegate = encodeBase58(extBytes.subarray(0, 32));
          extRecord.details.delegate = delegate;
          if (!knownIssuer) {
            riskScore += 60;
            findings.push({
              code: 'TOKEN2022_PERMANENT_DELEGATE',
              severity: 'CRITICAL',
              message: `Token-2022 PermanentDelegate (${delegate}) can seize or burn tokens from ANY agent wallet without owner signature.`
            });
          } else {
            findings.push({
              code: 'REGULATED_PERMANENT_DELEGATE',
              severity: 'INFO',
              message: `${knownIssuer.symbol} uses regulated Token-2022 PermanentDelegate (${delegate}).`
            });
          }
        }
      } else if (extType === 14 && extLen >= 64) {
        // TransferHook: authority (32) + programId (32)
        const authority = isAllZero(extBytes.subarray(0, 32)) ? null : encodeBase58(extBytes.subarray(0, 32));
        const hookProgram = isAllZero(extBytes.subarray(32, 64)) ? null : encodeBase58(extBytes.subarray(32, 64));
        extRecord.details = { authority, hookProgram };
        if (hookProgram && !knownIssuer) {
          riskScore += 45;
          findings.push({
            code: 'TOKEN2022_TRANSFER_HOOK',
            severity: 'HIGH',
            message: `Token-2022 TransferHook invokes custom program (${hookProgram}) on every transfer; can selectively revert or blacklist agent exits.`
          });
        }
      } else if (extType === 6 && extLen >= 1) {
        // DefaultAccountState: 1 = Initialized, 2 = Frozen
        const defaultState = extBytes[0];
        extRecord.details.defaultState = defaultState === 2 ? 'FROZEN' : 'INITIALIZED';
        if (defaultState === 2) {
          riskScore += 55;
          findings.push({
            code: 'TOKEN2022_DEFAULT_FROZEN',
            severity: 'CRITICAL',
            message: 'Token-2022 DefaultAccountState is FROZEN (honeypot risk: newly created token accounts cannot transfer).'
          });
        }
      } else if (extType === 1 && extLen >= 108) {
        // TransferFeeConfig: authority(32) + withdrawWithheldAuthority(32) + withheldAmount(8) + olderFee(18) + newerFee(18)
        // newerTransferFee: epoch(8) + maximumFee(8) + transferFeeBasisPoints(2) at offset 72 + 18 + 16 = 106
        const feeBps = readU16LE(extBytes, 106);
        extRecord.details.transferFeeBps = feeBps;
        if (feeBps >= 500) {
          riskScore += 35;
          findings.push({
            code: 'TOKEN2022_HIGH_TRANSFER_FEE',
            severity: 'HIGH',
            message: `Token-2022 TransferFeeConfig charges ${feeBps} bps (${(feeBps / 100).toFixed(2)}%) tax per transfer.`
          });
        } else if (feeBps > 0) {
          riskScore += 10;
          findings.push({
            code: 'TOKEN2022_TRANSFER_FEE',
            severity: 'LOW',
            message: `Token-2022 TransferFeeConfig charges ${feeBps} bps (${(feeBps / 100).toFixed(2)}%).`
          });
        }
      } else if (extType === 9) {
        riskScore += 50;
        findings.push({
          code: 'TOKEN2022_NON_TRANSFERABLE',
          severity: 'CRITICAL',
          message: 'Token-2022 NonTransferable (soulbound) extension enabled: acquired tokens can never be sold or transferred.'
        });
      } else if (extType === 3 && extLen >= 32) {
        if (!isAllZero(extBytes.subarray(0, 32))) {
          const closeAuthority = encodeBase58(extBytes.subarray(0, 32));
          extRecord.details.closeAuthority = closeAuthority;
          if (!knownIssuer) {
            riskScore += 15;
            findings.push({
              code: 'TOKEN2022_MINT_CLOSE_AUTHORITY',
              severity: 'MEDIUM',
              message: `Token-2022 MintCloseAuthority (${closeAuthority}) is active.`
            });
          }
        }
      } else if (extType === 26) {
        if (!knownIssuer) {
          riskScore += 40;
          findings.push({
            code: 'TOKEN2022_PAUSABLE',
            severity: 'HIGH',
            message: 'Token-2022 PausableConfig extension allows authority to halt all token transfers.'
          });
        }
      }

      extensions.push(extRecord);
      offset += extLen;
    }
  }

  const clampedScore = Math.min(100, riskScore);
  const verdict = clampedScore >= 50 ? 'BLOCK' : clampedScore >= 25 ? 'WARN' : 'ALLOW';

  return {
    mint: mintAddress || null,
    program: isToken2022 ? 'spl-token-2022' : 'spl-token',
    ownerProgram,
    isInitialized,
    decimals,
    supply,
    mintAuthority,
    freezeAuthority,
    knownIssuer,
    extensions,
    riskScore: clampedScore,
    verdict,
    findings,
    skarbitraSignUrl: buildSkarbitraSignUrl(mintAddress, verdict)
  };
}


const WSOL_MINT_ADDR = 'So11111111111111111111111111111111111111112';

export function buildSkarbitraSignUrl(mintAddress, verdict) {
  if (!mintAddress || verdict === 'BLOCK') return null;
  const m = String(mintAddress).trim();
  if (!m || m === WSOL_MINT_ADDR) return null;
  return `https://trade.skdatalabs.com/sign?chain=solana&in=SOL&out=${encodeURIComponent(m)}&amount=100000000&slippageBps=100&src=preflight_guard`;
}
