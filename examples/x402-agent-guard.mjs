import {
  decodeBase58,
  parseMintAccountBuffer,
  TOKEN_2022_PROGRAM_ID,
  detectAddressPoisoning,
  X402SpendGuard
} from '../src/index.mjs';

// 1. Simulate inspecting a malicious Token-2022 asset with PermanentDelegate enabled
const attackerPubkey = decodeBase58('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
const fakeToken2022Mint = new Uint8Array(166 + 4 + 32);
fakeToken2022Mint[44] = 6; // decimals
fakeToken2022Mint[45] = 1; // isInitialized
fakeToken2022Mint[165] = 1; // AccountType::Mint
// TLV Header: type = 12 (PermanentDelegate), length = 32
fakeToken2022Mint[166] = 12;
fakeToken2022Mint[168] = 32;
fakeToken2022Mint.set(attackerPubkey, 170);

console.log('--- 1. Token-2022 PermanentDelegate Preflight ---');
console.log(parseMintAccountBuffer(fakeToken2022Mint, TOKEN_2022_PROGRAM_ID));

// 2. Simulate Solana vanity address-poisoning check
const trustedTreasury = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const poisonedVanity = 'EPjF11111111111111111111111111111111111TDt1v';
console.log('\n--- 2. Address Poisoning Check ---');
console.log(detectAddressPoisoning(poisonedVanity, [trustedTreasury]));

// 3. Simulate x402 USDC autonomous invoice policy check
const guard = new X402SpendGuard({ maxPerCallUsdc: 0.25, maxDailyUsdc: 5.0 });
console.log('\n--- 3. x402 Spend Guard (0.05 USDC vs 15 USDC drain attempt) ---');
console.log(
  'Legit 0.05 USDC call:',
  guard.evaluateQuote(
    { network: 'solana', payTo: trustedTreasury, maxAmountRequired: '50000' },
    { commitSpend: true }
  )
);
console.log(
  'Malicious 15.00 USDC 402 invoice:',
  guard.evaluateQuote({ network: 'solana', payTo: trustedTreasury, maxAmountRequired: '15000000' })
);
