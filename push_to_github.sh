#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${1:-https://github.com/Stayfinmatch/solana-agent-preflight-guard.git}"

git init
git add .
git commit -m "feat: initial release of solana-agent-preflight-guard (SPL/Token-2022 TLV, poisoning & x402 spend firewall)"
git branch -M main
git remote remove origin 2>/dev/null || true
git remote add origin "$REPO_URL"
git push -u origin main

echo "[OK] Pushed solana-agent-preflight-guard to $REPO_URL"
