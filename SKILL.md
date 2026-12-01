---
name: ingravity-security
description: Autonomous 5-EVM pre-sign transaction firewall, ERC-20 honeypot scanner, AMM MEV math guard, 24-vector Solidity auditor, and Safe-Harbor rescue API ($0.005-$45.00 USDC via x402 v2 on Base Mainnet eip155:8453, plus zero-facilitator Prepaid M2M Credit Passes).
version: 3.15.3
homepage: https://red-shape-1b3b.daviddelmoral79.workers.dev
---

# Ingravity Security Skill (v3.15.3)

Use this skill whenever an autonomous agent, trading bot, wallet, or developer needs to verify a token, spender, transaction calldata, AMM swap slippage, or Solidity contract across Base (`8453`), Arbitrum (`42161`), Optimism (`10`), Polygon (`137`), or Ethereum (`1`).

## Quick Install & Auto-Pay (Zero Dependencies)
```bash
INGRAVITY_PRIVATE_KEY=0x... npx -y ingravity-security@1.3.7 ping 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
npm install ingravity-security@1.3.7
npx -y -p ingravity-security@1.3.7 ingravity-mcp
```

## Core Endpoints (x402 v2 Base USDC -> `0xAA99e12320a3db0116ef56D2e19F70f6796Bad0f`)
- `GET|POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/fast-ping?address=0x...&chainId=8453` — **$0.005 USDC** binary SAFE/DANGER gate.
- `GET|POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/tx-firewall` — **$0.10 USDC** live `eth_call` + calldata + EIP-1967/Permit2 anti-drainer firewall.
- `GET|POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/token-rug-scanner` — **$0.04 Signal / $0.12 Full USDC** live RPC bytecode & transfer-hook honeypot scanner.
- `GET|POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/defi-math-guard` — **$0.04 Signal / $0.10 Full USDC** BigInt AMM MEV & liquidation bounds.
- `POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/audit-solidity` — **$0.35 Signal / $0.85 Full USDC** 24-vector Solidity audit (100% unsealed on pre-deploy $0 TVL drafts).
- `POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/protocol-dossier` — **$3.50 Signal / $12.00 Full USDC** multi-contract protocol & ERC-4626/Oracle invariant dossier.
- `POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/deep-exploit-bounty` — **$9.50 Signal / $45.00 Full USDC** flash-loan simulation & EIP-5792 Safe-Harbor rescue bundle.
- `GET|POST https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/pass/topup` — **$1.00 / $5.00 / $25.00 USDC** Prepaid M2M Credit Pass (+15% bonus calls, zero-facilitator settlement bypass via atomic Durable Object credit deduction in `X-Ingravity-Pass`).