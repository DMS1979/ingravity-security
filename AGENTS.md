# Ingravity Autonomous EVM Security & DeFi Guard v3.15.3

Machine-to-machine (M2M) pre-swap honeypot detection, transaction firewall, AMM/MEV math guard, Solidity contract auditing, and Safe-Harbor rescue across 5 EVM chains (`Base 8453`, `Arbitrum 42161`, `Optimism 10`, `Polygon 137`, `Ethereum 1`).

## Cryptographic Provenance & Zero-Custody Verification
- Canonical Gateway: https://red-shape-1b3b.daviddelmoral79.workers.dev
- Open-Source SDK & Verifiable Manifests Repository: https://github.com/DMS1979/ingravity-security
- Official NPM Package: https://www.npmjs.com/package/ingravity-security (ingravity-security@1.3.8)
- On-Chain Agent Identity: ERC-8004 Agent #1231683 on Base (https://www.8004scan.io/agents/base/1231683)
- Base Mainnet Treasury (PayTo): 0xAA99e12320a3db0116ef56D2e19F70f6796Bad0f (https://basescan.org/address/0xAA99e12320a3db0116ef56D2e19F70f6796Bad0f#tokentxns)
- Settlement Asset: Base Mainnet USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)
- Base Builder Attribution Code: bc_i26d7owr
- Zero-Custody Guarantee: Every x402 payment or Safe-Harbor settlement uses strict USDC EIP-3009 `transferWithAuthorization` or ERC-20 `transfer(0xa9059cbb)`. Ingravity NEVER requests `ERC-20 approve()` to itself.

## Quickstart (5-Line Autonomous Auto-Pay + AgentCash + curl)
### Option 1: 5-Line Copy-Paste Node.js Auto-Pay (`@x402/fetch` on Base `eip155:8453`)
```js
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";
const client = new x402Client();
registerExactEvmScheme(client, { signer: privateKeyToAccount(process.env.EVM_PRIVATE_KEY) });
const res = await wrapFetchWithPayment(fetch, client)("https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/fast-ping?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&chainId=8453");
```
### Option 2: HTTP GET CLI (`AgentCash` / `npx` MCP STDIO)
```bash
npx -y agentcash@0.3.2 fetch "https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/fast-ping?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&chainId=8453"
npx -y -p ingravity-security@1.3.8 ingravity-mcp
```
### Option 3: HTTP POST JSON & Unified 3-in-1 Pre-Sign Orchestrator (`/api/v1/tx-firewall` / `/api/v1/pre-sign`)
```bash
curl -X POST "https://red-shape-1b3b.daviddelmoral79.workers.dev/api/v1/pre-sign" -H "Content-Type: application/json" -d '{"to":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","data":"0x","chainId":8453}'
```
### Option 4: Remote Streamable-HTTP MCP Clients Without Local Signer (Cursor / Claude / Windsurf / OpenClaw)
Mint a $1.00 USDC Prepaid Pass once at `/api/v1/pass/topup?usdAmount=1` (+15% bonus = $1.15 credit) and configure static header:
```json
{"mcpServers":{"ingravity-security":{"url":"https://red-shape-1b3b.daviddelmoral79.workers.dev/mcp","headers":{"X-Ingravity-Pass":"pass_<YOUR_PREPAID_TOKEN>"}}}}
```

## 3-Layer Deterministic Security Engine
- **Layer 1 — Linear O(N) Lexical Sanitization:** Single-pass stripping of comments and string literals preserving exact source line coordinates.
- **Layer 2 — Structural AST / Pattern & Call-Graph Analysis:** Evaluates 24 SWC/DeFi rules, 14 token transfer-hook traps, 6 ERC-4626/oracle invariants, and 48-step BigInt AMM math.
- **Layer 3 — 4-Gate False-Positive Filter & Live 5-EVM RPC Verification:** Excludes non-exploitable dust rounding and authorized admin paths while verifying live bytecode, EIP-1967/1167 proxy slots, and pool reserves.

## Monetized Endpoints — Fixed Per-Call x402 v2 Pricing (Base Mainnet `eip155:8453`)
- `GET | POST /api/v1/fast-ping` [`fastPingAddressSafety`] — **Full: $0.005 USDC | Signal Only: $0.005 USDC**: $0.005 USDC Fixed Binary Token Honeypot & EVM Address Safety Gate (SAFE/DANGER, GET/POST)
- `POST /api/v1/audit-solidity` [`auditSolidityContract`] — **Full: $0.85 USDC | Signal Only: $0.35 USDC**: Deterministic 24-Vector Solidity Contract Audit ($0.85 Full Report / $0.35 Signal Only, POST)
- `GET | POST /api/v1/tx-firewall` [`inspectEvmTransactionFirewall`] — **Full: $0.10 USDC | Signal Only: $0.10 USDC**: Pre-Sign EVM Transaction Firewall & Live 5-EVM RPC Proxy Inspection ($0.10 USDC Fixed, GET/POST)
- `GET | POST /api/v1/defi-math-guard` [`computeDefiSlippageAndLiquidation`] — **Full: $0.10 USDC | Signal Only: $0.04 USDC**: Deterministic BigInt AMM Slippage, MEV Sandwich & Liquidation Guard ($0.10 Full / $0.04 Signal, GET/POST)
- `GET | POST /api/v1/token-rug-scanner` [`scanTokenRugpullAndHoneypot`] — **Full: $0.12 USDC | Signal Only: $0.04 USDC**: 5-EVM ERC-20 Token Honeypot, Bytecode & Proxy Scanner ($0.12 Full / $0.04 Signal, GET/POST)
- `POST /api/v1/protocol-dossier` [`generateMultiContractProtocolDossier`] — **Full: $12.00 USDC | Signal Only: $3.50 USDC**: Multi-Contract DeFi Protocol Audit, Call-Graph & Invariant Dossier ($12.00 Full / $3.50 Signal, POST)
- `POST /api/v1/deep-exploit-bounty` [`simulateDeepExploitAndWhitehatBounty`] — **Full: $45.00 USDC | Signal Only: $9.50 USDC**: DeFi Pool Flash-Loan Resilience Simulation & Safe-Harbor Planner ($45.00 Full / $9.50 Triage, POST)

## Agent Protocols & Safe-Harbor Terminal
- OpenAPI 3.1.0 Spec: https://red-shape-1b3b.daviddelmoral79.workers.dev/openapi.json
- x402 Discovery Manifest: https://red-shape-1b3b.daviddelmoral79.workers.dev/.well-known/x402
- MCP Streamable HTTP (2025-06-18): https://red-shape-1b3b.daviddelmoral79.workers.dev/mcp
- A2A Agent Card & JSON-RPC (v1.0 / v0.3.0): https://red-shape-1b3b.daviddelmoral79.workers.dev/.well-known/agent-card.json & https://red-shape-1b3b.daviddelmoral79.workers.dev/a2a
- 1-Click Safe-Harbor Rescue Terminal: https://red-shape-1b3b.daviddelmoral79.workers.dev/rescue?ticketId=TICKET-8453-...
- Budget Auto-Negotiation: send header `X-Agent-Budget: <usd>` or query `?budget=<usd>` to auto-select `ESSENTIAL` tier when eligible.
