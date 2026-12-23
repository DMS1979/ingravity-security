/**
 * Ingravity Security SDK — Base Mainnet Pre-Swap Guard (Aerodrome & Uniswap Bots)
 * -------------------------------------------------------------------------------
 * Strict fail-closed 2-step pre-swap gate:
 *   1. $0.005 USDC Fast-Ping binary gate (requires explicit PROCEED + SAFE)
 *   2. $0.10  USDC 3-in-1 Pre-Sign Firewall (/api/v1/tx-firewall, alias /api/v1/pre-sign)
 *      inspecting router, swapCalldata, Permit2 approvals & live tokenOut honeypot bytecode.
 *
 * `maxSpendUsdc: 0.10` enforces a per-call cap ($0.105 USDC combined across both calls).
 *
 * Run quote preview (no funds spent):
 *   node examples/base_preswap_aerodrome_uniswap.js
 */

const { IngravitySecurityActionProvider } = require("..");

const BASE_CHAIN_ID = 8453;
const AERODROME_ROUTER = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43";
const UNISWAP_V3_ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
const BASE_WETH = "0x4200000000000000000000000000000000000006";

async function safeSwapOnBase({
  walletProvider = null,
  privateKey = null,
  tokenOut = BASE_WETH,
  router = AERODROME_ROUTER,
  swapCalldata = "0x",
  botAddress
} = {}) {
  const guard = new IngravitySecurityActionProvider({
    ...(walletProvider ? { walletProvider } : privateKey ? { privateKey } : {}),
    maxSpendUsdc: 0.10, // per-call cap (covers both $0.005 Fast-Ping and $0.10 Pre-Sign Firewall)
    enableReceiptCache: true
  });

  // Step 1: $0.005 USDC fail-closed token gate (blocks DANGER & UNKNOWN_UNVERIFIED_RPC)
  const ping = await guard.fastPing({ address: tokenOut, chainId: BASE_CHAIN_ID });
  if (ping.status === "402_PAYMENT_REQUIRED") {
    return { preflightPassed: false, stage: "fast-ping", quote: ping };
  }
  if (ping.action !== "PROCEED" || ping.verdict !== "SAFE") {
    throw new Error(`[INGRAVITY BLOCKED] Fast-Ping did not pass (${ping.verdict || ping.action || "UNVERIFIED"})`);
  }

  // Step 2: $0.10 USDC 3-in-1 pre-sign firewall (router + calldata + Permit2 + live tokenOut honeypot bytecode)
  const fw = await guard.txFirewall({
    to: router,
    data: swapCalldata,
    tokenOut,
    from: botAddress,
    chainId: BASE_CHAIN_ID
  });
  if (fw.status === "402_PAYMENT_REQUIRED") {
    return { preflightPassed: false, stage: "tx-firewall", quote: fw };
  }
  if (fw.action !== "PROCEED") {
    throw new Error(`[INGRAVITY BLOCKED] Pre-sign firewall did not pass (${fw.verdict || fw.decision || "UNVERIFIED"})`);
  }

  return {
    preflightPassed: true,
    router,
    tokenOut,
    swapCalldata,
    pingVerdict: ping.verdict,
    verdict: fw.verdict,
    action: fw.action
  };
}

if (require.main === module) {
  safeSwapOnBase({ router: UNISWAP_V3_ROUTER, tokenOut: BASE_WETH })
    .then((res) => console.log("Pre-Swap Guard Preview:", JSON.stringify(res, null, 2)))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}

module.exports = { safeSwapOnBase, AERODROME_ROUTER, UNISWAP_V3_ROUTER, BASE_WETH };
