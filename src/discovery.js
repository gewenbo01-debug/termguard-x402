import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  TERMGUARD_GUIDES,
} from "./config.js";
import {
  calculateTermTco,
  generateTermFixtures,
  getSampleAudit,
  getSampleSanitize,
} from "./termEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/term/audit`,
      pricing: "$0.002 USDC (Base)",
      description:
        "10-rule terminal fingerprinting, OSC 52 clipboard hijack, ANSI injection & SSH SendEnv audit ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "10-Rule Terminal Fingerprinting, OSC 52 & SSH Audit ($0.002 Base USDC)",
        `${baseUrl}/api/term/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/term/sanitize`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Deterministic ANSI/OSC escape stream sanitizer plus hardened ~/.ssh/config, tmux & DO_NOT_TRACK=1 generator ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.sanitizeAtomic,
        "ANSI/OSC Stream Sanitizer & Hardened SSH/Tmux Generator ($0.003 Base USDC)",
        `${baseUrl}/api/term/sanitize`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/term/tco`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Calculate annual Teleport / Tailscale SSH ($15-$49/seat/mo) savings vs self-hosted TermGuard ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.tcoAtomic,
        "SSH Bastion & Terminal Governance TCO Calculator ($0.002 Base USDC)",
        `${baseUrl}/api/term/tco`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/term/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Calibrated terminal fingerprinting, OSC 52 clipboard hijack & SSH SendEnv fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Terminal Security & Escape Injection Fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/term/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Terminal Fingerprinting, OSC 52 & SSH SendEnv Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Terminal fingerprinting, OSC 52 hijack, ANSI escape injection & SSH SendEnv firewall + sanitizer via x402 ($0.002), MCP & CLI.",
    url: baseUrl,
    mcpEndpoint: `${baseUrl}/mcp`,
    transport: "streamable-http",
    authentication: "none (free sample & health; optional x402 Base USDC payment header)",
    tools: [
      "audit_terminal_fingerprint",
      "sanitize_terminal_streams",
      "calculate_term_tco",
      "get_termguard_health",
    ],
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleAudit("terminal_fingerprint_osc_trap");
  const sampleSanitize = getSampleSanitize("terminal_fingerprint_osc_trap");
  const sampleTco = calculateTermTco();
  const sampleFixtures = generateTermFixtures();

  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "Zero-dependency terminal fingerprinting (DA1/XTVERSION/OSC 10-12), OSC 52 clipboard hijack, OSC 8 spoofing & SSH SendEnv firewall via x402 Base USDC.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          summary: "Service health & pricing metadata",
          responses: { "200": { description: "Healthy service status" } },
        },
      },
      "/api/sample/audit": {
        get: {
          summary: "Free calibrated terminal & SSH audit sample",
          responses: {
            "200": {
              description: "Sample audit JSON",
              content: { "application/json": { example: sampleAudit } },
            },
          },
        },
      },
      "/api/sample/sanitize": {
        get: {
          summary: "Free ANSI/OSC stream sanitizer & hardened config sample",
          responses: {
            "200": {
              description: "Sample sanitized JSON",
              content: { "application/json": { example: sampleSanitize } },
            },
          },
        },
      },
      "/api/term/audit": {
        post: {
          summary: "10-rule terminal fingerprinting, OSC 52/8 & SSH audit ($0.002 Base USDC)",
          "x-payment-info": { pricingMode: "exact", amountUsd: PRICING.auditUsd, network: "eip155:8453" },
          responses: {
            "200": {
              description: "Terminal audit result",
              content: { "application/json": { example: sampleAudit } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/term/sanitize": {
        post: {
          summary: "Deterministic ANSI/OSC escape sanitizer & hardened SSH/tmux generator ($0.003 Base USDC)",
          "x-payment-info": { pricingMode: "exact", amountUsd: PRICING.sanitizeUsd, network: "eip155:8453" },
          responses: {
            "200": {
              description: "Sanitized stream & hardened configs",
              content: { "application/json": { example: sampleSanitize } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/term/tco": {
        post: {
          summary: "Bastion & SSH governance TCO calculator ($0.002 Base USDC)",
          "x-payment-info": { pricingMode: "exact", amountUsd: PRICING.tcoUsd, network: "eip155:8453" },
          responses: {
            "200": {
              description: "TCO savings JSON",
              content: { "application/json": { example: sampleTco } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/term/fixtures": {
        get: {
          summary: "Calibrated terminal security & escape injection fixtures ($0.002 Base USDC)",
          "x-payment-info": { pricingMode: "exact", amountUsd: PRICING.fixturesUsd, network: "eip155:8453" },
          responses: {
            "200": {
              description: "Fixture corpus JSON",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms Terminal Fingerprinting (DA1/XTVERSION/OSC 10-12), OSC 52 Clipboard Hijack, OSC 8 Phishing & SSH SendEnv Firewall via x402 Base USDC, Streamable HTTP MCP, and zero-network CLI.

## Endpoints
- Free Health: ${baseUrl}/api/health
- Free Sample Audit: ${baseUrl}/api/sample/audit
- Free Sample Sanitize: ${baseUrl}/api/sample/sanitize
- Paid x402 Audit ($0.002 Base USDC): ${baseUrl}/api/term/audit
- Paid x402 Sanitize & Harden ($0.003 Base USDC): ${baseUrl}/api/term/sanitize
- Paid x402 TCO ($0.002 Base USDC): ${baseUrl}/api/term/tco
- Paid x402 Fixtures ($0.002 Base USDC): ${baseUrl}/api/term/fixtures
- Remote MCP (Streamable HTTP): ${baseUrl}/mcp
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- OpenAPI: ${baseUrl}/openapi.json

## Guides
${TERMGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}

## Self-Host & Bundle
- $19 MIT Kit (5-chain USDC/USDT or PayPal): ${baseUrl}/#kit
- $9 Top-5 Starter & $59 All-116-Kit Bundle: ${HUB_URL}
- GitHub: ${GITHUB_REPO_URL}
- Payment Portal: ${PAYMENT_PORTAL}
- Treasury: ${PAY_TO_ADDRESS}
`;
}
