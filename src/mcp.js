import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditTerminalArtifact,
  calculateTermTco,
  getSampleAudit,
  getSampleSanitize,
  sanitizeTerminalStream,
  validateTermInput,
} from "./termEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_terminal_fingerprint",
    description:
      "Deterministic 10-rule terminal fingerprinting (DA1/DA2/XTVERSION/XTGETTCAP/OSC 10-12), OSC 52 clipboard hijack, OSC 8 spoofing, SSH SendEnv/ProxyCommand, tmux passthrough & CLI telemetry auditor.",
    annotations: {
      title: "10-Rule Terminal Fingerprint & Escape Injection Audit",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        artifactText: { type: "string", maxLength: 262144, description: "SSH config, tmux.conf, shell profile, or stdout log text" },
        artifactType: { type: "string", description: "Artifact type label (ssh-config, terminal-session, tmux-conf)" },
        environment: { type: "string", description: "Target environment label (developer-shell, ci)" },
        sample: { type: "boolean", description: "Return calibrated OSC 52 + XTVERSION + SendEnv trap sample" },
      },
    },
  },
  {
    name: "sanitize_terminal_streams",
    description:
      "Strip dangerous OSC 52/8/0/2, DA1/XTVERSION queries, and CR overwrite spoofs from untrusted terminal streams and synthesize hardened SSH client config, sshd_config, tmux.conf, and DO_NOT_TRACK=1 exports.",
    annotations: {
      title: "ANSI/OSC Sanitizer & Hardened SSH/Tmux Synthesizer",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        artifactText: { type: "string", maxLength: 262144, description: "Untrusted stdout/log/terminal payload to sanitize" },
        sample: { type: "boolean", description: "Return calibrated sanitized output & hardened SSH/tmux configs" },
      },
    },
  },
  {
    name: "calculate_term_tco",
    description:
      "Calculate annual Teleport / Tailscale SSH / Warp Enterprise ($15-$49/seat/mo) & escape-leak savings vs $0/mo self-hosted TermGuard.",
    annotations: {
      title: "SSH Bastion & Terminal Governance TCO Calculator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        developerSeats: { type: "number", minimum: 1, description: "Number of developer seats" },
        monthlyBastionPerSeatUsd: { type: "number", minimum: 0, description: "Monthly bastion/SSH SaaS cost per seat" },
        untrustedSessionsPerMonth: { type: "number", minimum: 1, description: "Untrusted CLI/SSH sessions audited per month" },
        estimatedIncidentCostUsd: { type: "number", minimum: 0, description: "Estimated cost per clipboard/key leak incident" },
      },
    },
  },
  {
    name: "get_termguard_health",
    description: "Check TermGuard x402 service health, Base USDC treasury address & terminal firewall readiness.",
    annotations: {
      title: "TermGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const output = await runner();
  return {
    content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
  };
}

const SUPPORTED_PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const SERVER_INSTRUCTIONS =
  "Use get_termguard_health, audit_terminal_fingerprint, sanitize_terminal_streams, and calculate_term_tco to detect terminal emulator fingerprinting (DA1/XTVERSION/OSC 10-12), OSC 52 clipboard hijacks, OSC 8 spoofs, SSH SendEnv leaks, and tmux passthrough risks. Sample queries run free; paid x402 headers settle via Base USDC.";

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  }

  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion.trim() : "";
    const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : SUPPORTED_PROTOCOL_VERSIONS[0];
    return jsonRpcResult(id, {
      protocolVersion: negotiated,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      instructions: SERVER_INSTRUCTIONS,
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_termguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              ok: true,
              service: SERVICE_NAME,
              version: SERVICE_VERSION,
              canonicalUrl: baseUrl,
              tools: TOOL_LIST.map((t) => t.name),
            }),
          },
        ],
      });
    }

    if (name === "audit_terminal_fingerprint") {
      const result = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/term/audit",
        amountAtomic: PRICING.auditAtomic,
        description: "10-Rule Terminal Fingerprinting, OSC 52 & SSH Audit ($0.002 Base USDC)",
        runner: async () => {
          if (args.sample || !args.artifactText) return getSampleAudit("terminal_fingerprint_osc_trap");
          const check = validateTermInput(args);
          if (!check.ok) return { ok: false, error: check.error };
          return auditTerminalArtifact(args);
        },
      });
      return jsonRpcResult(id, result);
    }

    if (name === "sanitize_terminal_streams") {
      const result = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/term/sanitize",
        amountAtomic: PRICING.sanitizeAtomic,
        description: "ANSI/OSC Stream Sanitizer & Hardened SSH/Tmux Generator ($0.003 Base USDC)",
        runner: async () => {
          if (args.sample || !args.artifactText) return getSampleSanitize("terminal_fingerprint_osc_trap");
          const check = validateTermInput(args);
          if (!check.ok) return { ok: false, error: check.error };
          return sanitizeTerminalStream(args);
        },
      });
      return jsonRpcResult(id, result);
    }

    if (name === "calculate_term_tco") {
      const result = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/term/tco",
        amountAtomic: PRICING.tcoAtomic,
        description: "SSH Bastion & Terminal Governance TCO Calculator ($0.002 Base USDC)",
        runner: async () => calculateTermTco(args),
      });
      return jsonRpcResult(id, result);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
