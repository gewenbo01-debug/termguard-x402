import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PAY_TO_ADDRESS, TERMGUARD_GUIDES } from "../src/config.js";
import { routeRequest } from "../src/router.js";
import {
  SAMPLE_AGENT_LOG_SPOOF,
  SAMPLE_HARDENED_TERMINAL,
  SAMPLE_SSH_CONFIG_LEAK,
  SAMPLE_TERMINAL_FINGERPRINT_TRAP,
  auditTerminalArtifact,
  calculateTermTco,
  sanitizeTerminalStream,
} from "../src/termEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

function testEngine() {
  const trapAudit = auditTerminalArtifact({ artifactText: SAMPLE_TERMINAL_FINGERPRINT_TRAP });
  assert.equal(trapAudit.verdict, "BLOCK");
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-01"));
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-02"));
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-03"));
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-07"));
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-09"));
  assert.ok(trapAudit.findings.some((f) => f.ruleId === "TRM-10"));

  const sshAudit = auditTerminalArtifact({ artifactText: SAMPLE_SSH_CONFIG_LEAK });
  assert.equal(sshAudit.verdict, "BLOCK");
  assert.ok(sshAudit.findings.some((f) => f.ruleId === "TRM-06"));
  assert.ok(sshAudit.findings.some((f) => f.ruleId === "TRM-07"));

  const logAudit = auditTerminalArtifact({ artifactText: SAMPLE_AGENT_LOG_SPOOF });
  assert.equal(logAudit.verdict, "BLOCK");
  assert.ok(logAudit.findings.some((f) => f.ruleId === "TRM-04"));
  assert.ok(logAudit.findings.some((f) => f.ruleId === "TRM-05"));
  assert.ok(logAudit.findings.some((f) => f.ruleId === "TRM-08"));

  const passAudit = auditTerminalArtifact({ artifactText: SAMPLE_HARDENED_TERMINAL });
  assert.equal(passAudit.verdict, "PASS");
  assert.equal(passAudit.securityScore, 100);

  const sanitized = sanitizeTerminalStream({ artifactText: SAMPLE_TERMINAL_FINGERPRINT_TRAP });
  assert.ok(sanitized.totalStripped >= 3);
  assert.equal(sanitized.verifiedPostHardening.verdict, "PASS");
  assert.ok(sanitized.hardenedSshConfig.includes("SendEnv -*"));
  assert.ok(sanitized.hardenedTmuxConf.includes("allow-passthrough off"));

  const tco = calculateTermTco({ developerSeats: 15, monthlyBastionPerSeatUsd: 19 });
  assert.equal(tco.annualBastionCostUsd, 3420);
  assert.ok(tco.netFirstYearSavingsUsd > 3400);
}

function testZipAndVerifier() {
  const zip = buildZipBuffer();
  assert.equal(zip[0], 0x50);
  assert.equal(zip[1], 0x4b);

  const token = signKitToken({ txHash: "0x" + "a".repeat(64), chain: "arbitrum", symbol: "USDT", amountUsd: 19 });
  assert.equal(verifyKitToken(token).valid, true);

  const receipt = {
    status: "0x1",
    transactionHash: "0x" + "b".repeat(64),
    logs: [
      {
        address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x" + "0".repeat(24) + "11".repeat(20),
          "0x" + "0".repeat(24) + PAY_TO_ADDRESS.slice(2).toLowerCase(),
        ],
        data: "0x0121eac0",
      },
    ],
  };
  const check = evaluateTransferReceipt({ receipt, chainKey: "arbitrum", minUsd: 19 });
  assert.equal(check.ok, true);
  assert.equal(check.symbol, "USDT");
}

async function testHttpAndMcp() {
  const server = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const homeHtml = await home.text();
    assert.ok(homeHtml.includes("dashboard.psyverse.fun/tracker.js"));

    const headHome = await fetch(`${base}/`, { method: "HEAD" });
    assert.equal(headHome.status, 200);

    const guide = await fetch(`${base}/guides/${TERMGUARD_GUIDES[0].slug}`);
    assert.equal(guide.status, 200);

    const x402Audit = await fetch(`${base}/api/term/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ artifactText: SAMPLE_TERMINAL_FINGERPRINT_TRAP }),
    });
    assert.equal(x402Audit.status, 402);
    assert.ok(x402Audit.headers.get("payment-required"));
    assert.ok(x402Audit.headers.get("access-control-expose-headers").includes("PAYMENT-REQUIRED"));

    const mcpInit = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2026-07-28" } }),
    });
    assert.equal(mcpInit.status, 200);
    const initJson = await mcpInit.json();
    assert.equal(initJson.result.protocolVersion, "2026-07-28");

    const mcpBad = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });
    assert.equal(mcpBad.status, 200);
    assert.equal((await mcpBad.json()).error.code, -32700);

    const mcpList = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(mcpList.status, 200);
    const mcpJson = await mcpList.json();
    assert.equal(mcpJson.result.tools.length, 4);
    for (const tool of mcpJson.result.tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function testCli() {
  const cliPath = path.join(PROJECT_ROOT, "bin", "cli.mjs");
  const res = spawnSync(process.execPath, [cliPath, "--sanitize", "--sample"], { encoding: "utf8" });
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.verifiedPostHardening.verdict, "PASS");

  const stdioRes = spawnSync(
    process.execPath,
    [cliPath, "--stdio"],
    { input: `${JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" })}\n`, encoding: "utf8" }
  );
  assert.equal(stdioRes.status, 0);
  const stdioJson = JSON.parse(stdioRes.stdout.trim());
  assert.equal(stdioJson.result.tools.length, 4);
}

testEngine();
testZipAndVerifier();
await testHttpAndMcp();
testCli();
console.log("ALL TERMGUARD TESTS PASSED");
