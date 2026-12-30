#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditTerminalArtifact,
  calculateTermTco,
  generateTermFixtures,
  getSampleAudit,
  getSampleSanitize,
  sanitizeTerminalStream,
} from "../src/termEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--scan-dir")) {
  const rootDir = path.resolve(getArg("--scan-dir", "."));
  const files = [];
  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (["node_modules", ".git", ".next", "dist", "build"].includes(ent.name)) continue;
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(p);
      else if (/\.(?:conf|config|sh|zsh|env|yml|yaml|js|mjs|ts)$/.test(ent.name) || /(?:Dockerfile|tmux|ssh_config)/.test(ent.name)) {
        files.push(p);
      }
    }
  }
  if (fs.existsSync(rootDir)) walk(rootDir);
  const combined = files.slice(0, 50).map((f) => fs.readFileSync(f, "utf8")).join("\n");
  const out = combined.trim()
    ? auditTerminalArtifact({ artifactText: combined, environment: "ci-scan-dir" })
    : { ok: true, verdict: "PASS", securityScore: 100, findingsCount: 0, findings: [] };
  console.log(JSON.stringify({ scannedFiles: files.length, ...out }, null, 2));
  if (out.verdict === "BLOCK") process.exitCode = 1;
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  if (args.includes("--sample") || !target) {
    const out = getSampleAudit("terminal_fingerprint_osc_trap");
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  } else {
    const artifactText = target === "-" ? fs.readFileSync(0, "utf8") : fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditTerminalArtifact({ artifactText });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--sanitize")) {
  if (args.includes("--sample")) {
    console.log(JSON.stringify(getSampleSanitize("terminal_fingerprint_osc_trap"), null, 2));
  } else {
    const target = getArg("--sanitize");
    const artifactText = target === "-" ? fs.readFileSync(0, "utf8") : target && fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target || "";
    console.log(JSON.stringify(sanitizeTerminalStream({ artifactText }), null, 2));
  }
} else if (args.includes("--tco")) {
  console.log(
    JSON.stringify(
      calculateTermTco({
        developerSeats: Number(getArg("--seats", "15")),
        monthlyBastionPerSeatUsd: Number(getArg("--seat-cost", "19")),
        untrustedSessionsPerMonth: Number(getArg("--sessions", "40")),
      }),
      null,
      2
    )
  );
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateTermFixtures(), null, 2));
} else {
  console.log(`TermGuard x402 CLI (https://termguard.psyverse.fun)
Usage:
  termguard-x402 --stdio
  termguard-x402 --audit --sample
  termguard-x402 --sanitize --sample
  termguard-x402 --scan-dir .
  termguard-x402 --tco --seats 15 --seat-cost 19
`);
}
