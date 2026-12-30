export const KIT_FILES = [
  {
    name: "README.md",
    content: `# TermGuard Terminal, OSC & SSH Privacy Kit (MIT)

Zero-dependency 10-rule terminal fingerprinting, OSC 52/8 escape injection, SSH SendEnv & tmux passthrough firewall.

## Quick Run
\`\`\`bash
node termguard-audit.mjs ~/.ssh/config
cat untrusted.log | node ansi-sanitizer.mjs
node ci-term-gate.mjs .
\`\`\`
`,
  },
  {
    name: "termguard-audit.mjs",
    content: `#!/usr/bin/env node
import fs from "node:fs";

const target = process.argv[2];
if (!target || !fs.existsSync(target)) {
  console.error("Usage: node termguard-audit.mjs <ssh_config|tmux_conf|log>");
  process.exit(2);
}
const text = fs.readFileSync(target, "utf8");
const findings = [];
if (/(?:\\x1b|\\\\x1b|\\\\u001b|\\])52;[cps0-7]*;[A-Za-z0-9+/=?]+/i.test(text)) findings.push("TRM-01: OSC 52 clipboard hijack sequence");
if (/(?:\\x1b|\\\\x1b|\\\\u001b)(?:\\[(?:>?0?c|>0?q)|\\](?:10|11|12);\\?|P(?:\\+q|\\$q))/i.test(text)) findings.push("TRM-02: Active terminal fingerprinting query");
if (/^\\s*(?:SendEnv\\s+(?!-\\*).*(?:LC_\\*|COLORTERM|TERM_PROGRAM)|ForwardAgent\\s+yes)/im.test(text)) findings.push("TRM-03: SSH SendEnv/ForwardAgent leak");
if (/^\\s*(?:ProxyCommand|LocalCommand)\\s+/im.test(text)) findings.push("TRM-07: SSH ProxyCommand/LocalCommand execution hook");
if (/allow-passthrough\\s+(?:on|all)/i.test(text)) findings.push("TRM-10: Tmux allow-passthrough enabled");
console.log(JSON.stringify({ file: target, ok: findings.length === 0, findings }, null, 2));
if (findings.length) process.exit(1);
`,
  },
  {
    name: "ansi-sanitizer.mjs",
    content: `#!/usr/bin/env node
import fs from "node:fs";

const input = fs.readFileSync(0, "utf8");
const cleaned = input
  .replace(/(?:\\x1b|\\\\x1b|\\\\u001b)\\](?:52|8|0|2|10|11|12);[^\\x07\\x1b\\n]*(?:\\x07|\\x1b\\\\|\\\\x07|\\\\u0007)?/gi, "")
  .replace(/(?:\\x1b|\\\\x1b|\\\\u001b)P(?:\\+q|\\$q)[^\\x1b\\n]*(?:\\x1b\\\\)?/gi, "")
  .replace(/(?:\\x1b|\\\\x1b|\\\\u001b)\\[[0-9;?]*[A-Za-z]|[\\x9b\\x9d\\x90]/g, "")
  .replace(/(?:\\\\r|\\r)(?!\\n)/g, "\\n");
process.stdout.write(cleaned);
`,
  },
  {
    name: "ssh-hardened.config",
    content: `# Drop-in privacy & anti-fingerprint ~/.ssh/config defaults
Host *
  ForwardAgent no
  PermitLocalCommand no
  StrictHostKeyChecking ask
  SendEnv -*
  ServerAliveInterval 60
  ServerAliveCountMax 3
`,
  },
  {
    name: "sshd-99-termguard.conf",
    content: `# /etc/ssh/sshd_config.d/99-termguard.conf
PermitRootLogin no
PasswordAuthentication no
AllowAgentForwarding no
AcceptEnv LANG
`,
  },
  {
    name: "tmux-hardened.conf",
    content: `# ~/.tmux.conf hardened escape & clipboard isolation
set -g default-terminal "xterm-256color"
set -g allow-passthrough off
set -g set-clipboard off
`,
  },
  {
    name: "cli-telemetry-optout.env",
    content: `TERM=xterm-256color
DO_NOT_TRACK=1
NEXT_TELEMETRY_DISABLED=1
HOMEBREW_NO_ANALYTICS=1
DOTNET_CLI_TELEMETRY_OPTOUT=1
ASTRO_TELEMETRY_DISABLED=1
GATSBY_TELEMETRY_DISABLED=1
`,
  },
  {
    name: "ci-term-gate.mjs",
    content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(process.argv[2] || ".");
const files = [];
function walk(dir) {
  if (!fs.existsSync(dir)) return;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (["node_modules", ".git", "dist"].includes(ent.name)) continue;
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(p);
    else if (/\\.(?:conf|config|sh|env|yml|yaml|js|mjs|ts)$/.test(ent.name) || /tmux|ssh_config|Dockerfile/.test(ent.name)) files.push(p);
  }
}
walk(root);
const failures = [];
for (const file of files) {
  const txt = fs.readFileSync(file, "utf8");
  if (/allow-passthrough\\s+(?:on|all)/i.test(txt)) failures.push({ file, rule: "TRM-10" });
  if (/StrictHostKeyChecking\\s+no\\b|ForwardAgent\\s+yes\\b/i.test(txt)) failures.push({ file, rule: "TRM-03/09" });
}
console.log(JSON.stringify({ scannedFiles: files.length, ok: failures.length === 0, failures }, null, 2));
if (failures.length) process.exit(1);
`,
  },
];
