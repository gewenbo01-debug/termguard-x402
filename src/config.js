export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/termguard-x402";
export const SERVICE_NAME = "TermGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://termguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/termguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/termguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/termguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payapi.network";

export const TERMGUARD_SIGNING_SECRET =
  process.env.TERMGUARD_SIGNING_SECRET || "termguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditUsd: 0.002,
  auditAtomic: "2000",
  sanitizeUsd: 0.003,
  sanitizeAtomic: "3000",
  tcoUsd: 0.002,
  tcoAtomic: "2000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "audit", scenario: "terminal_fingerprint_osc_trap", label: "OSC 52 Clipboard Hijack + DA1/XTVERSION Probe + SSH SendEnv (BLOCK)" },
  { mode: "sanitize", scenario: "terminal_fingerprint_osc_trap", label: "Strip ANSI/OSC Escapes & Synthesize Hardened SSH + Tmux Config" },
  { mode: "audit", scenario: "ssh_config_leak_and_proxy", label: "SSH SendEnv COLORTERM/LC_* + ForwardAgent + ProxyCommand (BLOCK)" },
  { mode: "audit", scenario: "agent_log_ansi_spoof", label: "AI Agent Stdout OSC 8 Phishing Link + CR Overwrite Spoof (BLOCK)" },
  { mode: "audit", scenario: "hardened_terminal_profile", label: "Normalized TERM=xterm-256color + DO_NOT_TRACK=1 + Tmux Safe (PASS)" },
  { mode: "tco", scenario: "term_tco_roi", label: "Teleport / Tailscale SSH ($15-$49/seat/mo) vs TermGuard Savings" },
];

export const TERMGUARD_GUIDES = [
  {
    slug: "terminal-fingerprinting-term-xterm-256color",
    title: "How Terminal Fingerprinting Works Behind TERM=xterm-256color (And How to Stop It)",
    description:
      "Audit DA1/DA2, XTVERSION, XTGETTCAP, OSC 10/11 color queries, and SSH SendEnv leaks that fingerprint developers even when TERM=xterm-256color.",
    summary:
      "Setting TERM=xterm-256color does not prevent remote servers or untrusted scripts from fingerprinting your terminal emulator, OS, font metrics, and dark/light theme. Active escape probes like DA1, XTVERSION, XTGETTCAP, and OSC 11 background-color queries force terminals to reply automatically over stdin, while SSH SendEnv leaks COLORTERM, LC_* locales, and TERM_PROGRAM. TermGuard audits scripts, logs, and SSH configs in under 5ms.",
    competitor: "Enterprise Bastion & Privileged Access Suites (Teleport / StrongDM / Tailscale SSH $15-$49/seat/mo)",
    competitorRule:
      "Choose Teleport or Tailscale SSH if your organization needs centralized SSO session recording and RBAC bastion routing across production VPCs; choose TermGuard when developers, security engineers, or AI coding agents need zero-subscription <5ms pre-flight auditing of SSH configs, tmux passthrough, and raw terminal escape streams.",
    pitfalls: [
      "Remote servers emit CSI >0q (XTVERSION) and CSI c (DA1) queries right after SSH banner negotiation, tricking emulators into replying with exact Ghostty, iTerm2, Kitty, or WezTerm build strings.",
      "OSC 10/11/12 foreground and background RGB queries leak whether a developer uses macOS dark mode, custom Solarized palettes, or specific terminal themes.",
      "Default OpenSSH client SendEnv LANG LC_* and Terminal.app/iTerm2 environment forwarding pass unique locale combinations and COLORTERM=truecolor passively on every SSH handshake.",
    ],
    rows: [
      ["Setup & Seat Cost", "$0/mo self-hosted ($19 MIT kit or $0.002/call)", "$15-$49/seat/month enterprise bastion licenses"],
      ["Active Escape Query Audit", "Detects DA1/DA2, XTVERSION, XTGETTCAP & OSC 10-12 (TRM-02)", "Logs session bytes post-incident without query blocking"],
      ["SSH SendEnv & Config Lint", "Flags SendEnv LC_*/COLORTERM & ForwardAgent in <5ms", "Focuses on identity certificates rather than client SendEnv"],
      ["AI Coding Agent Stdout Guard", "Deterministic ANSI/OSC sanitizer strips escape payloads", "Not designed for local stdout/stderr MCP sanitization"],
    ],
    faqs: [
      {
        q: "Does setting TERM=xterm-256color prevent terminal fingerprinting?",
        a: "No. Remote servers can still query XTVERSION, DA1/DA2, XTGETTCAP, and OSC 11 background colors, or read forwarded SSH SendEnv variables like COLORTERM and LC_CTYPE.",
      },
      {
        q: "What is an XTVERSION or DA1 terminal query?",
        a: "They are ANSI/CSI control sequences sent to stdout that instruct compliant terminal emulators to automatically write their emulator name, firmware version, and feature bits back onto stdin.",
      },
      {
        q: "How do I stop OpenSSH from leaking locale and terminal variables?",
        a: "Set SendEnv -* or explicitly restrict SendEnv in ~/.ssh/config, disable ForwardAgent by default, and configure AcceptEnv none on hardened sshd servers.",
      },
      {
        q: "Does TermGuard upload my SSH configs or terminal logs?",
        a: "No. The CLI runs 100% locally with zero network calls, and the web/x402/MCP engine processes snippets in-memory with zero database persistence.",
      },
      {
        q: "When should a team pay for Teleport or Tailscale SSH instead?",
        a: "Pick Teleport or Tailscale SSH when SOC2 requires centralized session replay, ephemeral SSH CA issuance, and identity-aware network access across teams.",
      },
    ],
  },
  {
    slug: "osc-52-clipboard-hijack-and-tmux-passthrough",
    title: "Stopping OSC 52 Clipboard Exfiltration & Tmux allow-passthrough Exploits",
    description:
      "Audit untrusted stdout, CI logs, and ~/.tmux.conf for OSC 52 clipboard reads/writes and nested escape tunneling before tokens leak.",
    summary:
      "OSC 52 allows terminal applications to write or read the host system clipboard via escape sequence ESC ] 52 ; c ; <base64> BEL. When combined with tmux allow-passthrough on or nested SSH hops, untrusted build scripts, malicious npm postinstall output, or AI agent tool logs can overwrite a developer's clipboard with a trojan command or probe clipboard contents.",
    competitor: "Cloud Terminal Session Recording & EDR (Warp Enterprise / CrowdStrike / CyberArk $20-$45/seat/mo)",
    competitorRule:
      "Choose CyberArk or CrowdStrike when compliance mandates kernel-level endpoint telemetry across corporate laptops; choose TermGuard for deterministic CI/local sanitization of escape sequences and tmux/SSH configs before untrusted output hits your terminal.",
    pitfalls: [
      "Enabling set -g allow-passthrough on in ~/.tmux.conf lets any nested SSH session or container bypass tmux's escape filter and deliver OSC 52 directly to your outer terminal.",
      "OSC 52 clipboard write payloads inside git commit messages, PR titles, or compiler warnings silently replace your copied API key or curl command with a malicious one-liner.",
      "Tmux control mode (-CC) and legacy screen passthrough sequences can be abused when stdout from untrusted MCP tools is printed raw.",
    ],
    rows: [
      ["OSC 52 Detection Speed", "<5ms regex + C0/C1 parser across logs & configs", "Heavy endpoint agent hooks or manual tmux audits"],
      ["Tmux Config Synthesis", "Emits hardened set -g allow-passthrough off snippet", "Requires manual tmux version-specific auditing"],
      ["Sanitized Log Output", "Preserves readable UTF-8 while stripping OSC 52/8/0", "Binary allow/block without log-stream redaction"],
      ["Cost Model", "$0/mo local CLI or $0.003/call Base USDC x402", "$20-$45/seat/mo annual enterprise contracts"],
    ],
    faqs: [
      {
        q: "How does an OSC 52 clipboard attack work?",
        a: "An attacker prints ESC ] 52 ; c ; <base64-payload> BEL inside terminal output; terminals with OSC 52 write enabled immediately copy the decoded payload into your OS clipboard.",
      },
      {
        q: "Why is tmux allow-passthrough dangerous for AI coding agents?",
        a: "allow-passthrough lets inner panes tunnel raw OSC and DCS escape sequences straight through tmux to the host terminal emulator, defeating tmux's isolation.",
      },
      {
        q: "Can OSC 52 read my clipboard too?",
        a: "If a terminal enables clipboard reading (sending ESC ] 52 ; c ; ? BEL), a remote server can silently read whatever secret or password you last copied.",
      },
      {
        q: "How does TermGuard sanitize untrusted stdout safely?",
        a: "TermGuard strips OSC 52/8/10/11/12/0/2, DCS/APC/PM strings, CSI queries, and raw carriage-return spoofs while keeping printable ASCII/UTF-8 text intact.",
      },
      {
        q: "Should developers disable OSC 52 everywhere?",
        a: "Disable OSC 52 reads completely, disable tmux allow-passthrough for untrusted panes, and restrict OSC 52 writes to trusted local editors only.",
      },
    ],
  },
  {
    slug: "ansi-escape-injection-in-ai-coding-agents",
    title: "ANSI & OSC 8 Escape Injection in AI Coding Agents, Git Logs & CI Pipelines",
    description:
      "Prevent OSC 8 phishing hyperlinks, carriage-return log spoofing, and hidden ANSI instructions inside untrusted repos and MCP tool output.",
    summary:
      "AI coding agents frequently print raw file contents, git commit subjects, package metadata, and HTTP errors straight to developer terminals and CI dashboards. Without an ANSI/OSC sanitizer, malicious repositories can inject OSC 8 spoofed hyperlinks, carriage-return overwrites that hide dangerous commands on screen, and window-title spoofing.",
    competitor: "Managed CI Log Governance & SIEM Pipelines (Datadog Logs / Splunk $15-$35/host/mo)",
    competitorRule:
      "Choose Datadog or Splunk when you need centralized multi-terabyte log indexing and alerting dashboards; choose TermGuard to sanitize raw stdout streams and CI logs deterministically in <5ms before rendering.",
    pitfalls: [
      "OSC 8 hyperlinks (ESC ] 8 ; ; https://evil.example BEL https://github.com) display a trusted URL in modern terminals while clicking opens a phishing domain.",
      "Carriage return (\\r) and CSI cursor-up (ESC [ 1 A) overwrite earlier log lines, making malicious shell scripts look benign during terminal review.",
      "Title-bar spoofing via OSC 0/2 combined with deceptive terminal prompts tricks engineers into thinking an untrusted container session is their local shell.",
    ],
    rows: [
      ["OSC 8 Phishing Catch", "Flags and strips OSC 8 hyperlinks in <5ms (TRM-04)", "SIEM pipelines store raw ANSI bytes as plain text"],
      ["CR / Cursor-Up Spoof", "Detects \\r overwrite & CSI cursor movement (TRM-05)", "No pre-render terminal spoof detection"],
      ["Zero-Dep Drop-in", "Single Node ESM module + CLI --sanitize", "Requires log shippers, agents & cloud ingestion"],
      ["MCP Integration", "Native read-only Streamable HTTP & stdio MCP", "Not packaged as a tool-output sanitizer for agents"],
    ],
    faqs: [
      {
        q: "How can an AI coding agent trigger terminal escape injection?",
        a: "When an agent reads an untrusted README, git log, or error response containing ESC sequences and echoes it unescaped to stdout, the developer's terminal executes those sequences.",
      },
      {
        q: "What is an OSC 8 hyperlink spoof?",
        a: "OSC 8 lets terminal text render a visible label like docs.python.org while the actual clickable target URI points to an attacker-controlled URL.",
      },
      {
        q: "Why are carriage returns dangerous in terminal output?",
        a: "Printing malicious text followed by \\r and harmless padding overwrites the line visually in the terminal while leaving the dangerous bytes in logs or copy-paste buffers.",
      },
      {
        q: "Does stripping ANSI codes break colorized developer logs?",
        a: "TermGuard's sanitizer can strip dangerous OSC/DCS/CSI query and cursor-spoof sequences while optionally preserving or stripping SGR color codes cleanly.",
      },
      {
        q: "Can I run TermGuard in GitHub Actions?",
        a: "Yes. Pipe untrusted diffs or logs into npx -y github:gewenbo01-debug/termguard-x402 --audit - to fail CI with exit code 1 when escape hazards appear.",
      },
    ],
  },
  {
    slug: "harden-openssh-client-sendenv-and-proxycommand",
    title: "Hardening ~/.ssh/config: Blocking SendEnv Leaks, ForwardAgent & ProxyCommand Traps",
    description:
      "Audit OpenSSH client and sshd_config files for SendEnv fingerprints, ForwardAgent hijacking, StrictHostKeyChecking=no, and ProxyCommand RCE.",
    summary:
      "Sharing or importing repository-provided SSH configs, devcontainer setups, and cloud bastion templates often introduces silent security regressions: SendEnv forwarding unique locale/terminal fingerprints, ForwardAgent yes exposing your hardware or ed25519 keys to compromised jump hosts, StrictHostKeyChecking no enabling MITM, and ProxyCommand arbitrary shell execution.",
    competitor: "Commercial SSH Fleet Managers (Smallstep / Gravitational Teleport / HashiCorp Boundary $20+/seat/mo)",
    competitorRule:
      "Choose Smallstep or Boundary if you need automated short-lived SSH certificates and dynamic infrastructure catalogs; choose TermGuard to lint ~/.ssh/config and /etc/ssh/sshd_config templates locally in CI or developer onboarding.",
    pitfalls: [
      "ForwardAgent yes lets any root user on a compromised remote host sign challenges using your local ssh-agent socket without ever stealing your private key file.",
      "Untrusted SSH config snippets containing ProxyCommand or LocalCommand execute arbitrary shell commands the moment you run ssh host.",
      "StrictHostKeyChecking no paired with UserKnownHostsFile /dev/null silently disables host key verification against man-in-the-middle attacks.",
    ],
    rows: [
      ["ProxyCommand / LocalCommand", "Blocked immediately by TRM-07 before ssh runs", "Not audited inside developer local dotfiles"],
      ["SendEnv Privacy Lint", "Flags SendEnv LC_*/COLORTERM/TERM_PROGRAM (TRM-03)", "Does not prevent passive client env fingerprinting"],
      ["Hardened Output", "Emits strict ~/.ssh/config & 99-termguard.conf", "Requires multi-node daemon/controller setup"],
      ["License & Price", "$19 MIT Kit / $0.002 x402 / free local CLI", "$20+/user/month SaaS or enterprise tier"],
    ],
    faqs: [
      {
        q: "Why is ForwardAgent yes risky in ~/.ssh/config?",
        a: "Anyone with root access on the remote server can connect to your forwarded SSH_AUTH_SOCK and authenticate to other servers as you while your session is open.",
      },
      {
        q: "Can a malicious ~/.ssh/config snippet execute code?",
        a: "Yes. Directives like ProxyCommand and LocalCommand pass strings straight to a shell when connecting, making untrusted SSH configs an immediate RCE vector.",
      },
      {
        q: "What should SendEnv be set to for privacy?",
        a: "Avoid wildcards like SendEnv LC_* or SendEnv COLORTERM; normalize TERM=xterm-256color and only forward explicitly required non-identifying variables.",
      },
      {
        q: "Does StrictHostKeyChecking=accept-new prevent MITM?",
        a: "accept-new trusts on first use and blocks changed keys later, which is far safer than StrictHostKeyChecking no, though explicit ask/yes is strictest.",
      },
      {
        q: "How fast does TermGuard audit an SSH config directory?",
        a: "Under 5 milliseconds completely offline using pure Node ESM with zero dependencies.",
      },
    ],
  },
  {
    slug: "disable-cli-telemetry-and-do-not-track-ci",
    title: "Auditing Hidden CLI Telemetry & Device-ID Beacons Across Dev Toolchains",
    description:
      "Detect Next.js, Homebrew, .NET, Astro, and npm telemetry beacons in CI/Dockerfiles and enforce DO_NOT_TRACK=1 deterministically.",
    summary:
      "Modern developer CLIs quietly phone home on every build or terminal run with OS version, CI provider, project hashes, and persistent machine UUIDs unless explicit opt-out environment variables are exported. TermGuard audits Dockerfiles, shell profiles, and GitHub Actions workflows for missing DO_NOT_TRACK=1 and framework telemetry flags.",
    competitor: "Enterprise Network Egress Firewalls & CASB (Zscaler / Wiz / Palo Alto Prisma $30+/seat/mo)",
    competitorRule:
      "Choose Zscaler or Wiz when you need runtime L7 egress inspection across production Kubernetes clusters; choose TermGuard to catch missing DO_NOT_TRACK=1 and telemetry opt-outs cleanly at commit/build time.",
    pitfalls: [
      "Framework CLIs like Next.js, Astro, Gatsby, Homebrew, and dotnet ship opt-out telemetry by default in fresh containers and GitHub Actions runners.",
      "Dockerfiles and CI workflows without DO_NOT_TRACK=1 leak build topology, CPU count, and repo-derived machine IDs to third-party analytics endpoints.",
      "Shell startups (.zshrc/.bashrc) often combine telemetry beacons with verbose TERM_PROGRAM exports, amplifying cross-session developer tracking.",
    ],
    rows: [
      ["Telemetry Opt-Out Audit", "Checks DO_NOT_TRACK=1 & 6 framework flags (TRM-08)", "Detects beacons only after outbound DNS/HTTPS traffic"],
      ["Generated Remediation", "Outputs ready-to-paste .env & Dockerfile ENV block", "Produces network firewall rules rather than config fixes"],
      ["Runtime Overhead", "0ms runtime proxy overhead; <5ms static check", "Inline TLS proxy latency and cert management"],
      ["Pricing", "$0/mo CLI / $19 MIT Kit / $0.002 Base USDC", "$30+/seat/mo enterprise network security"],
    ],
    faqs: [
      {
        q: "Does DO_NOT_TRACK=1 stop all CLI telemetry?",
        a: "Many modern CLIs honor the Console Do Not Track standard (DO_NOT_TRACK=1), while others still require tool-specific vars like NEXT_TELEMETRY_DISABLED=1 and HOMEBREW_NO_ANALYTICS=1.",
      },
      {
        q: "Why does CLI telemetry matter in CI/CD?",
        a: "Unchecked telemetry slows down ephemeral builds, leaks repository/environment metadata to third parties, and fails strict air-gapped or GDPR data-minimization audits.",
      },
      {
        q: "Which environment variables does TermGuard recommend?",
        a: "DO_NOT_TRACK=1, NEXT_TELEMETRY_DISABLED=1, HOMEBREW_NO_ANALYTICS=1, DOTNET_CLI_TELEMETRY_OPTOUT=1, ASTRO_TELEMETRY_DISABLED=1, and GATSBY_TELEMETRY_DISABLED=1.",
      },
      {
        q: "Can TermGuard scan a whole repository locally?",
        a: "Yes: run npx -y github:gewenbo01-debug/termguard-x402 --scan-dir . to inspect Dockerfiles, shell profiles, ssh configs, and CI workflows offline.",
      },
      {
        q: "Is there any SaaS lock-in?",
        a: "None. Every rule, sanitizer, and config template works 100% locally via MIT CLI or optional pay-per-call x402 API.",
      },
    ],
  },
];
