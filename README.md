# TermGuard x402 · Terminal Fingerprinting, OSC 52 Hijack & SSH SendEnv Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-termguard-x402-cdb771c2/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-termguard-x402-cdb771c2)

Deterministic sub-5ms 10-rule firewall against terminal emulator fingerprinting (`DA1/DA2`, `XTVERSION`, `XTGETTCAP`, `OSC 10/11`), OSC 52 clipboard exfiltration, OSC 8 hyperlink spoofing, SSH `SendEnv`/`ForwardAgent` leaks, tmux `allow-passthrough`, and CLI telemetry beacons — with deterministic ANSI/OSC sanitization and hardened SSH/tmux synthesis.

## Links
- **Live App:** [termguard.psyverse.fun](https://termguard.psyverse.fun)
- **Streamable HTTP MCP:** `https://termguard.psyverse.fun/mcp`
- **Glama Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/termguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/termguard-x402)
- **x402 Catalog:** [/.well-known/x402.json](https://termguard.psyverse.fun/.well-known/x402.json)
- **OpenAPI:** [/openapi.json](https://termguard.psyverse.fun/openapi.json)
- **Sovereign AI Hub:** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Local CLI & stdio MCP (Zero External Deps)
```bash
npx -y github:gewenbo01-debug/termguard-x402 --audit --sample
npx -y github:gewenbo01-debug/termguard-x402 --sanitize --sample
npx -y github:gewenbo01-debug/termguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/termguard-x402 --tco --seats 15 --seat-cost 19
npx -y github:gewenbo01-debug/termguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC `eip155:8453`)
- `POST /api/term/audit` (`$0.002` Base USDC) — 10-rule terminal fingerprint, OSC 52/8 & SSH `SendEnv` audit
- `POST /api/term/sanitize` (`$0.003` Base USDC) — Deterministic ANSI/OSC escape sanitizer + hardened SSH/tmux/CLI config generator
- `POST /api/term/tco` (`$0.002` Base USDC) — Annual Teleport / Tailscale SSH / Warp Enterprise ($15–$49/seat/mo) vs TermGuard TCO savings
- `GET /api/term/fixtures` (`$0.002` Base USDC) — Calibrated terminal fingerprinting, OSC 52 & SSH leak fixtures
