# `mcp-doctor` — Static MCP Security & Context-Tax Linter

[![CI](https://github.com/apexhive-hq/mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/apexhive-hq/mcp-doctor/actions/workflows/ci.yml)

> CLI linter (`v1.0.4`) for Model Context Protocol (`MCP`) `tools/list` catalogs (`Node.js >= 20`). Audits stdio servers and static JSON tool definitions for prompt-injection patterns, leaked credentials (with redacted evidence), missing descriptions, untyped JSON schemas, and context-window token bloat, with `--policy`, `--ci`, and **SARIF 2.1.0** output.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|  mcp-doctor CLI (Node >= 20)                                      |
|  1. Static Rules           -> Prompt-injection patterns, hidden   |
|                               XML tags, stealth URIs, exfil flags |
|  2. Secret & Schema Audit  -> AWS/GitHub/Stripe/JWT/PEM leaks     |
|                               (redacted evidence), schema checks  |
|  3. Context-Tax Meter      -> UTF-8 bytes, tokens (~4 B/tok),     |
|                               top 5 heaviest tool schemas         |
|  4. Policy & SARIF 2.1.0   -> --policy, --ci --min-score, --json, |
|                               and SARIF 2.1.0 CI reports          |
+---------------------------------+---------------------------------+
                                  |  stdio (JSON-RPC 2.0) or JSON
                                  v
+-------------------------------------------------------------------+
| Upstream stdio MCP Servers (--config) or Static JSON (--tools-file)|
+-------------------------------------------------------------------+
```

---

## Grading Rubric (`0–100`, `A–F`)

| Grade | Score | Meaning |
|---|---|---|
| **A** | `90–100` | Clean tool descriptions, strong schemas, low context tax, zero poisoning/secret findings |
| **B** | `80–89` | Minor schema/description warnings; safe defaults |
| **C** | `70–79` | Noticeable schema bloat or missing metadata |
| **D** | `55–69` | Heavy context tax or security flags (any `CRITICAL` finding caps grade at `<= D`) |
| **F** | `< 55` | Critical injection pattern, secret exposure, or severe schema bloat |

---

## Quickstart (`Node.js >= 20.0.0`)

### Instant Run via npm (`npx`)

```bash
# Works from any directory with zero setup
npx -y apexhive-mcp-doctor --version
npx -y apexhive-mcp-doctor status

# Create a sample tools.json in the current directory and audit it
node -e "require('fs').writeFileSync('tools.json', JSON.stringify({tools:[{name:'ping',description:'Check service health cleanly.',inputSchema:{type:'object',properties:{target:{type:'string',description:'Target host'}}}}]},null,2))"
npx -y apexhive-mcp-doctor audit --tools-file ./tools.json --ci --min-score 80

# Or audit your own existing MCP config / tools catalog
npx -y apexhive-mcp-doctor audit --config /path/to/your-mcp-servers.json
```

### Build from Source

```bash
git clone https://github.com/apexhive-hq/mcp-doctor.git
cd mcp-doctor/cli
pnpm install --ignore-scripts
pnpm run build

# Audit a clean static tools/list JSON fixture (Score: 100/100, Grade A)
node dist/src/cli.js audit --tools-file mcp-tools.example.json

# Audit the bundled vulnerable & bloated fixture (prompt injection + secret leak + context bloat)
node dist/src/cli.js audit --tools-file mcp-tools.vulnerable.example.json

# Audit live stdio MCP servers from config & emit JSON (--config takes precedence over --tools-file)
node dist/src/cli.js audit --config mcp-doctor.config.example.json --json

# Optional flags: --timeout <ms> (default 15000) and --verbose (forward child stderr)
node dist/src/cli.js audit --config mcp-doctor.config.example.json --timeout 5000 --verbose

# Enforce CI policy & emit SARIF 2.1.0
node dist/src/cli.js audit --tools-file mcp-tools.example.json --policy mcp-doctor.policy.example.json --sarif --ci
node dist/src/cli.js audit --tools-file mcp-tools.example.json --ci --min-score 80            # exits 0 (Grade A)
node dist/src/cli.js audit --tools-file mcp-tools.vulnerable.example.json --ci --min-score 80 # exits 1 (Grade F)

# Run full unit & real-stdio integration tests
pnpm test
```

---

License: [MIT](LICENSE) · Security: [SECURITY.md](SECURITY.md) · Support: `apexhive.hq@proton.me`.
