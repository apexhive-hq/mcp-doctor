# `apexhive-mcp-doctor` CLI (`mcp-doctor`)

> Static CLI linter for Model Context Protocol (`MCP`) tool catalogs (`Node.js >= 20`): checks for prompt-injection patterns, leaked credentials (redacted in reports), missing descriptions or untyped schemas, bloated context-tax schemas, CI policy thresholds, and SARIF 2.1.0 output.

---

## Quickstart (`Node.js >= 20.0.0`)

### Instant Run via npm (`npx`)

```bash
npx -y apexhive-mcp-doctor --version
npx -y apexhive-mcp-doctor status
npx -y apexhive-mcp-doctor audit --tools-file ./tools.json
npx -y apexhive-mcp-doctor audit --config ./mcp-servers.json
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

# Enforce CI threshold & emit SARIF 2.1.0
node dist/src/cli.js audit --tools-file mcp-tools.example.json --policy mcp-doctor.policy.example.json --sarif --ci
node dist/src/cli.js audit --tools-file mcp-tools.example.json --ci --min-score 80            # exits 0 (Grade A)
node dist/src/cli.js audit --tools-file mcp-tools.vulnerable.example.json --ci --min-score 80 # exits 1 (Grade F)
```

---

License: MIT · Support: `apexhive.hq@proton.me`.
