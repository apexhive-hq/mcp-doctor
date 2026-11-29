# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately by emailing **`apexhive.hq@proton.me`** with:

- A clear description of the vulnerability and potential impact
- Minimal reproduction steps (sample tool catalog JSON, policy file, or CLI flags)
- Affected version (`mcp-doctor --version`) and Node.js version

Please do **not** open public GitHub issues for undisclosed vulnerabilities. We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Security Design Notes

- **Secret Redaction**: Detected credentials in tool metadata are masked (`[REDACTED]` / `xxxx***REDACTED***`) in JSON, SARIF, and CLI reports so CI logs do not suffer secondary credential leakage.
- **Stdio Subprocess Isolation**: When `--config` spawns stdio MCP servers for `tools/list` introspection, host environment secrets (such as `GITHUB_TOKEN` and `NPM_TOKEN`) are not forwarded by default; only a minimal OS allowlist plus explicit `spec.env` / `envAllowlist` keys are passed.
- **Bounded Traversal**: `collectStrings` enforces depth and string-count bounds with circular-reference guards and fails closed (`MCP_SCAN_TRUNCATED`).
