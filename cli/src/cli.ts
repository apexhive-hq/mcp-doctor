#!/usr/bin/env node
import { basename, isAbsolute, relative, resolve } from 'node:path';
import { auditMcpTools, parseTeamPolicy, toSarifReport } from './auditor.js';
import { readJsonFile } from './fs-utils.js';
import {
  DEFAULT_STDIO_TIMEOUT_MS,
  introspectStdioServersWithErrors,
  loadServerSpecsFromConfig
} from './stdio-client.js';
import type { AuditReport, McpToolInput, TeamPolicyConfig } from './types.js';
import { MCP_DOCTOR_VERSION } from './version.js';

interface ParsedAuditFlags {
  configPath?: string;
  toolsFile?: string;
  policyPath?: string;
  minScoreRaw?: string;
  timeoutRaw?: string;
  isJson: boolean;
  isSarif: boolean;
  isCi: boolean;
  isVerbose: boolean;
}

const VALUE_FLAGS = new Set(['--config', '--tools-file', '--policy', '--min-score', '--timeout']);

function parseAuditFlags(args: string[]): ParsedAuditFlags {
  const parsed: ParsedAuditFlags = {
    isJson: false,
    isSarif: false,
    isCi: false,
    isVerbose: false
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const eqIdx = arg.indexOf('=');
    const flag = eqIdx > 0 ? arg.slice(0, eqIdx) : arg;
    const inlineVal = eqIdx > 0 ? arg.slice(eqIdx + 1) : undefined;

    if (VALUE_FLAGS.has(flag)) {
      let val = inlineVal;
      if (val === undefined) {
        val = args[++i];
      }
      if (val === undefined || val === '' || (inlineVal === undefined && val.startsWith('--'))) {
        throw new Error(`${flag} requires a value.`);
      }
      if (flag === '--config') parsed.configPath = val;
      else if (flag === '--tools-file') parsed.toolsFile = val;
      else if (flag === '--policy') parsed.policyPath = val;
      else if (flag === '--min-score') parsed.minScoreRaw = val;
      else if (flag === '--timeout') parsed.timeoutRaw = val;
      continue;
    }

    if (arg === '--json') parsed.isJson = true;
    else if (arg === '--sarif') parsed.isSarif = true;
    else if (arg === '--ci') parsed.isCi = true;
    else if (arg === '--verbose') parsed.isVerbose = true;
    else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return parsed;
}

function toSafeSarifSourceUri(filePath: string): string {
  const rel = relative(process.cwd(), resolve(filePath)).replace(/\\/g, '/');
  if (!rel || isAbsolute(rel) || rel.startsWith('..')) {
    return basename(filePath);
  }
  return rel;
}

function loadToolsFile(filePath: string): { tools: McpToolInput[]; rawText: string } {
  const { rawText, parsed: raw } = readJsonFile(filePath, 'Tools file');
  const parsed = raw as
    | McpToolInput[]
    | { tools?: McpToolInput[]; result?: { tools?: McpToolInput[] } };
  if (Array.isArray(parsed)) return { tools: parsed, rawText };
  if (parsed && Array.isArray(parsed.tools)) return { tools: parsed.tools, rawText };
  if (parsed && parsed.result && Array.isArray(parsed.result.tools)) {
    return { tools: parsed.result.tools, rawText };
  }
  throw new Error('Tools JSON must be an array or { tools: [...] } object.');
}

function formatHumanReport(report: AuditReport): string {
  const lines = [
    `=== mcp-doctor Static MCP Audit (MIT Open Source) ===`,
    `Score:       ${report.score}/100 (Grade ${report.grade})`,
    `Servers:     ${report.totalServers} | Tools: ${report.totalTools}`,
    `Context Tax: ${report.rawBytes.toLocaleString('en-US')} bytes (~${report.estimatedTokens.toLocaleString('en-US')} tokens)`,
    `Findings:    CRITICAL=${report.severityCounts.CRITICAL} HIGH=${report.severityCounts.HIGH} MEDIUM=${report.severityCounts.MEDIUM} LOW=${report.severityCounts.LOW}`
  ];
  if (report.findings.length > 0) {
    lines.push('', 'Alerts:');
    for (const f of report.findings.slice(0, 15)) {
      lines.push(`- [${f.severity}] (${f.server}:${f.tool}) ${f.ruleId}: ${f.message}`);
    }
    if (report.findings.length > 15) {
      lines.push(`- ... and ${report.findings.length - 15} more findings (use --json for the full list)`);
    }
  }
  return lines.join('\n');
}

function printHelp(): void {
  console.log(`mcp-doctor v${MCP_DOCTOR_VERSION} — Free MIT MCP Security, Secret-Leak & Context-Tax Linter

Usage:
  mcp-doctor audit (--config <mcp-servers.json> | --tools-file <tools.json>) [options]
  mcp-doctor status
  mcp-doctor --version
  mcp-doctor --help

Options:
  --config <file.json>     Introspect live stdio MCP servers (takes precedence over --tools-file)
  --tools-file <file.json> Audit a static tools/list JSON file
  --policy <policy.json>   Apply TeamPolicyConfig thresholds & deny globs
  --sarif                  Emit SARIF 2.1.0 JSON report (takes precedence over --json)
  --json                   Emit AuditReport JSON
  --ci                     Exit non-zero if policy fails, score < min-score, or CRITICAL findings exist
  --min-score <0-100>      Minimum passing score for --ci (default: 70)
  --timeout <ms>           Stdio server initialization timeout in ms (default: ${DEFAULT_STDIO_TIMEOUT_MS})
  --verbose                Forward stdio child process stderr output to stderr
  --version, -v            Print CLI version
`);
}

async function main() {
  const [, , cmd = 'help', ...args] = process.argv;

  if (cmd === 'help' || cmd === '--help' || cmd === '-h' || args.includes('--help') || args.includes('-h')) {
    printHelp();
    return;
  }

  if (cmd === '--version' || cmd === '-v' || cmd === '-V' || args.includes('--version') || args.includes('-v')) {
    console.log(MCP_DOCTOR_VERSION);
    return;
  }

  if (cmd === 'status') {
    if (args.length > 0) {
      console.error(`Unknown option: ${args[0]}`);
      process.exit(1);
    }
    console.log(
      JSON.stringify(
        {
          mode: 'open-source-mit',
          license: 'MIT',
          version: MCP_DOCTOR_VERSION,
          features: ['audit', 'sarif', 'policy', 'ci-gate']
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd !== 'audit') {
    console.error('Usage: mcp-doctor <audit|status|--version|--help> [options]');
    process.exit(1);
  }

  const { configPath, toolsFile, policyPath, minScoreRaw, timeoutRaw, isJson, isSarif, isCi, isVerbose } =
    parseAuditFlags(args);

  let minScoreProvided = false;
  let minScore = 70;
  if (minScoreRaw !== undefined) {
    minScoreProvided = true;
    const parsedScore = Number(minScoreRaw.trim());
    if (minScoreRaw.trim() === '' || !Number.isFinite(parsedScore) || parsedScore < 0 || parsedScore > 100) {
      console.error('--min-score must be a finite number between 0 and 100.');
      process.exit(1);
    }
    minScore = parsedScore;
  }

  let timeoutMs = DEFAULT_STDIO_TIMEOUT_MS;
  if (timeoutRaw !== undefined) {
    const parsedTimeout = Number(timeoutRaw.trim());
    if (timeoutRaw.trim() === '' || !Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
      console.error('--timeout must be a positive finite number of milliseconds.');
      process.exit(1);
    }
    timeoutMs = Math.ceil(parsedTimeout);
  }

  if (!configPath && !toolsFile) {
    console.error('Provide either --config <mcp-servers.json> or --tools-file <tools.json>.');
    process.exit(1);
  }

  if (configPath && toolsFile) {
    console.error('Note: both --config and --tools-file provided; using --config and ignoring --tools-file.');
  }

  const policy: TeamPolicyConfig | undefined = policyPath
    ? parseTeamPolicy(readJsonFile(policyPath, 'Policy file').parsed)
    : undefined;

  const effectiveMinScore =
    policy?.minScore !== undefined
      ? minScoreProvided
        ? Math.max(policy.minScore, minScore)
        : policy.minScore
      : minScore;

  const effectivePolicy: TeamPolicyConfig | undefined =
    policy || minScoreProvided ? { ...(policy ?? {}), minScore: effectiveMinScore } : undefined;

  let tools: McpToolInput[];
  let introspectionErrors: Array<{ server: string; message: string }> = [];
  let sourceText: string | undefined;
  if (configPath) {
    const result = await introspectStdioServersWithErrors(loadServerSpecsFromConfig(configPath), {
      verbose: isVerbose,
      timeoutMs
    });
    tools = result.tools;
    introspectionErrors = result.errors;
  } else {
    const loaded = loadToolsFile(toolsFile!);
    tools = loaded.tools;
    sourceText = loaded.rawText;
  }

  const report = auditMcpTools(tools, {
    policy: effectivePolicy,
    introspectionErrors
  });
  const sourceUri = toSafeSarifSourceUri(configPath ?? toolsFile!);

  if (isSarif) {
    console.log(JSON.stringify(toSarifReport(report, { sourceUri, sourceText }), null, 2));
  } else if (isJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatHumanReport(report));
  }

  if (isCi) {
    if (!report.ok || report.score < effectiveMinScore || report.severityCounts.CRITICAL > 0) {
      process.exit(1);
    }
  } else if (!report.ok) {
    console.error('Audit did not pass (see report.ok / findings). Re-run with --ci to exit 1.');
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
