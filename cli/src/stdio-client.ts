import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { dirname, isAbsolute, resolve } from 'node:path';
import { readJsonFile } from './fs-utils.js';
import type { McpToolInput } from './types.js';
import { MCP_DOCTOR_VERSION } from './version.js';

export const DEFAULT_SAFE_ENV_KEYS = [
  'PATH',
  'HOME',
  'USERPROFILE',
  'SYSTEMROOT',
  'COMSPEC',
  'TMP',
  'TEMP',
  'NODE_ENV'
] as const;

export const DEFAULT_STDIO_TIMEOUT_MS = 15_000;

export interface StdioServerSpec {
  name: string;
  command: string;
  args: string[];
  env?: Record<string, string>;
  envAllowlist?: string[];
  cwd?: string;
}

export interface StdioIntrospectionError {
  server: string;
  message: string;
}

export interface IntrospectStdioOptions {
  timeoutMs?: number;
  envAllowlist?: string[];
  verbose?: boolean;
  continueOnError?: boolean;
  onError?: (failure: StdioIntrospectionError) => void;
}

export function buildSafeSubprocessEnv(
  specEnv?: Record<string, string>,
  allowlist: readonly string[] = DEFAULT_SAFE_ENV_KEYS,
  sourceEnv: NodeJS.ProcessEnv = process.env
): Record<string, string> {
  const safeEnv: Record<string, string> = {};
  const canonicalByUpper = new Map<string, string>();
  for (const key of allowlist) {
    canonicalByUpper.set(key.toUpperCase(), key);
  }

  for (const [key, val] of Object.entries(sourceEnv)) {
    if (val === undefined || val.startsWith('()')) continue;
    if (process.platform === 'win32') {
      const canonical = canonicalByUpper.get(key.toUpperCase());
      if (canonical) {
        safeEnv[canonical] = val;
      }
    } else if (allowlist.includes(key)) {
      safeEnv[key] = val;
    }
  }

  if (specEnv) {
    for (const [key, val] of Object.entries(specEnv)) {
      if (val !== undefined) {
        safeEnv[key] = val;
      }
    }
  }

  return safeEnv;
}

export function loadServerSpecsFromConfig(configPath: string): StdioServerSpec[] {
  const absPath = isAbsolute(configPath) ? configPath : resolve(process.cwd(), configPath);
  const configDir = dirname(absPath);
  const { parsed: raw } = readJsonFile(configPath, 'Config file');
  const parsed = raw as {
    servers?: StdioServerSpec[];
    mcpServers?: Record<
      string,
      { command: string; args?: string[]; env?: Record<string, string>; envAllowlist?: string[]; cwd?: string }
    >;
  };

  if (parsed && Array.isArray(parsed.servers)) {
    return parsed.servers.map((s) => ({
      ...s,
      cwd: s.cwd ? (isAbsolute(s.cwd) ? s.cwd : resolve(configDir, s.cwd)) : configDir
    }));
  }

  if (parsed && parsed.mcpServers && typeof parsed.mcpServers === 'object') {
    return Object.entries(parsed.mcpServers).map(([name, cfg]) => ({
      name,
      command: cfg.command,
      args: cfg.args ?? [],
      env: cfg.env,
      envAllowlist: cfg.envAllowlist,
      cwd: cfg.cwd ? (isAbsolute(cfg.cwd) ? cfg.cwd : resolve(configDir, cfg.cwd)) : configDir
    }));
  }

  throw new Error('Config JSON must define either "servers" array or "mcpServers" object.');
}

async function closeClientBounded(
  client: Client,
  transport: StdioClientTransport,
  timedOut: boolean
): Promise<void> {
  const pid = transport.pid;
  if (timedOut && pid) {
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      // Ignore if process already exited
    }
  }

  const closePromise = client.close().catch(() => {});
  const maxWaitMs = timedOut ? 300 : 2500;
  await Promise.race([
    closePromise,
    new Promise<void>((resolve) => {
      const t = setTimeout(resolve, maxWaitMs);
      t.unref?.();
    })
  ]);

  if (timedOut && pid && transport.pid === pid) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Ignore if process already exited
    }
  }
}

export async function introspectStdioServersWithErrors(
  specs: StdioServerSpec[],
  options?: IntrospectStdioOptions
): Promise<{ tools: McpToolInput[]; errors: StdioIntrospectionError[] }> {
  const allTools: McpToolInput[] = [];
  const errors: StdioIntrospectionError[] = [];
  const timeoutMs = options?.timeoutMs ?? DEFAULT_STDIO_TIMEOUT_MS;

  for (const spec of specs) {
    const mergedAllowlist = [
      ...DEFAULT_SAFE_ENV_KEYS,
      ...(options?.envAllowlist ?? []),
      ...(spec.envAllowlist ?? [])
    ];
    const client = new Client(
      { name: 'mcp-doctor-inspector', version: MCP_DOCTOR_VERSION },
      { capabilities: {} }
    );
    const transport = new StdioClientTransport({
      command: spec.command,
      args: spec.args,
      env: buildSafeSubprocessEnv(spec.env, mergedAllowlist),
      cwd: spec.cwd,
      stderr: options?.verbose ? 'inherit' : 'ignore'
    });

    let timer: NodeJS.Timeout | undefined;
    let timedOut = false;
    const runPromise = (async () => {
      await client.connect(transport);
      return await client.listTools();
    })();
    runPromise.catch(() => {});

    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        reject(new Error(`Timed out after ${timeoutMs}ms initializing stdio MCP server "${spec.name}".`));
      }, timeoutMs);
      timer.unref?.();
    });

    try {
      const res = await Promise.race([runPromise, timeoutPromise]);
      for (const tool of res.tools ?? []) {
        allTools.push({
          server: spec.name,
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema as Record<string, unknown> | undefined
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const failure = { server: spec.name, message };
      errors.push(failure);
      options?.onError?.(failure);
    } finally {
      if (timer) clearTimeout(timer);
      await closeClientBounded(client, transport, timedOut);
    }
  }
  return { tools: allTools, errors };
}

export async function introspectStdioServers(
  specs: StdioServerSpec[],
  options?: IntrospectStdioOptions
): Promise<McpToolInput[]> {
  const { tools, errors } = await introspectStdioServersWithErrors(specs, options);
  if (errors.length > 0 && !options?.continueOnError && !options?.onError) {
    throw new Error(errors[0].message);
  }
  return tools;
}
