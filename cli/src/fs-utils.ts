import { readFileSync } from 'node:fs';

export function readJsonFile(
  filePath: string,
  kind: string
): { rawText: string; parsed: unknown } {
  let rawText: string;
  try {
    rawText = readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      throw new Error(`${kind} not found: ${filePath}`);
    }
    if (code === 'EISDIR') {
      throw new Error(`${filePath} is a directory, expected a JSON file`);
    }
    throw new Error(
      `Failed to read ${kind.toLowerCase()} "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  try {
    return { rawText, parsed: JSON.parse(rawText) as unknown };
  } catch (err) {
    throw new Error(
      `Invalid JSON in ${kind.toLowerCase()} "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
}
