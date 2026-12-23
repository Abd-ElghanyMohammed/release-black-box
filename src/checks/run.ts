import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";

export interface ToolRun {
  command: string[];
  code: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  error?: string;
}

export interface ToolInfo {
  name: string;
  path: string | null;
  version: string | null;
}

/** Locate a binary on PATH plus any extra tool directories, without executing it. */
export function which(bin: string, extraDirs: string[] = []): string | null {
  if (isAbsolute(bin)) return existsSync(bin) ? bin : null;
  const dirs = [...extraDirs, ...(process.env.PATH ?? "").split(delimiter)].filter(Boolean);
  for (const dir of dirs) {
    const candidate = join(dir, bin);
    try {
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    } catch {
      // unreadable directory entry: keep looking
    }
  }
  return null;
}

export function runTool(
  bin: string,
  args: string[],
  opts: { cwd?: string; timeoutMs?: number; maxBuffer?: number; env?: Record<string, string> } = {},
): ToolRun {
  const started = Date.now();
  const result = spawnSync(bin, args, {
    cwd: opts.cwd,
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 180_000,
    maxBuffer: opts.maxBuffer ?? 256 * 1024 * 1024,
    env: { ...process.env, ...(opts.env ?? {}) },
    windowsHide: true,
  });
  const timedOut = result.error !== undefined && (result.error as NodeJS.ErrnoException).code === "ETIMEDOUT";
  return {
    command: [bin, ...args],
    code: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    durationMs: Date.now() - started,
    timedOut,
    error: result.error ? `${(result.error as NodeJS.ErrnoException).code ?? "error"}: ${result.error.message}` : undefined,
  };
}

const VERSION_RE = /(?:version:?\s*|v)(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.]+)?)/i;

/** Read a tool's version by running it once. Returns null when it cannot be established. */
export function toolVersion(bin: string, args: string[] = ["--version"], extraDirs: string[] = []): ToolInfo {
  const path = which(bin, extraDirs);
  if (!path) return { name: bin, path: null, version: null };
  // Some tools answer a different flag, or print a version only in their help banner.
  const attempts = [args, ["-V"], ["version"], ["--version"]];
  for (const attempt of attempts) {
    const run = runTool(path, attempt, { timeoutMs: 30_000, maxBuffer: 4 * 1024 * 1024 });
    const text = `${run.stdout}\n${run.stderr}`;
    if (run.code !== 0 && !VERSION_RE.test(text) && !/\b\d+\.\d+/.test(text)) continue;
    const m = VERSION_RE.exec(text) ?? /\b(\d+\.\d+(?:\.\d+)?)\b/.exec(text);
    if (m?.[1]) return { name: bin, path, version: m[1] };
  }
  return { name: bin, path, version: null };
}

export function tail(text: string, lines = 6): string {
  const parts = text.trim().split("\n");
  return parts.slice(Math.max(0, parts.length - lines)).join("\n");
}
