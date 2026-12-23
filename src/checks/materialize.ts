import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ImageArchive } from "../archive.js";

export interface Materialized {
  dir: string;
  written: number;
  skipped: number;
  skippedReasons: string[];
  bytes: number;
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 128 * 1024 * 1024;
const MAX_FILES = 20_000;

/**
 * Write the archive's final filesystem view into a throwaway directory so a scanner can
 * read it as files. Paths are re-validated here (never trusted from the archive), only
 * regular files are written, and nothing is executed or followed through a symlink.
 */
export function materializeFilesystem(archive: ImageArchive): Materialized {
  const dir = mkdtempSync(join(tmpdir(), "rbx-scan-"));
  mkdirSync(dir, { recursive: true });
  let written = 0;
  let skipped = 0;
  let bytes = 0;
  const skippedReasons: string[] = [];

  for (const node of archive.files.values()) {
    if (written >= MAX_FILES) {
      skipped++;
      skippedReasons.push("file count cap reached");
      break;
    }
    if (!node.content) {
      skipped++;
      skippedReasons.push(`content not retained (${node.path})`);
      continue;
    }
    if (node.content.length > MAX_FILE_BYTES) {
      skipped++;
      skippedReasons.push(`larger than ${MAX_FILE_BYTES} bytes (${node.path})`);
      continue;
    }
    if (bytes + node.content.length > MAX_TOTAL_BYTES) {
      skipped++;
      skippedReasons.push("total byte cap reached");
      break;
    }
    const rel = node.path.replace(/^\/+/, "");
    if (rel.includes("..") || rel.startsWith("/") || rel === "") {
      skipped++;
      skippedReasons.push(`unsafe path (${node.path})`);
      continue;
    }
    const target = join(dir, rel);
    if (!target.startsWith(dir + "/")) {
      skipped++;
      skippedReasons.push(`path escapes the scan directory (${node.path})`);
      continue;
    }
    try {
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, node.content, { mode: 0o600 });
      written++;
      bytes += node.content.length;
    } catch {
      skipped++;
      skippedReasons.push(`could not write (${node.path})`);
    }
  }
  return { dir, written, skipped, skippedReasons, bytes };
}

export function cleanupMaterialized(m: Materialized): void {
  try {
    if (existsSync(m.dir)) rmSync(m.dir, { recursive: true, force: true });
  } catch {
    // best effort: the directory is in the OS temp area either way
  }
}

export function readIfExists(path: string): string | null {
  return existsSync(path) ? readFileSync(path, "utf8") : null;
}
