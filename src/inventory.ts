import type { FileNode } from "./archive.js";

export interface PackageRecord {
  ecosystem: "npm" | "dpkg";
  name: string;
  version: string;
  declaringFile: string;
  declaringLayer: number;
}

export interface InventoryResult {
  packages: PackageRecord[];
  sources: { file: string; layer: number; format: string; count: number }[];
  notes: string[];
}

function readText(files: Map<string, FileNode>, path: string): { text: string; node: FileNode } | undefined {
  const node = files.get(path);
  if (!node?.content) return undefined;
  return { text: node.content.toString("utf8"), node };
}

function npmNameFromKey(key: string): string | undefined {
  const idx = key.lastIndexOf("node_modules/");
  if (idx === -1) return undefined;
  const name = key.slice(idx + "node_modules/".length);
  return name || undefined;
}

function parseNpmLock(path: string, text: string, layer: number, out: PackageRecord[], notes: string[]): number {
  let doc: any;
  try {
    doc = JSON.parse(text);
  } catch {
    notes.push(`${path}: not valid JSON, npm inventory skipped`);
    return 0;
  }
  let count = 0;
  if (doc.packages && typeof doc.packages === "object") {
    for (const [key, value] of Object.entries<any>(doc.packages)) {
      if (!key) continue;
      const name = value?.name ?? npmNameFromKey(key);
      const version = value?.version;
      if (!name || !version) continue;
      out.push({ ecosystem: "npm", name, version: String(version), declaringFile: path, declaringLayer: layer });
      count++;
    }
    return count;
  }
  const walk = (deps: Record<string, any>, depth: number): void => {
    if (depth > 6) return;
    for (const [name, value] of Object.entries<any>(deps ?? {})) {
      if (value?.version) {
        out.push({ ecosystem: "npm", name, version: String(value.version), declaringFile: path, declaringLayer: layer });
        count++;
      }
      if (value?.dependencies) walk(value.dependencies, depth + 1);
    }
  };
  walk(doc.dependencies, 0);
  return count;
}

function parseDpkgStatus(path: string, text: string, layer: number, out: PackageRecord[]): number {
  let count = 0;
  for (const stanza of text.split(/\n\s*\n/)) {
    const fields = new Map<string, string>();
    for (const line of stanza.split("\n")) {
      const m = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
      if (m) fields.set(m[1], m[2]);
    }
    const name = fields.get("Package");
    const version = fields.get("Version");
    if (!name || !version) continue;
    const status = fields.get("Status") ?? "";
    if (status && !status.endsWith(" installed")) continue;
    out.push({ ecosystem: "dpkg", name, version, declaringFile: path, declaringLayer: layer });
    count++;
  }
  return count;
}

/** Build a package inventory from the archive's final filesystem view (no execution). */
export function buildInventory(files: Map<string, FileNode>): InventoryResult {
  const packages: PackageRecord[] = [];
  const sources: InventoryResult["sources"] = [];
  const notes: string[] = [];

  for (const candidate of ["/app/package-lock.json", "/package-lock.json", "/usr/src/app/package-lock.json"]) {
    const found = readText(files, candidate);
    if (!found) continue;
    const count = parseNpmLock(candidate, found.text, found.node.layer, packages, notes);
    if (count > 0) sources.push({ file: candidate, layer: found.node.layer, format: "npm lockfile", count });
    break;
  }
  if (!sources.some((s) => s.format === "npm lockfile")) {
    for (const candidate of ["/app/package.json", "/package.json"]) {
      const found = readText(files, candidate);
      if (!found) continue;
      let doc: any;
      try {
        doc = JSON.parse(found.text);
      } catch {
        continue;
      }
      let count = 0;
      for (const [name, version] of Object.entries<string>(doc.dependencies ?? {})) {
        packages.push({ ecosystem: "npm", name, version: String(version), declaringFile: candidate, declaringLayer: found.node.layer });
        count++;
      }
      if (count > 0) sources.push({ file: candidate, layer: found.node.layer, format: "npm package.json (declared ranges, lockfile absent)", count });
      break;
    }
  }

  const dpkg = readText(files, "/var/lib/dpkg/status");
  if (dpkg) {
    const count = parseDpkgStatus("/var/lib/dpkg/status", dpkg.text, dpkg.node.layer, packages);
    if (count > 0) sources.push({ file: "/var/lib/dpkg/status", layer: dpkg.node.layer, format: "dpkg status", count });
  }

  if (packages.length === 0) notes.push("no package inventory source found in the image filesystem");

  const seen = new Set<string>();
  const deduped = packages.filter((p) => {
    const key = `${p.ecosystem}|${p.name}|${p.version}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  deduped.sort((a, b) => (a.ecosystem + a.name).localeCompare(b.ecosystem + b.name) || a.version.localeCompare(b.version));
  return { packages: deduped, sources, notes };
}

/** Paths inside the image that belong to a package, used as layer evidence. */
export function packageFiles(files: Map<string, FileNode>, pkg: PackageRecord, limit = 6): { path: string; layer: number }[] {
  const out: { path: string; layer: number }[] = [];
  const prefix = `/app/node_modules/${pkg.name}/`;
  const altPrefix = `/node_modules/${pkg.name}/`;
  for (const [path, node] of files) {
    if ((path.startsWith(prefix) || path.startsWith(altPrefix)) && node.layer === pkg.declaringLayer) {
      out.push({ path, layer: node.layer });
      if (out.length >= limit) break;
    }
  }
  return out;
}
