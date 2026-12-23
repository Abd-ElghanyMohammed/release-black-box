import type { ImageArchive } from "./archive.js";
import { buildInventory, packageFiles, type PackageRecord } from "./inventory.js";

export interface ConfigFacts {
  defaultUser: string;
  userIsRoot: boolean;
  userKind: "implicit-root" | "root-name" | "root-uid" | "non-root";
  env: Record<string, string>;
  entrypoint: string[];
  cmd: string[];
  workingDir: string;
  sourceRevision: string | null;
  labels: Record<string, string>;
  created: string | null;
}

export interface FileFacts {
  path: string;
  layer: number;
  size: number;
  sha256: string;
  kind: "file" | "symlink" | "other";
}

export interface PackageFacts extends PackageRecord {
  files: { path: string; layer: number }[];
}

export interface ReleaseRecord {
  imageId: string;
  service: string;
  fixtureId: string;
  archiveName: string;
  archiveSha256: string;
  inspectedAt: string;
  format: string;
  repoRef: string | null;
  layerCount: number;
  layerDigests: string[];
  layerCreatedBy: string[];
  config: ConfigFacts;
  inventory: {
    packages: PackageFacts[];
    sources: { file: string; layer: number; format: string; count: number }[];
    notes: string[];
  };
  files: FileFacts[];
  baselineImageId: string | null;
}

function asArray(v: string[] | string | undefined): string[] {
  if (!v) return [];
  return Array.isArray(v) ? v : [v];
}

export function configFacts(archive: ImageArchive): ConfigFacts {
  const c = archive.config.config ?? {};
  const rawUser = (c.User ?? "").trim();
  const namePart = rawUser.split(":")[0] ?? "";
  let userKind: ConfigFacts["userKind"] = "non-root";
  if (rawUser === "") userKind = "implicit-root";
  else if (namePart === "root") userKind = "root-name";
  else if (namePart === "0") userKind = "root-uid";
  const env: Record<string, string> = {};
  for (const pair of c.Env ?? []) {
    const idx = pair.indexOf("=");
    if (idx > 0) env[pair.slice(0, idx)] = pair.slice(idx + 1);
  }
  const labels = c.Labels ?? {};
  return {
    defaultUser: rawUser,
    userIsRoot: userKind !== "non-root",
    userKind,
    env,
    entrypoint: asArray(c.Entrypoint),
    cmd: asArray(c.Cmd),
    workingDir: c.WorkingDir ?? "",
    sourceRevision:
      labels["org.opencontainers.image.revision"] ?? labels["com.codewealth.source-revision"] ?? labels["org.opencontainers.image.version"] ?? null,
    labels,
    created: archive.config.created ?? null,
  };
}

export function makeRecord(
  archive: ImageArchive,
  opts: { service: string; fixtureId: string; archiveName: string; archiveSha256: string; baselineImageId?: string | null; inspectedAt?: string },
): ReleaseRecord {
  const inv = buildInventory(archive.files);
  const packages: PackageFacts[] = inv.packages.map((p) => ({ ...p, files: packageFiles(archive.files, p) }));
  const files: FileFacts[] = [...archive.files.values()]
    .map((f) => ({ path: f.path, layer: f.layer, size: f.size, sha256: f.sha256, kind: f.kind }))
    .sort((a, b) => a.path.localeCompare(b.path));
  return {
    imageId: archive.imageId,
    service: opts.service,
    fixtureId: opts.fixtureId,
    archiveName: opts.archiveName,
    archiveSha256: opts.archiveSha256,
    inspectedAt: opts.inspectedAt ?? new Date().toISOString(),
    format: archive.format,
    repoRef: archive.repoRef,
    layerCount: archive.layerCount,
    layerDigests: archive.layerDigests,
    layerCreatedBy: archive.layerCreatedBy,
    config: configFacts(archive),
    inventory: { packages, sources: inv.sources, notes: inv.notes },
    files,
    baselineImageId: opts.baselineImageId ?? null,
  };
}

export function shortId(imageId: string): string {
  return imageId.replace(/^sha256:/, "").slice(0, 12);
}
