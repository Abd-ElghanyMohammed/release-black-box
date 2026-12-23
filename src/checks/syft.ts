import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";

export interface SyftPackage {
  ecosystem: string;
  name: string;
  version: string;
  purl?: string;
  type?: string;
}

export interface SyftRun {
  check: CheckResult;
  packages: SyftPackage[];
  sbomPath: string | null;
  syftImageId: string | null;
}

interface CdxComponent {
  type?: string;
  name?: string;
  version?: string;
  purl?: string;
  "bom-ref"?: string;
}

function ecosystemFromPurl(purl: string | undefined): string {
  if (!purl) return "unknown";
  const m = /^pkg:([a-z]+)\//i.exec(purl);
  return m?.[1]?.toLowerCase() ?? "unknown";
}

export function runSyft(opts: {
  archivePath: string;
  archiveFormat: "docker-save" | "oci-layout";
  outDir: string;
  toolsDirs?: string[];
  timeoutMs?: number;
  builtinPackages?: { ecosystem: string; name: string; version: string }[];
}): SyftRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("syft", ["version"], opts.toolsDirs ?? []);
  const bin = which("syft", opts.toolsDirs ?? []);
  mkdirSync(opts.outDir, { recursive: true });
  const sbomPath = join(opts.outDir, "sbom.cyclonedx.json");

  const base: CheckResult = {
    id: "syft-sbom",
    name: "SBOM generated from the image archive (Syft)",
    category: "inventory",
    status: "blocked",
    summary: "",
    tool: { name: "syft", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [{ path: opts.archivePath }],
    outputs: [],
    notes: [
      "The SBOM lists what shipped in the image; it says nothing about whether a package is reachable or exploitable.",
      "Generated offline from archive bytes: the image is not pulled, built or run.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "syft is not installed in this environment, so no external SBOM was produced; the built-in inventory remains the only package source.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: "syft not found on PATH or in the configured tool directory" }],
      },
      packages: [],
      sbomPath: null,
      syftImageId: null,
    };
  }

  const source = opts.archiveFormat === "oci-layout" ? `oci-archive:${opts.archivePath}` : `docker-archive:${opts.archivePath}`;
  const run = runTool(bin, [source, "-o", `cyclonedx-json=${sbomPath}`, "-q"], { timeoutMs: opts.timeoutMs ?? 300_000 });

  if (run.code !== 0) {
    return {
      check: {
        ...base,
        status: run.timedOut ? "blocked" : "error",
        summary: `syft exited ${run.code ?? "without a status"}${run.timedOut ? " (timed out)" : ""}; no SBOM was produced.`,
        durationMs: Date.now() - t0,
        evidence: [
          { kind: "command", detail: run.command.join(" ") },
          { kind: "stderr", detail: tail(run.stderr, 8) || "(empty)" },
        ],
      },
      packages: [],
      sbomPath: null,
      syftImageId: null,
    };
  }

  const bytes = readFileSync(sbomPath);
  const doc = JSON.parse(bytes.toString("utf8")) as {
    metadata?: { component?: { version?: string; name?: string } };
    components?: CdxComponent[];
  };
  const allComponents = doc.components ?? [];
  // Only components with a package URL are packages. CycloneDX also lists the OS/distro
  // itself as a component, which is not something a vulnerability matcher can use here.
  const packages: SyftPackage[] = allComponents
    .filter((c) => c.name && c.version && c.purl)
    .map((c) => ({
      ecosystem: ecosystemFromPurl(c.purl),
      name: c.name!,
      version: c.version!,
      purl: c.purl,
      type: c.type,
    }));

  const cross = opts.builtinPackages ? crossCheckInventories(opts.builtinPackages, packages) : null;
  const byEcosystem: Record<string, number> = {};
  for (const p of packages) byEcosystem[p.ecosystem] = (byEcosystem[p.ecosystem] ?? 0) + 1;
  const sbomSha = createHash("sha256").update(bytes).digest("hex");
  const syftImageId = doc.metadata?.component?.version ?? null;

  const check: CheckResult = {
    ...base,
    status: packages.length > 0 ? "pass" : "fail",
    summary:
      packages.length > 0
        ? `syft ${tool.version ?? "?"} catalogued ${packages.length} component(s) from the archive${cross ? ` (built-in reader: ${cross.builtin}, ${cross.both} identical)` : ""}.`
        : "syft produced an SBOM with no components; the artifact has nothing catalogued.",
    durationMs: Date.now() - t0,
    facts: {
      components: packages.length,
      cyclonedxComponents: allComponents.length,
      nonPackageComponents: allComponents.length - packages.length,
      byEcosystem,
      ...(cross ? { crossCheck: cross } : {}),
      sbomSha256: sbomSha,
      syftReportedImageId: syftImageId,
      source,
    },
    evidence: [
      { kind: "command", detail: run.command.join(" ") },
      { kind: "sbom", detail: `${sbomPath} (${bytes.length} bytes, sha256 ${sbomSha.slice(0, 16)}...)` },
      ...(syftImageId ? [{ kind: "identity", detail: `syft reports the image as ${syftImageId}` }] : []),
      ...(cross
        ? [
            {
              kind: "cross-check",
              detail: `built-in reader found ${cross.builtin}, syft found ${cross.external}; ${cross.both} agree exactly${cross.onlyExternal.length ? `; only syft: ${cross.onlyExternal.slice(0, 6).join(", ")}` : ""}${cross.onlyBuiltin.length ? `; only built-in: ${cross.onlyBuiltin.slice(0, 6).join(", ")}` : ""}`,
            },
          ]
        : []),
    ],
    outputs: [{ path: sbomPath, sha256: sbomSha }],
    notes: [
      ...base.notes,
      "syft's own image identifier is not the same value as the config digest this tool keys records by; both are recorded so the difference is visible rather than hidden.",
    ],
  };
  return { check, packages, sbomPath, syftImageId };
}

/** Cross-check two inventories so a reader can see whether they agree. */
export function crossCheckInventories(
  builtin: { ecosystem: string; name: string; version: string }[],
  external: SyftPackage[],
): { both: number; onlyBuiltin: string[]; onlyExternal: string[]; builtin: number; external: number } {
  const norm = (e: string) => (e === "deb" || e === "dpkg" ? "dpkg" : e);
  const key = (p: { ecosystem: string; name: string; version: string }) => `${norm(p.ecosystem)}|${p.name}|${p.version}`;
  const a = new Map(builtin.map((p) => [key(p), p]));
  const b = new Map(external.map((p) => [key(p), p]));
  const onlyBuiltin: string[] = [];
  const onlyExternal: string[] = [];
  let both = 0;
  for (const k of a.keys()) {
    if (b.has(k)) both++;
    else onlyBuiltin.push(k);
  }
  for (const k of b.keys()) if (!a.has(k)) onlyExternal.push(k);
  return {
    both,
    onlyBuiltin: onlyBuiltin.sort(),
    onlyExternal: onlyExternal.sort(),
    builtin: a.size,
    external: b.size,
  };
}
