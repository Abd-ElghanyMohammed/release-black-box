import type { ReleaseRecord } from "./model.js";
import type { Comparison } from "./analyze.js";
import type { CheckBundle } from "./checks/model.js";
import { statusOf } from "./checks/model.js";
import type { VulnDiff } from "./checks/store.js";
import type { SecretFinding } from "./checks/gitleaks.js";
import type { DeploymentIntent } from "./deployconfig.js";

/**
 * The document the team's Rego policies evaluate. It is assembled only from facts the
 * checks recorded; a policy cannot assert something no check observed.
 */
export interface PolicyInput {
  generated_at: string;
  policy: { re_pack: boolean };
  release: {
    image_id: string;
    service: string;
    revision: string | null;
    format: string;
    layer_count: number;
    user: { raw: string; kind: string; is_root: boolean };
    inventory: { packages: number; sources: string[]; sbom_components: number | null };
    baseline_image_id: string | null;
  };
  baseline: {
    present: boolean;
    verdict: string;
    blocking_findings: string[];
    advisory_findings: string[];
  };
  checks: {
    sbom: { status: string; components: number };
    vulns: { status: string; db_built: string | null; db_age_days: number | null; total: number; critical: number; high: number; introduced: number; resolved: number };
    secrets: { status: string; findings: { rule: string; file: string; line: number }[] };
    provenance: { status: string; subject_matches: boolean; signature_valid: boolean; builder_id: string | null };
    binaries: { status: string; findings: number; critical: number; rules: string[]; coverage: { attempted: number; analysed: number; skipped: number; failed: number } };
    yara: { status: string; matches: number; critical: number; rules_version: string | null };
    capabilities: { status: string; findings: number; critical: number; untested: boolean };
    capa: {
      status: string;
      findings: number;
      attack: string[];
      mbc: string[];
      coverage: { attempted: number; analysed: number; skipped: number; failed: number };
    };
    unblob: {
      status: string;
      containers: number;
      extracted_files: number;
      unknown_chunks: number;
      high_entropy_chunks: number;
      max_entropy_bits: number | null;
      missing_dependencies: string[];
      coverage: { attempted: number; analysed: number; skipped: number; failed: number };
    };
  };
  deployment: {
    environment: string | null;
    image_id: string | null;
    points_at_release: boolean;
    run_as_user: number | null;
    run_as_non_root: boolean | null;
    override_verified: boolean;
    manifest: string | null;
  };
}

function reFacts(bundle: CheckBundle | undefined, id: string) {
  const check = bundle?.checks.find((c) => c.id === id);
  const cov = check?.coverage ?? { attempted: 0, analysed: 0, skipped: [], failed: [] };
  return {
    status: statusOf(bundle, id),
    findings: Number(check?.facts.findings ?? 0),
    critical: Number((check?.facts.bySeverity as Record<string, number> | undefined)?.critical ?? 0),
    rules: (check?.facts.rules as string[] | undefined) ?? [],
    coverage: { attempted: cov.attempted, analysed: cov.analysed, skipped: cov.skipped.length, failed: cov.failed.length },
  };
}

export function buildPolicyInput(opts: {
  record: ReleaseRecord;
  bundle: CheckBundle | undefined;
  comparison: Comparison | undefined;
  vulnDiff: VulnDiff | undefined;
  vulns: { total: number; critical: number; high: number; dbBuilt: string | null; dbAgeDays: number | null };
  secrets: SecretFinding[];
  deployment?: { environment: string; imageId: string; intent: DeploymentIntent | null } | undefined;
  sbomComponents: number | null;
  rePack?: boolean;
}): PolicyInput {
  const { record, bundle, comparison, vulnDiff } = opts;
  const prov = bundle?.checks.find((c) => c.id === "provenance");
  const intent = opts.deployment?.intent ?? null;
  return {
    generated_at: new Date().toISOString(),
    policy: { re_pack: Boolean(opts.rePack) },
    release: {
      image_id: record.imageId,
      service: record.service,
      revision: record.config.sourceRevision,
      format: record.format,
      layer_count: record.layerCount,
      user: { raw: record.config.defaultUser, kind: record.config.userKind, is_root: record.config.userIsRoot },
      inventory: {
        packages: record.inventory.packages.length,
        sources: record.inventory.sources.map((s) => s.file),
        sbom_components: opts.sbomComponents,
      },
      baseline_image_id: record.baselineImageId,
    },
    baseline: {
      present: Boolean(comparison),
      verdict: comparison?.verdict ?? "unknown",
      blocking_findings: comparison?.findings.filter((f) => f.severity === "blocking").map((f) => `${f.rule}: ${f.title}`) ?? [],
      advisory_findings: comparison?.findings.filter((f) => f.severity === "advisory").map((f) => `${f.rule}: ${f.title}`) ?? [],
    },
    checks: {
      sbom: { status: statusOf(bundle, "syft-sbom"), components: Number(bundle?.checks.find((c) => c.id === "syft-sbom")?.facts.components ?? 0) },
      vulns: {
        status: statusOf(bundle, "grype-vulns"),
        db_built: opts.vulns.dbBuilt,
        db_age_days: opts.vulns.dbAgeDays,
        total: opts.vulns.total,
        critical: opts.vulns.critical,
        high: opts.vulns.high,
        introduced: vulnDiff?.introduced.length ?? 0,
        resolved: vulnDiff?.resolved.length ?? 0,
      },
      secrets: {
        status: statusOf(bundle, "gitleaks-secrets"),
        findings: opts.secrets.map((s) => ({ rule: s.ruleId, file: s.file, line: s.startLine })),
      },
      provenance: {
        status: statusOf(bundle, "provenance"),
        subject_matches: Boolean(prov?.facts.subjectMatches),
        signature_valid: Boolean(prov?.facts.signatureValid),
        builder_id: (prov?.facts.builderId as string | null) ?? null,
      },
      binaries: reFacts(bundle, "blint-binaries"),
      yara: {
        status: statusOf(bundle, "yara-rules"),
        matches: Number(bundle?.checks.find((c) => c.id === "yara-rules")?.facts.findings ?? 0),
        critical: Number((bundle?.checks.find((c) => c.id === "yara-rules")?.facts.bySeverity as Record<string, number> | undefined)?.critical ?? 0),
        rules_version: (bundle?.checks.find((c) => c.id === "yara-rules")?.facts.rulesVersion as string | null) ?? null,
      },
      capabilities: {
        status: statusOf(bundle, "malcontent-capabilities"),
        findings: Number(bundle?.checks.find((c) => c.id === "malcontent-capabilities")?.facts.findings ?? 0),
        critical: Number((bundle?.checks.find((c) => c.id === "malcontent-capabilities")?.facts.bySeverity as Record<string, number> | undefined)?.critical ?? 0),
        untested: Boolean(bundle?.checks.find((c) => c.id === "malcontent-capabilities")?.facts.untestedAgainstRealBinary),
      },
      capa: (() => {
        const check = bundle?.checks.find((c) => c.id === "capa-capabilities");
        const cov = check?.coverage ?? { attempted: 0, analysed: 0, skipped: [], failed: [] };
        return {
          status: statusOf(bundle, "capa-capabilities"),
          findings: Number(check?.facts.findings ?? 0),
          attack: (check?.facts.attack as string[] | undefined) ?? [],
          mbc: (check?.facts.mbc as string[] | undefined) ?? [],
          coverage: { attempted: cov.attempted, analysed: cov.analysed, skipped: cov.skipped.length, failed: cov.failed.length },
        };
      })(),
      unblob: (() => {
        const check = bundle?.checks.find((c) => c.id === "unblob-unpack");
        const cov = check?.coverage ?? { attempted: 0, analysed: 0, skipped: [], failed: [] };
        return {
          status: statusOf(bundle, "unblob-unpack"),
          containers: Number(check?.facts.archives ?? 0),
          extracted_files: Number(check?.facts.extractedFiles ?? 0),
          unknown_chunks: Number(check?.facts.unknownChunks ?? 0),
          high_entropy_chunks: Number(check?.facts.highEntropyChunks ?? 0),
          max_entropy_bits: (check?.facts.maxEntropyBits as number | null | undefined) ?? null,
          missing_dependencies: (check?.facts.missingDependencies as string[] | undefined) ?? [],
          coverage: { attempted: cov.attempted, analysed: cov.analysed, skipped: cov.skipped.length, failed: cov.failed.length },
        };
      })(),
    },
    deployment: {
      environment: opts.deployment?.environment ?? null,
      image_id: opts.deployment?.imageId ?? null,
      points_at_release: Boolean(opts.deployment && opts.deployment.imageId === record.imageId),
      run_as_user: intent?.runAsUser ?? null,
      run_as_non_root: intent?.runAsNonRoot ?? null,
      override_verified: intent?.overrideVerified ?? false,
      manifest: intent?.file ?? null,
    },
  };
}
