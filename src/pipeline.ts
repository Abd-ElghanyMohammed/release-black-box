import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { readImageArchive } from "./archive.js";
import { compareRecords, diffLabel, evaluateEnvironments, type Comparison, type Deployment } from "./analyze.js";
import { makeRecord, shortId, type ReleaseRecord } from "./model.js";
import { RecordStore, appendDeployment, loadDeployments } from "./store.js";
import { buildFixtures } from "./fixtures.js";
import { CheckStore, diffVulnerabilities, extraFindings, mergeFindings, vulnStore, type SecretData, type VulnData, type VulnDiff } from "./checks/store.js";
import type { CheckBundle, CheckResult } from "./checks/model.js";
import { runSyft } from "./checks/syft.js";
import { runGrype, sortBySeverity, type VulnMatch, type VulnThreshold } from "./checks/grype.js";
import { runGitleaks, type SecretFinding } from "./checks/gitleaks.js";
import { runConftest } from "./checks/conftest.js";
import { runBlint } from "./checks/blint.js";
import { runYara } from "./checks/yara.js";
import { runMalcontent } from "./checks/malcontent.js";
import { pickCapaTargets, runCapa } from "./checks/capa.js";
import { runUnblob } from "./checks/unblob.js";
import { materializeFilesystem, cleanupMaterialized } from "./checks/materialize.js";
import { syntheticStatement, signStatement, generateTestKeyPair, verifyProvenance, writeBundle } from "./checks/provenance.js";
import { buildPolicyInput, type PolicyInput } from "./policyinput.js";
import { readDeploymentManifest, type DeploymentIntent } from "./deployconfig.js";
import { renderDashboard, type DashboardRelease } from "./dashboard.js";
import { buildReport } from "./reportbuild.js";
import { pairDiff, renderDiffPage } from "./diff.js";
import { runNpmIntegritySync } from "./checks/npmintegrity.js";
import { toolVersion } from "./checks/run.js";

export interface PipelineOptions {
  outDir: string;
  toolsDirs: string[];
  policiesDir: string;
  vulnThreshold: VulnThreshold;
  secretsBlocking: boolean;
  service?: string;
  timeoutMs?: number;
  rePack?: boolean;
  capaRulesDir?: string;
  capaMaxBinaries?: number;
  capaPerBinaryMs?: number;
  unblobPerFileMs?: number;
  unblobMaxFiles?: number;
  yaraRulesDir?: string;
  /**
   * Project directories to check for package integrity. These are source trees, not images, so
   * they are reported in their own section of the dashboard rather than inside a release card.
   */
  npmProjects?: { project: string; label: string }[];
}

export interface ReleaseRun {
  label: string;
  role: "approved baseline" | "candidate" | "corrected candidate" | "secrets demo";
  record: ReleaseRecord;
  bundle: CheckBundle;
  vulns: VulnMatch[];
  secrets: SecretFinding[];
  comparison: Comparison | null;
  denies: string[];
  warns: string[];
  gate: { decision: "allow" | "review" | "block"; reasons: string[] };
  policyInput: PolicyInput;
}

export interface PipelineResult {
  outDir: string;
  generatedAt: string;
  images: Record<string, string>;
  releases: ReleaseRun[];
  deployments: Deployment[];
  environments: ReturnType<typeof evaluateEnvironments>;
  tools: Record<string, { version: string | null; path: string | null }>;
  provenanceControls: { name: string; expected: string; observed: string; status: string }[];
  overrideScenario: { artifact: string; manifest: string; denies: string[]; warns: string[] } | null;
  files: Record<string, string>;
}

function loadArchive(path: string, service: string, fixtureId: string, baseline: string | null, inspectedAt: string) {
  const raw = readFileSync(path);
  const archive = readImageArchive(path, raw);
  const record = makeRecord(archive, {
    service,
    fixtureId,
    archiveName: path,
    archiveSha256: createHash("sha256").update(raw).digest("hex"),
    baselineImageId: baseline,
    inspectedAt,
  });
  return { archive, record };
}

export function runPipeline(opts: PipelineOptions): PipelineResult {
  const service = opts.service ?? "checkout-api";
  const out = opts.outDir;
  mkdirSync(out, { recursive: true });

  const records = new RecordStore(join(out, "records"));
  const checkStore = new CheckStore(join(out, "checks"));
  const vulns = vulnStore(join(out, "vulns"));
  const secretsDir = join(out, "secrets");
  mkdirSync(secretsDir, { recursive: true });

  const fixtures = buildFixtures(join(out, "fixtures"));
  // A pinned demo key when the repository ships one, so the fingerprint in every report is stable
  // and can be compared against keys/rbx-demo-public.pem. The private half is committed on
  // purpose and labelled as such: it proves the bundle matches this artifact under that key,
  // and nothing about who built it.
  const pinnedKeyPath = join(process.cwd(), "keys", "rbx-demo-signing-key.pem");
  const keys = existsSync(pinnedKeyPath)
    ? { privateKeyPem: readFileSync(pinnedKeyPath, "utf8"), publicKeyPem: readFileSync(join(process.cwd(), "keys", "rbx-demo-public.pem"), "utf8"), keyid: "rbx-demo-pinned-key" }
    : generateTestKeyPair("rbx-synthetic-test-key");
  const keyDir = join(out, "provenance");
  mkdirSync(keyDir, { recursive: true });
  const publicKeyPath = join(keyDir, "synthetic-public-key.pem");
  writeFileSync(publicKeyPath, keys.publicKeyPem, "utf8");

  const tools = {
    syft: toolVersion("syft", ["version"], opts.toolsDirs),
    grype: toolVersion("grype", ["version"], opts.toolsDirs),
    conftest: toolVersion("conftest", ["--version"], opts.toolsDirs),
    gitleaks: toolVersion("gitleaks", ["version"], opts.toolsDirs),
  };
  const toolRecord: Record<string, { version: string | null; path: string | null }> = Object.fromEntries(
    Object.entries(tools).map(([k, v]) => [k, { version: v.version, path: v.path }]),
  );

  const specs: { key: string; label: string; role: ReleaseRun["role"]; path: string; revision: string; at: string; baseline: string | null }[] = [];
  const inspected: Record<string, { archive: ReturnType<typeof readImageArchive>; record: ReleaseRecord }> = {};

  const a = loadArchive(fixtures.a, service, "fixture-set-1", null, "2026-12-20T09:30:00Z");
  records.save(a.record);
  inspected.a = a;
  const baselineId = a.record.imageId;

  const rest: { key: string; label: string; role: ReleaseRun["role"]; path: string; at: string }[] = [
    { key: "b", label: "Release B", role: "candidate", path: fixtures.b, at: "2026-12-20T09:50:00Z" },
    { key: "c", label: "Release C", role: "corrected candidate", path: fixtures.c, at: "2026-12-20T10:10:00Z" },
    { key: "d", label: "Release D", role: "secrets demo", path: fixtures.secrets, at: "2026-12-20T10:30:00Z" },
  ];
  for (const spec of rest) {
    const loaded = loadArchive(spec.path, service, "fixture-set-1", baselineId, spec.at);
    records.save(loaded.record);
    inspected[spec.key] = loaded;
  }

  specs.push({ key: "a", label: "Release A", role: "approved baseline", path: fixtures.a, revision: "fixture-a1", at: "2026-12-20T09:30:00Z", baseline: null });
  for (const spec of rest) specs.push({ ...spec, revision: spec.key === "b" ? "fixture-b1" : spec.key === "c" ? "fixture-c1" : "fixture-d1", baseline: baselineId });

  // Stage 1: inspect, catalogue, match advisories, scan for credentials, verify provenance.
  const staged: Record<string, { bundle: CheckBundle; matches: VulnMatch[]; secrets: SecretFinding[]; provBundle: string }> = {};
  for (const spec of specs) {
    const { archive, record } = inspected[spec.key]!;
    const short = shortId(record.imageId);
    const sbomDir = join(out, "sbom", short);
    const scanDir = join(out, "scans", short);

    const syft = runSyft({ archivePath: spec.path, archiveFormat: archive.format, outDir: sbomDir, toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs, builtinPackages: record.inventory.packages });
    const grype = runGrype({
      archivePath: spec.path,
      archiveFormat: archive.format,
      sbomPath: syft.sbomPath,
      outDir: scanDir,
      toolsDirs: opts.toolsDirs,
      threshold: opts.vulnThreshold,
      timeoutMs: opts.timeoutMs,
    });
    const secrets = runGitleaks({ archive, outDir: join(scanDir, "secrets"), toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs });

    // Optional RE pack: binary analysis, organisation YARA rules, capability indicators. One
    // materialization is shared by the three checks and deleted afterwards.
    const reChecks: CheckResult[] = [];
    if (opts.rePack) {
      const scan = materializeFilesystem(archive);
      try {
        // Order matters: unpack first, then let the byte-level checks see both the image's own
        // files and what came out of its archives.
        const unblob = runUnblob({ scanDir: scan.dir, outDir: join(scanDir, "unblob"), toolsDirs: opts.toolsDirs, perFileMs: opts.unblobPerFileMs, maxFiles: opts.unblobMaxFiles });
        const blint = runBlint({ scanDir: scan.dir, outDir: join(scanDir, "blint"), toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs });
        const yara = runYara({
          scanDir: scan.dir,
          extraDirs: [unblob.extractDir],
          rulesDir: opts.yaraRulesDir ?? join(process.cwd(), "rules", "yara"),
          outDir: join(scanDir, "yara"),
          toolsDirs: opts.toolsDirs,
          timeoutMs: opts.timeoutMs,
        });
        const mal = runMalcontent({ scanDir: scan.dir, outDir: join(scanDir, "malcontent"), toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs });
        // capa is expensive, so it only ever sees binaries that blint or malcontent already flagged.
        const flagged = [
          ...blint.findings.map((f) => ({ file: f.file, severity: f.severity, reason: `blint ${f.ruleId}` })),
          ...mal.findings.map((f) => ({ file: f.file, severity: f.severity, reason: `malcontent ${f.ruleId}` })),
        ];
        const capa = runCapa({
          scanDir: scan.dir,
          targets: pickCapaTargets(scan.dir, flagged, opts.capaMaxBinaries),
          rulesDir: opts.capaRulesDir ?? join(process.cwd(), "re-pack", "rules", "capa"),
          outDir: join(scanDir, "capa"),
          toolsDirs: opts.toolsDirs,
          perBinaryMs: opts.capaPerBinaryMs,
          maxBinaries: opts.capaMaxBinaries,
        });
        reChecks.push(unblob.check, blint.check, yara.check, mal.check, capa.check);
        mkdirSync(join(out, "re-findings"), { recursive: true });
        writeFileSync(
          join(out, "re-findings", `${short}.json`),
          JSON.stringify(
            { imageId: record.imageId, findings: [...unblob.findings, ...blint.findings, ...yara.findings, ...mal.findings, ...capa.findings] },
            null,
            2,
          ) + "\n",
        );
      } finally {
        cleanupMaterialized(scan);
      }
    }

    const bundlePath = join(keyDir, `${short}.dsse.json`);
    writeBundle(bundlePath, signStatement({ statement: syntheticStatement({ imageId: record.imageId, service, revision: spec.revision }), privateKeyPem: keys.privateKeyPem, keyid: keys.keyid }));
    const prov = verifyProvenance({ imageId: record.imageId, bundlePath, publicKeyPath });

    const bundle: CheckBundle = {
      imageId: record.imageId,
      service,
      generatedAt: new Date().toISOString(),
      tools: toolRecord,
      checks: [syft.check, grype.check, secrets.check, prov.check, ...reChecks],
    };

    const vdata: VulnData = { imageId: record.imageId, matches: grype.matches, dbBuilt: grype.db.built, dbAgeDays: grype.db.ageDays, threshold: opts.vulnThreshold };
    vulns.save(vdata);
    const sdata: SecretData = { imageId: record.imageId, findings: secrets.findings };
    writeFileSync(join(secretsDir, `${short}.json`), JSON.stringify(sdata, null, 2) + "\n", "utf8");
    checkStore.save(bundle);
    staged[spec.key] = { bundle, matches: grype.matches, secrets: secrets.findings, provBundle: bundlePath };
  }

  // Stage 2: compare each candidate against the approved baseline, folding in advisory
  // and credential results so the verdict reflects everything that was observed.
  const baseRecord = inspected.a!.record;
  const baseVulns = staged.a!.matches;
  const comparisons: Record<string, Comparison | null> = { a: null };
  const diffs: Record<string, VulnDiff> = {};
  for (const spec of specs) {
    if (spec.key === "a") continue;
    const record = inspected[spec.key]!.record;
    const raw = compareRecords(baseRecord, record);
    const diff = diffVulnerabilities(baseVulns, staged[spec.key]!.matches);
    diffs[spec.key] = diff;
    const extra = extraFindings({
      diff,
      secrets: staged[spec.key]!.secrets,
      secretsBlocking: opts.secretsBlocking,
      dbAgeDays: staged[spec.key]!.bundle.checks.find((c) => c.id === "grype-vulns")?.facts.dbAgeDays as number | null ?? null,
    });
    comparisons[spec.key] = mergeFindings(raw, extra);
  }

  // Stage 3: release rules over the normalized document, with the deployment intent that
  // actually points at this artifact.
  const initialIntent = readDeploymentManifest(fixtures.manifestNoOverride);
  const releases: ReleaseRun[] = [];
  for (const spec of specs) {
    const record = inspected[spec.key]!.record;
    const stagedRun = staged[spec.key]!;
    const deploymentForThis =
      spec.key === "b" ? { environment: "staging", imageId: record.imageId, intent: initialIntent } : undefined;
    const policyInput = buildPolicyInput({
      record,
      bundle: stagedRun.bundle,
      comparison: comparisons[spec.key] ?? undefined,
      vulnDiff: diffs[spec.key],
      vulns: {
        total: stagedRun.matches.length,
        critical: stagedRun.matches.filter((m) => m.severity === "Critical").length,
        high: stagedRun.matches.filter((m) => m.severity === "High").length,
        dbBuilt: (stagedRun.bundle.checks.find((c) => c.id === "grype-vulns")?.facts.db as { built?: string } | undefined)?.built ?? null,
        dbAgeDays: (stagedRun.bundle.checks.find((c) => c.id === "grype-vulns")?.facts.dbAgeDays as number | null) ?? null,
      },
      secrets: stagedRun.secrets,
      deployment: deploymentForThis,
      sbomComponents: (stagedRun.bundle.checks.find((c) => c.id === "syft-sbom")?.facts.components as number | null) ?? null,
      rePack: Boolean(opts.rePack),
    });
    const policyPath = join(out, "policy", `${shortId(record.imageId)}.json`);
    mkdirSync(join(out, "policy"), { recursive: true });
    writeFileSync(policyPath, JSON.stringify(policyInput, null, 2) + "\n", "utf8");
    const policy = runConftest({ inputPath: policyPath, policyDir: opts.policiesDir, outDir: join(out, "scans", shortId(record.imageId), "policy"), toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs });

    const bundle: CheckBundle = { ...stagedRun.bundle, checks: [...stagedRun.bundle.checks, policy.check] };
    checkStore.save(bundle);

    const cmp = comparisons[spec.key] ?? null;
    const reasons: string[] = [];
    let decision: ReleaseRun["gate"]["decision"] = "allow";
    // A check that could not run leaves a fact unknown. Nothing is approved on unknown facts.
    const required = ["syft-sbom", "grype-vulns", "gitleaks-secrets", "conftest-policy"];
    const blockedChecks = bundle.checks.filter((c) => required.includes(c.id) && c.status !== "pass" && c.status !== "fail");
    if (blockedChecks.length > 0) {
      decision = "block";
      reasons.push(...blockedChecks.map((c) => `required check ${c.id} is ${c.status}: ${c.summary}`));
    }
    if (cmp?.findings.some((f) => f.severity === "blocking")) {
      decision = "block";
      reasons.push(...cmp.findings.filter((f) => f.severity === "blocking").map((f) => `${f.rule}: ${f.title}`));
    }
    if (policy.denies.length > 0) {
      decision = "block";
      reasons.push(...policy.denies);
    }
    if (decision === "block" && blockedChecks.length > 0) {
      // keep the missing-evidence reasons first, then whatever else objected
    }
    if (decision !== "block" && (cmp?.findings.some((f) => f.severity === "advisory") || policy.warns.length > 0)) {
      decision = "review";
      if (cmp) reasons.push(...cmp.findings.filter((f) => f.severity === "advisory").map((f) => `${f.rule}: ${f.title}`));
      reasons.push(...policy.warns);
    }
    if (reasons.length === 0) reasons.push("no blocking difference, no denied rule");

    releases.push({
      label: spec.label,
      role: spec.role,
      record,
      bundle,
      vulns: stagedRun.matches,
      secrets: stagedRun.secrets,
      comparison: cmp,
      denies: policy.denies,
      warns: policy.warns,
      gate: { decision, reasons },
      policyInput,
    });
  }

  // Stage 4: simulated deployment of the blocked release, then of the corrected one.
  const ledgerPath = join(out, "deployments.json");
  const b = inspected.b!.record;
  const c = inspected.c!.record;
  const phase1 = join(out, "deployments-phase1.json");
  writeFileSync(phase1, JSON.stringify([], null, 2));
  appendDeployment(phase1, { environment: "staging", imageId: b.imageId, at: "2026-12-20T10:00:00Z", note: "mock deploy: candidate B (the gate said block)" });
  writeFileSync(ledgerPath, readFileSync(phase1));
  appendDeployment(ledgerPath, { environment: "staging", imageId: c.imageId, at: "2026-12-20T10:20:00Z", note: "mock corrective rollout: candidate C" });

  const deployments = loadDeployments(ledgerPath);
  const allRecords = records.all();
  const environments = evaluateEnvironments(deployments, allRecords, ["staging"]);

  // Negative controls: the verifier must reject a wrong subject and a tampered payload.
  const bBundle = join(keyDir, `${shortId(b.imageId)}.dsse.json`);
  const wrongSubject = verifyProvenance({ imageId: a.record.imageId, bundlePath: bBundle, publicKeyPath });
  const tamperedPath = join(keyDir, "tampered.dsse.json");
  const original = JSON.parse(readFileSync(bBundle, "utf8")) as { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] };
  const decoded = JSON.parse(Buffer.from(original.payload, "base64").toString("utf8")) as Record<string, unknown>;
  decoded.subject = [{ name: "checkout-api", digest: { sha256: a.record.imageId.replace(/^sha256:/, "") } }];
  writeFileSync(tamperedPath, JSON.stringify({ ...original, payload: Buffer.from(JSON.stringify(decoded)).toString("base64") }, null, 2));
  const tampered = verifyProvenance({ imageId: b.imageId, bundlePath: tamperedPath, publicKeyPath });

  const provenanceControls = [
    {
      name: "bundle signed for Release B, verified against Release B",
      expected: "pass",
      observed: staged.b!.bundle.checks.find((ch) => ch.id === "provenance")?.status ?? "absent",
      status: (staged.b!.bundle.checks.find((ch) => ch.id === "provenance")?.status ?? "absent") === "pass" ? "pass" : "fail",
    },
    {
      name: "same bundle, verified against Release A's image id",
      expected: "fail (subject digest is B, not A)",
      observed: `${wrongSubject.check.status}: ${wrongSubject.check.summary}`,
      status: wrongSubject.check.status === "fail" ? "pass" : "fail",
    },
    {
      name: "payload edited after signing (subject swapped to A)",
      expected: "fail (signature no longer matches)",
      observed: `${tampered.check.status}: signatureValid=${tampered.signatureValid}`,
      status: tampered.check.status === "fail" ? "pass" : "fail",
    },
  ];

  // The same blocked artifact with a deployment manifest that asks for a non-root identity.
  const overrideIntent: DeploymentIntent | null = readDeploymentManifest(fixtures.manifestOverride);
  let overrideScenario: PipelineResult["overrideScenario"] = null;
  if (overrideIntent) {
    const bRun = releases.find((r) => r.label === "Release B")!;
    const overrideInput = buildPolicyInput({
      record: b,
      bundle: bRun.bundle,
      comparison: comparisons.b ?? undefined,
      vulnDiff: diffs.b,
      vulns: {
        total: bRun.vulns.length,
        critical: bRun.vulns.filter((m) => m.severity === "Critical").length,
        high: bRun.vulns.filter((m) => m.severity === "High").length,
        dbBuilt: null,
        dbAgeDays: null,
      },
      secrets: bRun.secrets,
      deployment: { environment: "staging", imageId: b.imageId, intent: overrideIntent },
      sbomComponents: (bRun.bundle.checks.find((ch) => ch.id === "syft-sbom")?.facts.components as number | null) ?? null,
    });
    const overridePath = join(out, "policy", `${shortId(b.imageId)}.override.json`);
    writeFileSync(overridePath, JSON.stringify(overrideInput, null, 2) + "\n", "utf8");
    const overridePolicy = runConftest({ inputPath: overridePath, policyDir: opts.policiesDir, outDir: join(out, "scans", shortId(b.imageId), "policy-override"), toolsDirs: opts.toolsDirs, timeoutMs: opts.timeoutMs });
    overrideScenario = {
      artifact: b.imageId,
      manifest: fixtures.manifestOverride,
      denies: overridePolicy.denies,
      warns: overridePolicy.warns,
    };
  }

  // Stage 5: render.
  const inventoryMethod = tools.syft.path
    ? `Syft ${tools.syft.version ?? "?"} CycloneDX SBOM, cross-checked against the built-in npm/dpkg reader`
    : "built-in npm lockfile + dpkg status reader (Syft not available in this run)";
  const reportPhase1 = join(out, "report-phase1.html");
  const reportFinal = join(out, "report.html");
  const limits = [
    "Vulnerability matching uses one database snapshot; its build date is recorded with every result, and a stale database is called out rather than reported as clean.",
    "Credential scanning is pattern matching on the image files. Values are discarded before storage and nothing is validated against any service.",
    "Provenance is verified against a locally generated test key for synthetic attestations; this exercises the verifier, not any real build system or Sigstore trust root.",
    "Deployment records are local JSON written by this demo; no cluster, registry or CI system was contacted.",
    "This page shows archive-level differences between releases. The scanner checks, the release rules and the gate decision for the same releases are on dashboard.html.",
  ];
  writeFileSync(reportPhase1, buildReport(service, "fixture-set-1", allRecords, loadDeployments(phase1), "2026-12-20T10:05:00Z", inventoryMethod, limits));
  writeFileSync(reportFinal, buildReport(service, "fixture-set-1", allRecords, deployments, "2026-12-20T10:25:00Z", inventoryMethod, limits));

  const bRun = releases.find((r) => r.label === "Release B");
  const cRun = releases.find((r) => r.label === "Release C");
  const pair = bRun && cRun
    ? pairDiff({
        base: bRun.record,
        cand: cRun.record,
        baseChecks: bRun.bundle,
        candChecks: cRun.bundle,
        baseVulns: bRun.vulns,
        candVulns: cRun.vulns,
        baseSecrets: bRun.secrets,
        candSecrets: cRun.secrets,
        labels: { base: "Release B (blocked)", cand: "Release C (corrected)" },
      })
    : undefined;
  const comparePath = join(out, "compare.html");
  if (pair) {
    writeFileSync(
      comparePath,
      renderDiffPage({
        service,
        generatedAt: new Date().toISOString(),
        diff: pair,
        limits,
        top: sortBySeverity(cRun?.vulns ?? []),
      }),
    );
  }

  const dashboardReleases: DashboardRelease[] = releases.map((r) => {
    const grypeCheck = r.bundle.checks.find((ch) => ch.id === "grype-vulns");
    const provCheck = r.bundle.checks.find((ch) => ch.id === "provenance");
    return {
      label: r.label,
      role: r.role,
      imageId: r.record.imageId,
      revision: r.record.config.sourceRevision,
      format: r.record.format,
      layers: r.record.layerCount,
      user: { raw: r.record.config.defaultUser, isRoot: r.record.config.userIsRoot, kind: r.record.config.userKind },
      packages: r.record.inventory.packages.length,
      sbomComponents: (r.bundle.checks.find((ch) => ch.id === "syft-sbom")?.facts.components as number | null) ?? null,
      checks: r.bundle.checks,
      verdict: r.comparison?.verdict ?? "clean",
      archiveLabel: r.comparison ? diffLabel(r.comparison) : "Approved reference",
      archiveName: r.record.archiveName ?? null,
      findings: r.comparison?.findings ?? [],
      vulns: {
        total: r.vulns.length,
        bySeverity: (grypeCheck?.facts.bySeverity as Record<string, number>) ?? {},
        fixable: Number(grypeCheck?.facts.fixable ?? 0),
        introduced: diffs[r.label === "Release A" ? "a" : r.label === "Release B" ? "b" : r.label === "Release C" ? "c" : "d"]?.introduced.length ?? 0,
        resolved: diffs[r.label === "Release A" ? "a" : r.label === "Release B" ? "b" : r.label === "Release C" ? "c" : "d"]?.resolved.length ?? 0,
        dbBuilt: ((grypeCheck?.facts.db as { built?: string } | undefined)?.built) ?? null,
        dbAgeDays: (grypeCheck?.facts.dbAgeDays as number | null) ?? null,
        top: sortBySeverity(r.vulns),
      },
      secrets: r.secrets,
      provenance: {
        status: provCheck?.status ?? "absent",
        subjectMatches: Boolean(provCheck?.facts.subjectMatches),
        signatureValid: Boolean(provCheck?.facts.signatureValid),
        builderId: (provCheck?.facts.builderId as string | null) ?? null,
        keyFingerprint: (provCheck?.facts.keyFingerprint as string | null) ?? null,
      },
      policy: { denies: r.denies, warns: r.warns },
      gate: r.gate,
    };
  });

  const npmChecks: { project: string; label: string; check: CheckResult }[] = [];
  for (const [i, entry] of (opts.npmProjects ?? []).entries()) {
    const r = runNpmIntegritySync({
      projectDir: entry.project,
      outDir: join(out, "scans", `npm-${i}`),
      popularListPath: join(process.cwd(), "data", "popular-npm-packages.txt"),
    });
    npmChecks.push({ project: entry.project, label: entry.label, check: r.check });
  }

  const dashboardPath = join(out, "dashboard.html");
  writeFileSync(
    dashboardPath,
    renderDashboard({
      service,
      generatedAt: new Date().toISOString(),
      releases: dashboardReleases,
      environments,
      deployments,
      tools: toolRecord,
      limits,
      provenanceControls,
      pairDiff: pair,
      pairTitle: "Release B to Release C, field by field",
      npmChecks,
    }),
  );

  const pipelineHtml = join(out, "pipeline.html");
  writeFileSync(pipelineHtml, renderPipelineHtml({ service, releases, environments, tools: toolRecord, provenanceControls, overrideScenario }));

  const result: PipelineResult = {
    outDir: out,
    generatedAt: new Date().toISOString(),
    images: { a: a.record.imageId, b: b.imageId, c: c.imageId, d: inspected.d!.record.imageId },
    releases,
    deployments,
    environments,
    tools: toolRecord,
    provenanceControls,
    overrideScenario,
    files: { dashboard: dashboardPath, pipeline: pipelineHtml, report: reportFinal, reportPhase1: reportPhase1, compare: comparePath },
  };
  writeFileSync(join(out, "pipeline-run.json"), JSON.stringify(result, null, 2) + "\n", "utf8");
  return result;
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderPipelineHtml(input: {
  service: string;
  releases: ReleaseRun[];
  environments: ReturnType<typeof evaluateEnvironments>;
  tools: Record<string, { version: string | null; path: string | null }>;
  provenanceControls: { name: string; expected: string; observed: string; status: string }[];
  overrideScenario: PipelineResult["overrideScenario"];
}): string {
  const rows = input.releases
    .map(
      (r) => `<tr>
      <td><strong>${esc(r.label)}</strong><div class="muted">${esc(r.role)}</div></td>
      <td><code>${esc(shortId(r.record.imageId))}</code></td>
      <td>${r.bundle.checks.map((c) => `<span class="pill ${c.status === "pass" ? "ok" : c.status === "fail" ? "bad" : "warn"}">${esc(c.id)}: ${esc(c.status)}</span>`).join(" ")}</td>
      <td><span class="pill ${r.gate.decision === "allow" ? "ok" : r.gate.decision === "review" ? "warn" : "bad"}">${esc(r.gate.decision === "allow" ? "allow (current rules)" : r.gate.decision)}</span></td>
    </tr>`,
    )
    .join("");
  const stages = [
    ["1. build (synthetic)", "Three fixture images plus one with placeholder credentials, written as real archive bytes."],
    ["2. inspect", "Config, layers, whiteouts and package inventory read from the archive; record keyed by the config digest."],
    ["3. catalogue", "Syft CycloneDX SBOM, cross-checked against the built-in inventory."],
    ["4. match advisories", "Grype over that SBOM, one database snapshot, build date recorded."],
    ["5. scan credentials", "Image files written to a temp directory, scanned, then deleted; values discarded."],
    ["6. verify provenance", "DSSE/in-toto signature and subject digest against the record's image id."],
    ["7. release rules", "Conftest/Rego over the normalized document, including the deployment manifest's requested identity."],
    ["8. gate", "Blocking difference or denied rule blocks; advisories and warnings put the release in review."],
    ["9. record deployment", "Local ledger ties an exact image id to an environment; remediation is only verified when that id is the corrected one."],
  ]
    .map(([name, detail]) => `<li><strong>${esc(name)}</strong> &mdash; ${esc(detail)}</li>`)
    .join("");
  const controls = input.provenanceControls
    .map((c) => `<tr><td>${esc(c.name)}</td><td>${esc(c.expected)}</td><td>${esc(c.observed)}</td><td><span class="pill ${c.status === "pass" ? "ok" : "bad"}">${esc(c.status)}</span></td></tr>`)
    .join("");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Release Black Box pipeline - ${esc(input.service)}</title>
<style>
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#0f172a;background:#f5f7fb}
header{background:linear-gradient(135deg,#0b1f44,#123a7a);color:#fff;padding:26px 32px}header h1{margin:0;font-size:22px}header p{margin:6px 0 0;opacity:.85;font-size:13px}
.wrap{max-width:1080px;margin:0 auto;padding:22px 20px 50px}
.card{background:#fff;border:1px solid #dfe4ec;border-radius:10px;padding:18px 20px;margin:16px 0}
h2{font-size:17px;margin:24px 0 8px}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#5b6779;border-bottom:1px solid #dfe4ec;padding:7px 9px}
td{border-bottom:1px solid #dfe4ec;padding:9px;vertical-align:top}
code{font:11.5px ui-monospace,Menlo,monospace;background:#eef2f9;padding:1px 5px;border-radius:4px}
.pill{display:inline-block;font-size:11px;border-radius:999px;padding:2px 8px;border:1px solid #d8e0ee;background:#eef2f9;margin:1px 0}
.pill.ok{background:#e7f6ee;border-color:#b7e3c8;color:#067647}.pill.bad{background:#fdecea;border-color:#f6c9c4;color:#b42318}.pill.warn{background:#fff4e5;border-color:#f7d9a8;color:#b54708}
.muted{color:#5b6779;font-size:12px}
ol.stages{padding-left:20px}ol.stages li{margin:5px 0;font-size:13.5px}
.notice{border-left:4px solid #1d4ed8;background:#eaf0fe;padding:11px 14px;border-radius:6px;font-size:13px;margin:16px 0}
@media(max-width:760px){table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}header{padding:20px 18px}.wrap{padding:16px 12px 40px}}
</style></head>
<body>
<header><h1>Release Black Box &mdash; simulated release pipeline</h1><p>${esc(input.service)} &middot; synthetic fixtures &middot; offline &middot; nothing deployed or published</p></header>
<div class="wrap">
  <div class="notice">This is a simulated CI/release flow over synthetic images. It shows the order the checks run in, what each stage contributes, and how the gate decision is reached. It is not connected to any CI system, registry or cluster.</div>

  <h2>Stages</h2>
  <section class="card"><ol class="stages">${stages}</ol></section>

  <h2>Releases and gate decisions</h2>
  <section class="card"><table><thead><tr><th>Release</th><th>Image</th><th>Checks</th><th>Gate</th></tr></thead><tbody>${rows}</tbody></table></section>

  <h2>Why each decision</h2>
  <p class="muted" style="font-size:13px;margin:0 0 6px">A gate decision is a policy outcome under the thresholds for this run. Advisory matches are triage items; none of them proves exploitability, and "allow" does not mean safe.</p>
  <section class="card">${input.releases
    .map((r) => `<h3 style="font-size:14px;margin:14px 0 6px">${esc(r.label)} &rarr; <span class="pill ${r.gate.decision === "allow" ? "ok" : r.gate.decision === "review" ? "warn" : "bad"}">${esc(r.gate.decision)}</span></h3><ul style="margin:0;padding-left:18px;font-size:13px">${r.gate.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`)
    .join("")}</section>

  <h2>Provenance verifier controls</h2>
  <section class="card"><table><thead><tr><th>Control</th><th>Expected</th><th>Observed</th><th>Result</th></tr></thead><tbody>${controls}</tbody></table></section>

  ${input.overrideScenario ? `<h2>Same artifact, different deployment intent</h2><section class="card">
    <p style="font-size:13.5px">Release B is blocked as built (root default). Re-evaluating the same record with a manifest that asks for <code>runAsUser: 10001</code> changes the rule outcome for the identity rule only, because the image default itself did not change.</p>
    <p style="font-size:13px"><strong>Denied:</strong> ${input.overrideScenario.denies.length ? esc(input.overrideScenario.denies.join(" | ")) : "none"}<br>
    <strong>Warnings:</strong> ${input.overrideScenario.warns.length ? esc(input.overrideScenario.warns.join(" | ")) : "none"}</p>
  </section>` : ""}

  <h2>Environments</h2>
  <section class="card"><table><thead><tr><th>Environment</th><th>Image</th><th>Remediation</th></tr></thead><tbody>${input.environments
    .map((e) => `<tr><td>${esc(e.environment)}</td><td><code>${esc(shortId(e.imageId))}</code></td><td>${esc(e.remediation.status)}: ${esc(e.remediation.detail)}</td></tr>`)
    .join("")}</tbody></table></section>

  <h2>Tools</h2>
  <section class="card"><table><thead><tr><th>Tool</th><th>Version</th></tr></thead><tbody>${Object.entries(input.tools)
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v.version ?? "not found")}</td></tr>`)
    .join("")}</tbody></table></section>
</div>
</body></html>`;
}
