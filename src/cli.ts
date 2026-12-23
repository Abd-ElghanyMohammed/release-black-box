#!/usr/bin/env node
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parseArgs } from "node:util";
import { readImageArchive } from "./archive.js";
import { compareRecords, evaluateEnvironments, type Comparison } from "./analyze.js";
import { runRepro, formatRepro, reproExitCode } from "./repro.js";
import { runNpmIntegrity } from "./checks/npmintegrity.js";
import { makeRecord, shortId, type ReleaseRecord } from "./model.js";
import { RecordStore, appendDeployment, loadDeployments } from "./store.js";
import { buildReport } from "./reportbuild.js";
import { buildFixtures, buildNpmProjects } from "./fixtures.js";
import { CheckStore, diffVulnerabilities, extraFindings, mergeFindings, vulnStore } from "./checks/store.js";
import type { CheckBundle, CheckResult } from "./checks/model.js";
import { runSyft } from "./checks/syft.js";
import { runGrype, type VulnThreshold } from "./checks/grype.js";
import { runGitleaks, type SecretFinding } from "./checks/gitleaks.js";
import { runConftest } from "./checks/conftest.js";
import { verifyProvenance } from "./checks/provenance.js";
import { buildPolicyInput } from "./policyinput.js";
import { readDeploymentManifest } from "./deployconfig.js";
import { renderDashboard, dashboardReleasesFrom, type DashboardInput } from "./dashboard.js";
import { runPipeline } from "./pipeline.js";
import { toolVersion } from "./checks/run.js";
import { pairDiff, renderDiffPage } from "./diff.js";
import { runBlint } from "./checks/blint.js";
import { runYara } from "./checks/yara.js";
import { runMalcontent } from "./checks/malcontent.js";
import { pickCapaTargets, runCapa } from "./checks/capa.js";
import { runUnblob } from "./checks/unblob.js";
import { materializeFilesystem, cleanupMaterialized } from "./checks/materialize.js";
import { sortBySeverity } from "./checks/grype.js";

function loadArchive(path: string, service: string, fixtureId: string, baseline: string | null, inspectedAt?: string) {
  const raw = readFileSync(path);
  const archive = readImageArchive(path, raw);
  const record = makeRecord(archive, {
    service,
    fixtureId,
    archiveName: basename(path),
    archiveSha256: createHash("sha256").update(raw).digest("hex"),
    baselineImageId: baseline,
    inspectedAt,
  });
  return { archive, record };
}

function usage(): never {
  console.error(`release-black-box

  rbx inspect <archive> --service NAME --records DIR [--fixture ID] [--baseline IMAGE_ID] [--json]
  rbx checks <archive> --service NAME --out DIR [--baseline IMAGE_ID] [--records DIR]
                       [--tools DIR] [--policies DIR] [--threshold none|critical|high]
                       [--manifest FILE] [--bundle FILE --public-key FILE] [--secret-block] [--json]
  rbx compare <baseline.tar> <candidate.tar> [--json]
  rbx diff <imageIdA> <imageIdB> --records DIR [--checks DIR] [--vulns DIR] [--secrets DIR] [--out compare.html] [--json]
  rbx deploy <environment> <imageId> --ledger FILE [--note TEXT]
  rbx status --records DIR --ledger FILE [--service NAME] [--out report.html] [--json]
  rbx dashboard --records DIR --checks DIR --vulns DIR --secrets DIR --ledger FILE --out dashboard.html
  rbx pipeline --out DIR [--tools DIR] [--policies DIR] [--threshold none|critical|high] [--secret-block] [--json]
  rbx repro <finding-id> --archive IMAGE.tar [--from CHECKS] [--tools DIR]
  rbx npm-check <project-dir> [--registry] [--out FILE] [--popular FILE]
  rbx demo --out DIR

Archives may be docker-save tars or OCI layout tars. Nothing is executed, pulled or deployed.
`);
  process.exit(1);
}

function cmdInspect(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      service: { type: "string" },
      fixture: { type: "string", default: "manual" },
      records: { type: "string", default: "records" },
      baseline: { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const archivePath = positionals[0];
  if (!archivePath || !values.service) usage();
  const store = new RecordStore(values.records!);
  const baseline = values.baseline ?? null;
  if (baseline && !store.get(baseline)) {
    console.error(`baseline record not found: ${baseline}`);
    process.exit(1);
  }
  const { record } = loadArchive(archivePath, values.service!, values.fixture!, baseline);
  store.save(record);
  const base = baseline ? store.get(baseline) : undefined;
  const cmp = base ? compareRecords(base, record) : undefined;
  if (values.json) {
    console.log(JSON.stringify({ record: { imageId: record.imageId, service: record.service, format: record.format, config: record.config, packages: record.inventory.packages.length }, comparison: cmp ?? null }, null, 2));
  } else {
    console.log(`inspected ${record.archiveName}`);
    console.log(`  image      ${record.imageId}`);
    console.log(`  format     ${record.format}${record.repoRef ? ` (${record.repoRef})` : ""}`);
    console.log(`  service    ${record.service} (fixture ${record.fixtureId}, ${record.layerCount} layers)`);
    console.log(`  user       ${record.config.defaultUser === "" ? "<implicit root>" : record.config.defaultUser}${record.config.userIsRoot ? " (root)" : " (non-root)"}`);
    console.log(`  packages   ${record.inventory.packages.length} from ${record.inventory.sources.map((s) => s.file).join(", ") || "no source"}`);
    if (cmp) {
      console.log(`  verdict    ${cmp.verdict} (${cmp.findings.length} finding(s))`);
      for (const f of cmp.findings) console.log(`    [${f.severity}] ${f.rule}: ${f.title}`);
    }
    console.log(`  record     ${values.records}/${record.imageId.replace(/^sha256:/, "")}.json`);
  }
  if (cmp && cmp.exitCode === 2) process.exitCode = 2;
}

function cmdChecks(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      service: { type: "string" },
      out: { type: "string", default: "checks-out" },
      records: { type: "string", default: "records" },
      baseline: { type: "string" },
      tools: { type: "string" },
      policies: { type: "string", default: "policies" },
      threshold: { type: "string", default: "none" },
      manifest: { type: "string" },
      bundle: { type: "string" },
      "public-key": { type: "string" },
      "secret-block": { type: "boolean", default: false },
      re: { type: "boolean", default: false },
      "yara-rules": { type: "string" },
      "capa-rules": { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const archivePath = positionals[0];
  if (!archivePath || !values.service) usage();
  const toolsDirs = values.tools ? [values.tools] : [];
  const out = values.out!;
  mkdirSync(out, { recursive: true });

  const { archive, record } = loadArchive(archivePath, values.service!, "manual", values.baseline ?? null);
  new RecordStore(values.records!).save(record);
  const short = shortId(record.imageId);

  const syft = runSyft({ archivePath, archiveFormat: archive.format, outDir: join(out, "sbom", short), toolsDirs, builtinPackages: record.inventory.packages });
  const grype = runGrype({
    archivePath,
    archiveFormat: archive.format,
    sbomPath: syft.sbomPath,
    outDir: join(out, "scans", short),
    toolsDirs,
    threshold: (values.threshold as VulnThreshold) ?? "none",
  });
  const secrets = runGitleaks({ archive, outDir: join(out, "scans", short, "secrets"), toolsDirs });
  const prov = verifyProvenance({ imageId: record.imageId, bundlePath: values.bundle ?? null, publicKeyPath: values["public-key"] ?? null });

  // Optional RE pack: binary analysis, organisation YARA rules, capability indicators.
  const reEnabled = Boolean(values.re) || process.env.RBX_RE === "1";
  let reChecks: CheckResult[] = [];
  if (reEnabled) {
    const scan = materializeFilesystem(archive);
    try {
      const unblob = runUnblob({ scanDir: scan.dir, outDir: join(out, "scans", short, "unblob"), toolsDirs });
      const blint = runBlint({ scanDir: scan.dir, outDir: join(out, "scans", short, "blint"), toolsDirs });
      const yara = runYara({
        scanDir: scan.dir,
        extraDirs: [unblob.extractDir],
        rulesDir: values["yara-rules"] ?? join(process.cwd(), "rules", "yara"),
        outDir: join(out, "scans", short, "yara"),
        toolsDirs,
      });
      const mal = runMalcontent({ scanDir: scan.dir, outDir: join(out, "scans", short, "malcontent"), toolsDirs });
      const capa = runCapa({
        scanDir: scan.dir,
        targets: pickCapaTargets(scan.dir, [
          ...blint.findings.map((f) => ({ file: f.file, severity: f.severity, reason: `blint ${f.ruleId}` })),
          ...mal.findings.map((f) => ({ file: f.file, severity: f.severity, reason: `malcontent ${f.ruleId}` })),
        ]),
        rulesDir: values["capa-rules"] ?? join(process.cwd(), "re-pack", "rules", "capa"),
        outDir: join(out, "scans", short, "capa"),
        toolsDirs,
      });
      reChecks = [unblob.check, blint.check, yara.check, mal.check, capa.check];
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

  const bundle: CheckBundle = {
    imageId: record.imageId,
    service: record.service,
    generatedAt: new Date().toISOString(),
    tools: {
      syft: { version: toolVersion("syft", ["version"], toolsDirs).version, path: null },
      grype: { version: toolVersion("grype", ["version"], toolsDirs).version, path: null },
      conftest: { version: toolVersion("conftest", ["--version"], toolsDirs).version, path: null },
      gitleaks: { version: toolVersion("gitleaks", ["version"], toolsDirs).version, path: null },
    },
    checks: [syft.check, grype.check, secrets.check, prov.check, ...reChecks],
  };
  vulnStore(join(out, "vulns")).save({ imageId: record.imageId, matches: grype.matches, dbBuilt: grype.db.built, dbAgeDays: grype.db.ageDays, threshold: values.threshold ?? "none" });
  mkdirSync(join(out, "secrets"), { recursive: true });
  writeFileSync(join(out, "secrets", `${short}.json`), JSON.stringify({ imageId: record.imageId, findings: secrets.findings }, null, 2) + "\n");

  const base = values.baseline ? new RecordStore(values.records!).get(values.baseline) : undefined;
  const comparison = base ? compareRecords(base, record) : undefined;
  const baseVulns = base ? vulnStore(join(out, "vulns")).get(base.imageId)?.matches ?? null : null;
  const diff = diffVulnerabilities(baseVulns, grype.matches);
  const merged = comparison
    ? mergeFindings(comparison, extraFindings({ diff, secrets: secrets.findings, secretsBlocking: Boolean(values["secret-block"]), dbAgeDays: grype.db.ageDays }))
    : undefined;

  const intent = readDeploymentManifest(values.manifest ?? null);
  const policyInput = buildPolicyInput({
    record,
    bundle,
    comparison: merged,
    vulnDiff: diff,
    vulns: {
      total: grype.matches.length,
      critical: grype.matches.filter((m) => m.severity === "Critical").length,
      high: grype.matches.filter((m) => m.severity === "High").length,
      dbBuilt: grype.db.built,
      dbAgeDays: grype.db.ageDays,
    },
    secrets: secrets.findings,
    deployment: intent ? { environment: "target", imageId: record.imageId, intent } : undefined,
    sbomComponents: (syft.check.facts.components as number | null) ?? null,
    rePack: reEnabled,
  });
  const policyPath = join(out, "policy", `${short}.json`);
  mkdirSync(join(out, "policy"), { recursive: true });
  writeFileSync(policyPath, JSON.stringify(policyInput, null, 2) + "\n", "utf8");
  const policy = runConftest({ inputPath: policyPath, policyDir: values.policies!, outDir: join(out, "scans", short, "policy"), toolsDirs });

  const finalBundle: CheckBundle = { ...bundle, checks: [...bundle.checks, policy.check] };
  new CheckStore(join(out, "checks")).save(finalBundle);

  if (values.json) {
    console.log(JSON.stringify({ record: { imageId: record.imageId, service: record.service }, checks: finalBundle.checks, comparison: merged ?? null, denies: policy.denies, warns: policy.warns }, null, 2));
  } else {
    console.log(`${record.service} ${short} (${record.format})`);
    for (const c of finalBundle.checks) console.log(`  ${c.status.padEnd(7)} ${c.id.padEnd(18)} ${c.tool.name} ${c.tool.version ?? "?"} - ${c.summary}`);
    if (policy.denies.length) {
      console.log("  denied by policy:");
      for (const d of policy.denies) console.log(`    - ${d}`);
    }
    if (policy.warns.length) {
      console.log("  warnings:");
      for (const w of policy.warns) console.log(`    - ${w}`);
    }
  }
  const blocked = finalBundle.checks.some((c) => c.status === "fail") || policy.denies.length > 0;
  if (blocked) process.exitCode = 2;
}


function cmdNpmCheck(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      registry: { type: "boolean", default: false },
      out: { type: "string" },
      popular: { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const dir = positionals[0];
  if (!dir) {
    console.log("usage: rbx npm-check <project-dir> [--registry] [--out FILE] [--popular FILE]");
    process.exit(2);
  }
  const outDir = values.out ?? join(dir, ".rbx");
  runNpmIntegrity({
    projectDir: dir,
    registry: Boolean(values.registry),
    outDir,
    popularListPath: values.popular,
  })
    .then(({ check, findings }) => {
      if (values.json) {
        console.log(JSON.stringify(check, null, 2));
        return;
      }
      console.log(`${check.status.toUpperCase()}  ${check.name}`);
      console.log(`  ${check.summary}`);
      for (const n of check.notes) console.log(`  note: ${n}`);
      if (check.coverage) {
        console.log(`  coverage ${check.coverage.analysed}/${check.coverage.attempted} verified, ${check.coverage.failed.length} blocked, ${check.coverage.skipped.length} not installed`);
      }
      for (const f of findings) console.log(`  [${f.severity}] ${f.ruleId}  ${f.file}\n      ${f.detail}`);
      console.log(`  evidence ${join(outDir, "npm-integrity.json")}`);
    })
    .catch((err: unknown) => {
      console.error(`npm-check failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}

function cmdRepro(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      archive: { type: "string" },
      from: { type: "string", default: "reports/demo/checks" },
      tools: { type: "string" },
      "yara-rules": { type: "string" },
      "capa-rules": { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const findingId = positionals[0];
  if (!findingId || !values.archive) {
    console.log("usage: rbx repro <finding-id> --archive <image.tar> [--from <checks dir|bundle>] [--tools DIR]");
    console.log("");
    console.log("  <finding-id> is the id printed next to a finding: check:rule:file:offset");
    console.log("  exit codes: 0 reproduced, 3 reproduced with drift, 4 not reproduced, 5 cannot run here");
    process.exitCode = 1;
    return;
  }
  const result = runRepro({
    findingId,
    from: values.from!,
    archivePath: values.archive!,
    toolsDirs: values.tools ? [values.tools] : [],
    yaraRulesDir: values["yara-rules"],
    capaRulesDir: values["capa-rules"],
  });
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else for (const line of formatRepro(result)) console.log(line);
  process.exitCode = reproExitCode(result.outcome);
}

function cmdDiff(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      records: { type: "string", default: "records" },
      checks: { type: "string", default: "checks" },
      vulns: { type: "string", default: "vulns" },
      secrets: { type: "string", default: "secrets" },
      service: { type: "string", default: "checkout-api" },
      out: { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const [idA, idB] = positionals;
  if (!idA || !idB) usage();
  const records = new RecordStore(values.records!);
  const base = records.get(idA);
  const cand = records.get(idB);
  if (!base || !cand) {
    console.error(`record not found: ${!base ? idA : idB}`);
    process.exit(1);
  }
  const checks = new CheckStore(values.checks!);
  const vstore = vulnStore(values.vulns!);
  const readSecrets = (imageId: string) => {
    const p = join(values.secrets!, `${shortId(imageId)}.json`);
    return existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as { findings: SecretFinding[] }).findings : undefined;
  };
  const diff = pairDiff({
    base,
    cand,
    baseChecks: checks.get(base.imageId),
    candChecks: checks.get(cand.imageId),
    baseVulns: vstore.get(base.imageId)?.matches,
    candVulns: vstore.get(cand.imageId)?.matches,
    baseSecrets: readSecrets(base.imageId),
    candSecrets: readSecrets(cand.imageId),
    labels: { base: `Release ${shortId(base.imageId)}`, cand: `Release ${shortId(cand.imageId)}` },
  });
  if (values.json) {
    console.log(JSON.stringify(diff, null, 2));
    return;
  }
  console.log(`${diff.baseline.label} -> ${diff.candidate.label}: ${diff.changedCount} field(s) differ (${diff.archiveLabel})`);
  for (const row of diff.rows.filter((r) => r.changed)) console.log(`  ${row.field}: ${row.baseline} -> ${row.candidate}`);
  if (values.out) {
    mkdirSync(join(values.out, ".."), { recursive: true });
    writeFileSync(
      values.out,
      renderDiffPage({
        service: values.service!,
        generatedAt: new Date().toISOString(),
        diff,
        limits: [
          "Fields come from stored records and check bundles; a check that did not run shows as not run or blocked, never as a pass.",
          "Advisory matches are triage items and do not prove exploitability.",
        ],
        top: sortBySeverity(vstore.get(cand.imageId)?.matches ?? []),
      }),
    );
    console.log(`comparison ${values.out}`);
  }
}

function cmdCompare(argv: string[]): void {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: { json: { type: "boolean", default: false } } });
  if (positionals.length < 2) usage();
  const base = loadArchive(positionals[0], "compare", "baseline", null).record;
  const cand = loadArchive(positionals[1], "compare", "candidate", base.imageId).record;
  const cmp = compareRecords(base, cand);
  if (values.json) console.log(JSON.stringify(cmp, null, 2));
  else {
    console.log(`${shortId(base.imageId)} -> ${shortId(cand.imageId)}: ${cmp.verdict}`);
    for (const f of cmp.findings) console.log(`  [${f.severity}] ${f.rule}: ${f.title}`);
    for (const p of cmp.packages.added) console.log(`  added ${p.name}@${p.to} (${p.evidence.map((e) => e.detail).join("; ")})`);
  }
  if (cmp.exitCode === 2) process.exitCode = 2;
}

function cmdDeploy(argv: string[]): void {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { ledger: { type: "string", required: true }, note: { type: "string" }, at: { type: "string" } },
  });
  const [environment, imageId] = positionals;
  if (!environment || !imageId) usage();
  appendDeployment(values.ledger!, { environment, imageId, at: values.at ?? new Date().toISOString(), note: values.note });
  console.log(`recorded ${environment} -> ${shortId(imageId)}`);
}

function cmdStatus(argv: string[]): void {
  const { values } = parseArgs({
    args: argv,
    options: {
      records: { type: "string", default: "records" },
      ledger: { type: "string", default: "deployments.json" },
      service: { type: "string", default: "checkout-api" },
      out: { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const store = new RecordStore(values.records!);
  const records = store.all();
  const deployments = loadDeployments(values.ledger!);
  const envs = evaluateEnvironments(deployments, records, ["staging"]);
  if (values.json) {
    console.log(JSON.stringify({ environments: envs, records: [...records.values()].map((r) => ({ imageId: r.imageId, service: r.service, revision: r.config.sourceRevision, baseline: r.baselineImageId })) }, null, 2));
  } else {
    for (const e of envs) console.log(`${e.environment}: ${shortId(e.imageId) || "none"} -> archive diff ${e.verdict}; remediation ${e.remediation.status} (${e.remediation.detail})`);
  }
  if (values.out) {
    const html = buildReport(values.service!, "stored records", records, deployments, new Date().toISOString(), "records on disk");
    mkdirSync(join(values.out, ".."), { recursive: true });
    writeFileSync(values.out, html);
    console.log(`report ${values.out}`);
  }
}

function cmdDashboard(argv: string[]): void {
  const { values } = parseArgs({
    args: argv,
    options: {
      records: { type: "string", default: "records" },
      checks: { type: "string", default: "checks" },
      vulns: { type: "string", default: "vulns" },
      secrets: { type: "string", default: "secrets" },
      ledger: { type: "string", default: "deployments.json" },
      service: { type: "string", default: "checkout-api" },
      out: { type: "string", default: "dashboard.html" },
      "secret-block": { type: "boolean", default: false },
    },
  });
  const records = new RecordStore(values.records!).all();
  const bundles = new CheckStore(values.checks!).all();
  const vstore = vulnStore(values.vulns!);
  const vulnData = new Map([...records.keys()].map((id) => [id, vstore.get(id)]).filter((e): e is [string, NonNullable<ReturnType<typeof vstore.get>>] => Boolean(e[1])));
  const secrets = new Map<string, SecretFinding[]>();
  for (const id of records.keys()) {
    const p = join(values.secrets!, `${shortId(id)}.json`);
    if (existsSync(p)) secrets.set(id, (JSON.parse(readFileSync(p, "utf8")) as { findings: SecretFinding[] }).findings);
  }
  const deployments = loadDeployments(values.ledger!);
  const environments = evaluateEnvironments(deployments, records, ["staging"]);
  const input: DashboardInput = {
    service: values.service!,
    generatedAt: new Date().toISOString(),
    releases: dashboardReleasesFrom({ records, bundles, vulnData, secrets, secretsBlocking: Boolean(values["secret-block"]) }),
    environments,
    deployments,
    tools: Object.fromEntries(
      ["syft", "grype", "conftest", "gitleaks"].map((t) => [t, { version: toolVersion(t, t === "conftest" ? ["--version"] : t === "syft" ? ["version"] : ["version"], []).version, path: null }]),
    ),
    limits: [
      "This dashboard renders stored records; it does not re-scan anything.",
      "A check that is missing from a record was not run, and is shown as not run rather than as a pass.",
      "Deployment entries are whatever the local ledger holds; no cluster state was read.",
    ],
  };
  const html = renderDashboard(input);
  mkdirSync(join(values.out!, ".."), { recursive: true });
  writeFileSync(values.out!, html);
  console.log(`dashboard ${values.out}`);
}

function cmdPipeline(argv: string[]): void {
  const { values } = parseArgs({
    args: argv,
    options: {
      out: { type: "string", default: "pipeline-out" },
      tools: { type: "string" },
      policies: { type: "string", default: "policies" },
      threshold: { type: "string", default: "none" },
      "secret-block": { type: "boolean", default: false },
      re: { type: "boolean", default: false },
      "yara-rules": { type: "string" },
      "capa-rules": { type: "string" },
      "capa-max-binaries": { type: "string" },
      "npm-project": { type: "string", multiple: true },
      "unblob-max-files": { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const result = runPipeline({
    outDir: values.out!,
    toolsDirs: values.tools ? [values.tools] : [],
    policiesDir: values.policies!,
    vulnThreshold: (values.threshold as VulnThreshold) ?? "none",
    secretsBlocking: Boolean(values["secret-block"]),
    rePack: Boolean(values.re) || process.env.RBX_RE === "1",
    yaraRulesDir: values["yara-rules"],
    capaRulesDir: values["capa-rules"],
    capaMaxBinaries: values["capa-max-binaries"] ? Number(values["capa-max-binaries"]) : undefined,
    unblobMaxFiles: values["unblob-max-files"] ? Number(values["unblob-max-files"]) : undefined,
    npmProjects: (values["npm-project"] ?? []).map((spec) => {
      const [project, label] = spec.split("=");
      return { project: project!, label: label ?? project! };
    }),
  });
  const summary = {
    images: result.images,
    releases: result.releases.map((r) => ({ label: r.label, imageId: r.record.imageId, gate: r.gate, checks: r.bundle.checks.map((c) => `${c.id}:${c.status}`), denies: r.denies.length, warns: r.warns.length })),
    environments: result.environments.map((e) => ({ environment: e.environment, imageId: e.imageId, remediation: e.remediation.status })),
    provenanceControls: result.provenanceControls,
    overrideScenario: result.overrideScenario,
    tools: result.tools,
    files: result.files,
  };
  if (values.json) console.log(JSON.stringify(summary, null, 2));
  else {
    for (const r of result.releases) {
      console.log(`${r.label.padEnd(10)} ${shortId(r.record.imageId)}  gate=${r.gate.decision.padEnd(6)} ${r.bundle.checks.map((c) => `${c.id}:${c.status}`).join(" ")}`);
    }
    for (const e of result.environments) console.log(`env ${e.environment}: ${shortId(e.imageId)} remediation=${e.remediation.status}`);
    console.log(`dashboard ${result.files.dashboard}`);
    console.log(`pipeline  ${result.files.pipeline}`);
  }
}

function cmdDemo(argv: string[]): void {
  const { values } = parseArgs({ args: argv, options: { out: { type: "string", default: "reports" } } });
  const out = values.out!;
  const fixtureDir = join(out, "fixtures");
  const recordsDir = join(out, "records");
  const ledgerPath = join(out, "deployments.json");
  mkdirSync(out, { recursive: true });
  const fixtures = buildFixtures(fixtureDir);
  const npmProjects = buildNpmProjects(fixtureDir);
  const store = new RecordStore(recordsDir);

  const a = loadArchive(fixtures.a, "checkout-api", "fixture-set-1", null, "2026-12-20T09:30:00Z").record;
  store.save(a);
  const b = loadArchive(fixtures.b, "checkout-api", "fixture-set-1", a.imageId, "2026-12-20T09:50:00Z").record;
  store.save(b);
  const c = loadArchive(fixtures.c, "checkout-api", "fixture-set-1", a.imageId, "2026-12-20T10:10:00Z").record;
  store.save(c);

  appendDeployment(ledgerPath, { environment: "staging", imageId: b.imageId, at: "2026-12-20T10:00:00Z", note: "mock deploy: candidate B" });
  const phase1Ledger = join(out, "deployments-phase1.json");
  writeFileSync(phase1Ledger, readFileSync(ledgerPath));
  const records = store.all();
  const method = "npm lockfile + dpkg status reader built into this tool (core demo, no external tools)";
  writeFileSync(join(out, "report-phase1.html"), buildReport("checkout-api", "fixture-set-1", records, loadDeployments(phase1Ledger), "2026-12-20T10:05:00Z", method));

  appendDeployment(ledgerPath, { environment: "staging", imageId: c.imageId, at: "2026-12-20T10:20:00Z", note: "mock corrective rollout: candidate C" });
  writeFileSync(join(out, "report.html"), buildReport("checkout-api", "fixture-set-1", records, loadDeployments(ledgerPath), "2026-12-20T10:25:00Z", method));

  const summary = {
    service: "checkout-api",
    images: { A: a.imageId, B: b.imageId, C: c.imageId },
    comparisons: { "A-vs-A": compareRecords(a, a).verdict, "A-vs-B": compareRecords(a, b).verdict, "A-vs-C": compareRecords(a, c).verdict },
    environmentsPhase1: evaluateEnvironments(loadDeployments(phase1Ledger), records, ["staging"]).map((e) => ({ environment: e.environment, imageId: e.imageId, verdict: e.verdict, remediation: e.remediation })),
    environmentsPhase2: evaluateEnvironments(loadDeployments(ledgerPath), records, ["staging"]).map((e) => ({ environment: e.environment, imageId: e.imageId, verdict: e.verdict, remediation: e.remediation })),
    reports: [join(out, "report-phase1.html"), join(out, "report.html")],
  };
  writeFileSync(join(out, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
  console.log(JSON.stringify(summary, null, 2));
}

const [command, ...rest] = process.argv.slice(2);
switch (command) {
  case "inspect": cmdInspect(rest); break;
  case "checks": cmdChecks(rest); break;
  case "compare": cmdCompare(rest); break;
  case "diff": cmdDiff(rest); break;
  case "deploy": cmdDeploy(rest); break;
  case "status": cmdStatus(rest); break;
  case "dashboard": cmdDashboard(rest); break;
  case "pipeline": cmdPipeline(rest); break;
  case "demo": cmdDemo(rest); break;
  case "repro": cmdRepro(rest); break;
  case "npm-check": cmdNpmCheck(rest); break;
  default: usage();
}
