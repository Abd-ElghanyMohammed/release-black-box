# Release Black Box

**Offline release evidence for a container image.** Point it at an image archive and it tells you
what shipped, what changed against the approved baseline, what the scanners found, and which exact
image digest reached an environment. It reads the image as a file: nothing is pulled, built, run,
deployed or published, and no company system is contacted.

![The dashboard: releases, environments, and the gate decision with its reasons](docs/img/dashboard-desktop.png)

![What each reverse-engineering check actually found: rule, target, severity, and the ATT&CK ids that belong to that rule](docs/img/re-findings.png)

<img src="docs/img/dashboard-mobile-390.png" width="390" alt="The same page at 390 px: each check becomes a card and keeps its labels">

*The same report at 1280 px and at 390 px. Click any check row to open its evidence: the exact
command line, the rules hash, the coverage, and the check's own notes.*

**[Open the sample report →](samples/dashboard.html)** (a single static file, no server, no
network; `samples/compare.html` and `samples/report.html` are the other two views). These are real
output from the run in this repository, with machine-specific paths normalised for publication -
the note at the top of each file says so, and no status, count or finding was changed.

## What this proves

1. **A verdict you can defend.** Every check records its own tool, version, inputs, outputs and
   coverage. A check that could not run says `blocked` or `skipped` with a reason; nothing in the
   product converts a missing check into a pass, and the release rules treat it as unmet.
2. **Evidence per finding.** A finding carries the rule id, the file, the offset or address, the
   tool and rules version, and the sha256 of the input. The same facts are exposed to Rego, so a
   finding can be a policy rule instead of a paragraph.
3. **A decision, not a vibe.** The gate is a policy outcome with its reasons printed next to it,
   and the wording never claims more than it measured: "differences, none blocking" is not "safe",
   and an advisory match is a triage item, not proof of exploitability.

## How it is put together

```
 docker save tar  ─┐
 OCI layout tar   ─┴─►  archive reader (no daemon, no network, nothing executed)
                              │
              ┌───────────────┼────────────────┐
              ▼               ▼                ▼
        inventory         identity         files + diff
     lockfile · dpkg     config.User     whiteouts · hashes · modes
              └───────────────┼────────────────┘
                              ▼
                   normalized release record
                              │
   ┌──────────┬───────────────┼───────────────┬──────────────────┐
   ▼          ▼               ▼               ▼                  ▼
  Syft      Grype         Gitleaks       provenance        RE pack (optional)
 (SBOM)   (advisories)     (secrets)      (DSSE)      blint · YARA-X · capa · unblob
   └──────────┴───────────────┼───────────────┴──────────────────┘
                              ▼
                     Rego rules (Conftest)
                              ▼
        gate decision  ──►  dashboard.html · compare.html · report.html
                            (static files, open with a double-click)
```

## Run it in one command

Windows: unzip, then **double-click `run.cmd`**. With no arguments it checks for Node.js, offers
to install it (and Python) with winget, refreshes PATH in the same window, installs the optional
scanners, runs the demo and the pipeline with no further prompts, and opens the dashboard in your
browser. `run.cmd doctor` prints the environment and changes nothing; `run.cmd <command>` passes a
command straight through.

macOS/Linux: `node scripts/rbx.mjs demo` (Node 20 or newer is the only requirement; `dist/` ships
in the archive so there is no build step).

A good first run shows three things: how many images were inspected with their user, packages and
advisories; every check that could not run printed as blocked with a reason; and a `report.html`
that opens in a browser with no server and no network.

## What it does not do

- It does not build, pull, run or deploy an image. No daemon is needed, and none is contacted.
- It is not connected to a registry, a CI system, a cluster or an account. The deployment ledger is
  a local JSON file written by the demo.
- A blocked check is not a clean check. malcontent is blocked in this build: upstream publishes no
  binary, so its adapter is written to the documented interface and never run against the real
  tool. The dashboard says so on the row.
- The synthetic fixtures are for demonstration. The real-image numbers in `reports/` come from
  `library/alpine:3.20`, a public base image.

## What it answers

1. What is inside this image archive (packages, files, layers, whiteouts)?
2. What is the configured default runtime identity, and does a deployment manifest ask for a different one?
3. What changed against the approved baseline, and which layer introduced it?
4. Which known advisories match the packages, against which database snapshot, and what is new versus the baseline?
5. Are there credential patterns inside the image files, without ever storing the candidate value?
6. Does a provenance statement cover this exact artifact, and does its signature verify?
7. Do the team's own release rules pass, and what is the gate decision?
8. Which exact image ID is recorded in an environment, and is a remediation actually verified?

## Layout

```
src/tar.ts             dependency-free ustar reader/writer (no extraction to disk)
src/archive.ts         archive readers: docker-save and OCI image layout, whiteouts, final filesystem view
src/inventory.ts       built-in package inventory: npm lockfile + dpkg status
src/model.ts           release record: config facts, packages with layer evidence, file manifest
src/analyze.ts         baseline comparison, findings, verdict, environment/remediation status
src/store.ts           local record store + deployment ledger (JSON)
src/report.ts          per-release HTML report
src/reportbuild.ts     report assembly shared by the CLI and the pipeline
src/dashboard.ts       release evidence dashboard (all releases, checks, rules, gate)
src/policyinput.ts     normalized document the Rego policies evaluate
src/deployconfig.ts    deployment manifest reader (image, runAsUser, runAsNonRoot only)
src/pipeline.ts        simulated CI/release flow + its HTML page
src/fixtures.ts        synthetic images: docker-save and OCI, secrets image, manifests
src/cli.ts             inspect / checks / compare / deploy / status / dashboard / pipeline / demo
src/checks/model.ts    one normalized check record
src/checks/run.ts      tool discovery, versions, process runner
src/checks/syft.ts     SBOM (CycloneDX) + cross-check against the built-in inventory
src/checks/grype.ts    advisory matching + database snapshot facts
src/checks/gitleaks.ts credential scan with allow-list redaction and a leak self-check
src/checks/materialize.ts  safe temporary extraction for the file scanner
src/checks/conftest.ts release rules over the normalized document
src/checks/provenance.ts   offline DSSE/in-toto verification + synthetic signing
src/checks/store.ts    check bundles, scan data, vulnerability diffs, merged findings
policies/rbx.rego      the release rules
test/                  32 tests (node:test), 4 of them exercise the external tools
scripts/pull-image.py  dev-only: pull a public image into OCI + docker-save archives
scripts/rbx.mjs        cross-platform runner: doctor / demo / pipeline / inspect / save-image / docker
run.cmd, run.ps1       Windows entry points
Dockerfile             Node 22 + the four pinned tools, advisory database fetched once
GETTING-STARTED.md     first-run guide
```

## Run it (one command, Windows/macOS/Linux)

Runtime needs Node 20+ and nothing else. `dist/` is included, so no build is required.

```bash
run.cmd doctor          # Windows: what is installed, what is blocked
run.cmd demo            # core proof, no external tools
run.cmd pipeline        # full chain with the scanners, if installed
run.cmd docker          # build the container and run the pipeline inside it
```

On macOS/Linux the same commands are `node scripts/rbx.mjs <command>`. `GETTING-STARTED.md` is
the first-run guide for Windows, including where to get the four tools and what needs Docker.

The CLI underneath is unchanged:

```bash
node dist/src/cli.js demo --out reports/demo-core      # core proof, no external tools
node dist/src/cli.js pipeline --out reports/demo --tools ./tools/bin --policies policies
```

To rebuild from source: `npm install && npm run build` (needs `@types/node` once), then
`npm test` (`RBX_TOOLS=./tools/bin npm test` to include the tool-backed tests).

External tools are looked up on `PATH` or in `--tools DIR`:
[Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype),
[Conftest](https://github.com/open-policy-agent/conftest),
[Gitleaks](https://github.com/Gitleaks/gitleaks). If one is missing, its check is recorded
as **blocked** with the reason, and the rules that require it fail. A missing tool never
becomes a pass.

## In CI, and as a live demo

`.github/workflows/release-evidence.yml` runs the whole thing on two real public images
(`alpine:3.19` as the baseline, `alpine:3.20` as the candidate), exports them with `docker save`,
runs the checks, builds the dashboard and uploads it as the `release-evidence` artifact. The work
itself lives in `scripts/ci-run.sh`, which you can run locally - it is the same code path:

```bash
RBX_TOOLS=tools/bin bash scripts/ci-run.sh alpine:3.20 alpine:3.19
# or, without Docker, on archives you already have:
RBX_ARCHIVE=image.tar RBX_ARCHIVE_BASELINE=previous.tar bash scripts/ci-run.sh
```

A blocked release exits 2 (that is the artifact talking, not a crash). Set `FAIL_ON_BLOCK=1` to
make the job fail on a blocking decision.

For a link you can send someone: `Dockerfile.demo` serves the published samples read-only, and
`render.yaml` deploys it on Render's free tier. The image needs no build step and no secrets - it
is `node:22-alpine` plus `dist/`, `scripts/` and `samples/` (about 700 KB on top of the base
image), listening on `$PORT` (8080), with `/` as the health check. `node scripts/rbx.mjs serve
--dir samples` does the same on any machine with Node, with no dependencies and no network.

## Commands

```bash
rbx inspect <archive> --service NAME --records DIR [--baseline IMAGE_ID]
rbx checks  <archive> --service NAME --out DIR [--tools DIR] [--policies DIR]
            [--baseline IMAGE_ID] [--threshold none|critical|high] [--manifest FILE]
            [--bundle FILE --public-key FILE] [--secret-block]
rbx compare <baseline.tar> <candidate.tar>
rbx deploy  <environment> <imageId> --ledger FILE [--note TEXT]
rbx status  --records DIR --ledger FILE [--out report.html]
rbx dashboard --records DIR --checks DIR --vulns DIR --secrets DIR --ledger FILE --out dashboard.html
rbx checks  <archive> --service NAME --out DIR --re [--yara-rules rules/yara]
rbx pipeline --out DIR [--tools DIR] [--policies DIR] [--threshold ...] [--secret-block]
            [--re] [--yara-rules DIR]
rbx demo --out DIR
rbx diff <imageIdA> <imageIdB> --records DIR [--checks DIR] [--vulns DIR] [--secrets DIR] [--out compare.html]
rbx repro '<finding-id>' --archive IMG.tar --from DIR [--tools DIR] [--capa-rules DIR] [--yara-rules DIR]
```

Archives may be `docker save` tars or OCI image layout tars. `inspect` and `checks` exit 2
when the artifact is blocked, so either can sit in CI as an advisory gate.

## Optional RE pack (v0.3)

Binary analysis, organisation YARA rules and capability indicators are the heavy part of the
chain, so they ship as a separate optional pack (`re-pack/`) instead of inside the base CLI. The
base CLI stays one Node binary; without the pack the three checks are recorded as `absent`, the
policy document says `re_pack: false`, and the rules that need them do not run.

```bash
rbx checks  image.tar --service checkout-api --out out/checks --tools ./tools/bin --re --yara-rules rules/yara
rbx pipeline --out out/demo --tools ./tools/bin --policies policies --re --yara-rules rules/yara
```

| Check | Tool | Status in this build |
| --- | --- | --- |
| `unblob-unpack` | unblob 26.6.4 | real run: 3 containers unpacked, each extraction recorded with its handler |
| `blint-binaries` | blint 4.2.0 | real run: analysed 1 of 1 unit, reported its findings |
| `yara-rules` | YARA-X 1.25.0 | real run: rule-file sha256 recorded, matches reported per file |
| `capa-capabilities` | capa 10.0.0 | real run: 1 binary, rules sha256 `1fedb0f3ee97e3b1` (1,059 files), ATT&CK and MBC ids per finding |
| `malcontent-capabilities` | malcontent | **blocked**: no Linux release binary upstream, adapter never run against the real tool |

Each of the five obeys the same contract as every other check: status is one of
`pass`/`fail`/`skipped`/`blocked`/`error` **with a coverage count**, and every finding carries the
rule id, file path, offset or address (null when the tool reports only a file), the tool and rules
version, and the sha256 of the input. The same facts appear in the Rego input as
`input.checks.binaries`, `input.checks.yara` and `input.checks.capabilities`, so a finding can be
written as a rule instead of prose.

### Reproducing a finding

Every finding in the dashboard carries a one-line command under it. It re-runs that one check
against that one archive and diffs the result against what the report recorded:

```bash
rbx repro 'capa-capabilities:get hostname:app/bin/checkout-agent:-' \
  --archive reports/demo/fixtures/checkout-api-secrets.tar \
  --from reports/demo/checks --capa-rules re-pack/rules/capa
```

The id is `<check>:<rule>:<file>:<offset|->`, exactly as printed in the report. Exit codes:
`0` reproduced, `3` drift, `4` the check ran and the finding was not there, `5` it cannot be run
here. Drift is reported field by field - tool version, rules version, advisory DB age, input
sha256, severity, offset, archive image id - so a difference is named rather than averaged away.

If the tool that produced the finding is not installed, the command says so ("cannot reproduce
here: capa is not installed on this machine"), leaves the finding as reported, and exits 5. It
never reports a pass it did not earn.

## Package integrity

Dependency confusion, typosquatting and a hijacked maintainer all leave the same trace: a package
that is not the one the registry published. This check reads `package-lock.json` and `node_modules`
and says which packages it could actually verify.

```bash
rbx npm-check <project-dir>                 # offline, default: no network at all
rbx npm-check <project-dir> --registry      # opt-in: compares against the published integrity
```

Offline it reports: a lockfile entry with no integrity value, a `resolved` URL that is not
`registry.npmjs.org` (a mirror, a git URL, a file path), an installed version that differs from the
pinned one, a package installed in `node_modules` that the lockfile never pinned, a package running
`preinstall`/`install`/`postinstall` (flagged separately and at lower severity, because that is where
a payload goes), and a name that is one or two edits from a popular package (on the shipped list in
`data/popular-npm-packages.txt`).

An unpacked `node_modules` cannot produce a tarball hash, so offline the tarball comparison is
counted as **blocked**, never as verified, and coverage reads `N of N verified` with the blocked and
not-installed counts beside it.

`--registry` is the only network step in the whole tool and is off unless asked for. It fetches
`dist.integrity` for each `package@version` and compares it with the lockfile; a difference is
`NPM_REGISTRY_MISMATCH` at critical, a package the registry has never published is
`NPM_REGISTRY_UNKNOWN`. The dashboard states which mode ran in the block heading, so a reader can
tell a network run from an offline one.

The compare view gained three rows for the same reason: `Binary findings (blint)`, `YARA matches`
and `Capability findings (malcontent)`, so a binary that changed between two releases shows up as
a binary delta and not only as "files changed".

`re-pack/README.md` has the install steps for Linux, macOS and Windows, and `re-pack/manifest.json`
pins the tool versions, the binary hashes and the rule-file hash that were actually used here.

## Check semantics

| Status | Meaning |
| --- | --- |
| pass | the check ran and produced a result within its configured threshold |
| fail | the check ran and crossed its threshold (or a rule denied the release) |
| blocked | the check could not run (tool missing, database unavailable, bundle absent); the fact is unknown |
| error | the tool ran but produced unusable output |
| absent | the check was not requested for this artifact |

Every check record carries the tool name and version read from the binary, the exact command,
its inputs and outputs with hashes, its facts, its evidence and its limits.

## Diff rules (core, no external tools)

| Rule | Severity | Meaning |
| --- | --- | --- |
| RBX-IDENTITY-ROOT | blocking | configured default user became root while the baseline was non-root |
| RBX-IDENTITY-CHANGE | advisory | default user changed to another non-root user |
| RBX-PKG-ADDED / VERSION / REMOVED | advisory | package inventory differs from the approved baseline |
| RBX-ENTRYPOINT-CHANGE | advisory | entrypoint or cmd changed |
| RBX-ENV-CHANGE | info | environment variable names changed (values not printed) |
| RBX-PROVENANCE-MISMATCH | info | source revision label differs from the baseline (expected for a new build) |
| RBX-VULN-NEW / VULN-FIXED | advisory / info | advisory matches added or dropped versus the baseline scan |
| RBX-VULN-DB-STALE | info | the advisory database is more than 7 days old |
| RBX-SECRET-EXPOSED | advisory (blocking with `--secret-block`) | credential pattern match inside the image files |
| RBX-NO-INVENTORY | advisory | no package source found |

## Release rules (Conftest / Rego)

`deny`: root default with no verified non-root override, no inventory at all, SBOM check not
passed, unresolved blocking baseline difference. `warn`: root default with a manifest
override (intent, not enforcement), advisory check blocked, stale database, new advisories,
credential matches, provenance not verified, SBOM-only inventory.

## Redaction design (credentials)

Gitleaks scans a temporary copy of the image files. The stored finding is rebuilt from an
allow-list: rule ID, description, image-relative path, line range, entropy. `Secret`, `Match`,
`Line`, `Fingerprint`, `Commit`, `Author`, `Email`, `Date` and `Message` are never copied. The
raw report is deleted inside the check, and the stored payload is then searched for every
candidate value the scanner reported; if one survived, the findings are discarded and the
check errors instead of writing them. No value is validated against any service.

## Provenance scope (reduced, and said plainly)

`verifyProvenance` checks a DSSE envelope over an in-toto statement: the signature against a
**pinned local public key**, and the statement's subject digest against the record's image ID.

What that proves: the bundle in front of you matches this exact artifact, and it was signed by the
key committed in `keys/rbx-demo-public.pem`. What it does not prove: **who** built it. There is no
Fulcio identity, no Rekor transparency log and no public trust root here, so a "pass" is a
statement about a pinned key, not about an identity. The private half of the demo key is committed
on purpose and labelled as such - anyone with this repository can sign with it.

The demo also runs negative controls (a bundle signed for one release verified against another,
and an edited payload) so that a pass means the verifier actually verifies, not that it always
says yes.

## Verified against real artifacts

- `library/alpine:3.20` pulled by `scripts/pull-image.py` into both an OCI layout and a
  `docker save` layout. Both readers report the same config digest
  `sha256:bf8527eb…a731`, the same 87 regular files (421 filesystem entries including
  symlinks) and the same config facts. Syft found 15 apk packages where the built-in reader
  finds 0, which is the gap the SBOM closes.
- No Docker daemon exists in this environment, so `docker load` of these archives is
  **unverified**. The docker-save reader is checked against the documented layout and
  cross-checked with Python's `tarfile`; the OCI reader is checked against a real registry
  artifact.

## Honest limits

- Identity is the **configured default** (`config.User`). A manifest override is read from a
  supplied Kubernetes manifest with a small line scanner, and it is intent, not enforcement.
- The built-in inventory understands npm lockfiles and dpkg status only. Syft covers the rest
  when it is installed; the cross-check reports where the two disagree.
- Syft reports a lockfile package only when the matching `node_modules` directory exists in the
  image, so its SBOM describes what is installed, not only what is declared.
- A vulnerability match is a triage item: it does not prove the code path is reachable.
- The deployment ledger is a local JSON file. No pipeline, registry or cluster was contacted.
- Fixtures are synthetic. The only real artifact exercised is a public base image.

## Next steps (not built here)

1. Run read-only in one internal CI job, advisory only, before any enforcement.
2. Read the real deployment manifests (Kubernetes API or GitOps repo) instead of a supplied file.
3. Verify provenance against a real Sigstore trust root (`gh attestation verify` with a
   pre-fetched bundle and trusted root).
4. Keep one advisory database snapshot per comparison and record its age in the gate policy.

## Reading further

- [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) - one image, start to finish, with real commands and
  captured output. Written for someone who has done a first year of security and wants to see how
  the pieces fit.
- [`GETTING-STARTED.md`](GETTING-STARTED.md) - first run on Windows, including what each result
  means and what to do when something fails.
- [`re-pack/README.md`](re-pack/README.md) - the optional scanners: what each one reads, what it
  cannot tell you, and how to install it.

## License

MIT - see [LICENSE](LICENSE). The capa rules under `re-pack/rules/capa` are vendored from
[mandiant/capa-rules](https://github.com/mandiant/capa-rules) and keep their own licence.
