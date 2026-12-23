# Release Black Box — one image, start to finish

This is a complete walkthrough on a single real image. Every command below was run on a Linux
machine with Node 22.24.0, Syft 1.58.0, Grype 0.124.0, Conftest 0.71.1 and Gitleaks 8.30.1. The
outputs are copied from that run, with only genuinely repetitive parts trimmed, and each trim is
marked. On Windows the commands are the same through `run.cmd`; where that differs it is said so.

Paths like `/tmp/walk` are where this run happened; on your machine use any folder you like.

The image is `library/alpine:3.20` from Docker Hub, pulled once through the registry API by a
small dev-only script in the project (`scripts/pull-image.py`). It is a real public image, not a
fixture. Later in the walkthrough we also make one "next release" of it by adding a single file,
so you can see a comparison and a decision.

Total wall time for everything below: about 30 seconds of compute.

---

> **Updated for v0.3 (2026-12-23).** Two things in this document changed after it was first
> written. The optional RE pack adds five more checks to the same contract (`unblob-unpack`,
> `blint-binaries`, `yara-rules`, `malcontent-capabilities`, `capa-capabilities`), so the captured
> `checks` output below shows the five core checks of v0.2 rather than all ten; run
> `--re --yara-rules rules/yara` to see the rest. And the synthetic demo fixtures gained a real
> ELF binary and a nested archive, so their image digests are different from any printed in an
> earlier draft. Every digest in this document is from a real alpine image pulled from Docker Hub,
> not from the fixtures, so the numbers here still match a re-run on the same image.

## 0. What the tool is, in one paragraph

Release Black Box reads a container image **as a file** and answers a narrow question: *what is
inside this artifact, what changed against the version we approved, and does it pass our own
rules?* It never runs the image, never pulls from a registry, never talks to a cluster, and never
sends anything anywhere. It writes local files: a JSON record per image, a JSON bundle of checks
per image, and three HTML pages you open in a browser.

That narrowness is the point. It does not scan your source code, it does not watch a running
container, and it does not prove an image is safe. It gives you evidence about an artifact and a
decision you can defend.

---

## 1. Step 0 — see what this machine can do

```
$ node scripts/rbx.mjs doctor
Release Black Box - environment check
  Node.js             22.24.0               ok
  Platform            linux 7.3.4           info
  Docker              not found             not installed: the Docker path is unavailable
  syft                1.58.0                ok
  grype               0.124.0               ok
  conftest            0.71.1                ok
  gitleaks            8.30.1                ok
  Built tool (dist/)  present               ok
  Grype database      default cache         run `grype db update` once to match advisories

Nothing was installed or changed. A blocked check is reported as blocked in every report; it is
never counted as a pass.
```

What each line means, and why it matters:

- **Node.js** must be 20 or newer. Everything is plain Node; there is no build step to run unless
  you change the TypeScript source.
- **Docker** is the only line that can be "not installed" and still leave the tool useful. Without
  Docker you cannot *export* an image, but you can inspect any archive someone gives you. On this
  machine there is no daemon at all, so every Docker step below is marked blocked rather than
  pretended.
- **The four tools** are the external scanners. If one is missing, its check reports **blocked**
  with the reason, and the release rules that require it fail. This is deliberate: a missing tool
  must never look like a clean scan.
- **Grype database** is the advisory snapshot. `grype db update` once, then scans work offline.

On Windows this is `run.cmd doctor`. The JSON form, `run.cmd doctor --json`, is what the test
suite uses.

---

## 2. Step 1 — get the image into a file

The tool has exactly two input forms, and both are files:

| Form | What it is | Where it comes from |
| --- | --- | --- |
| `docker save` archive | `manifest.json` + config JSON + layer tars | `docker save -o image.tar name:tag` |
| OCI image layout | `index.json` + `blobs/sha256/…` | BuildKit, podman, `skopeo copy`, `docker buildx --output type=oci` |

A **live image** (one already loaded in Docker) is not an input form. You convert it first with
`docker save`, which only reads the image: it does not start a container.

For this walkthrough the pull is done by the dev helper, which talks to the registry the way
Docker would:

```
$ python3 scripts/pull-image.py library/alpine 3.20 /tmp/real-image
{
  "source": "library/alpine:3.20",
  "registry": "registry-1.docker.io",
  "config_digest": "sha256:bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731",
  "config_size": 612,
  "layer_digests": ["sha256:25f1d6b1951ac8eb3740558fe94cb83d377bdadf95fd9f98b50d2e1b96130471"],
  "diff_ids": ["sha256:08bc4e534116aa76b16015484b82eac51f9a593416feae9296c8a2d4bb7aa4a2"],
  "config_user": "",
  "architecture": "amd64",
  "os": "linux",
  "file_count": 87,
  "pulled_at": "2026-12-22T21:07:26Z"
}
```

Two facts to keep: the **config digest** `bf8527eb…a731` is the image's identity for everything
that follows, and `config_user` is an **empty string**, which in the OCI spec means "root". The
script also computed the file count independently in Python (87 regular files) so we have
something to check the tool against later.

It wrote two archives of the same image, one in each format. That is the next experiment.

---

## 3. Step 2 — inspect the OCI layout

```
$ node dist/src/cli.js inspect /tmp/real-image/alpine-oci.tar --service alpine --records /tmp/walk/records
inspected alpine-oci.tar
  image      sha256:bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731
  format     oci-layout (library/alpine:3.20)
  service    alpine (fixture alpine-3.20, 1 layers)
  user       <implicit root> (root)
  packages   0 from no source
  record     /tmp/walk/records/bf8527eb…a731.json
```

Line by line:

- **image** is the SHA-256 of the image config blob. That is the same value `docker images` shows
  as the image ID, and it is the key every record, check bundle and deployment entry uses. Two
  archives of the same image always produce the same value, whatever their format.
- **format** tells you which of the two readers handled it, and the repo tag came from the OCI
  annotation `org.opencontainers.image.ref.name`.
- **user** is the configured default user from the image config. Alpine sets none, so the value is
  an empty string, and the tool names that `<implicit root>` rather than pretending the field is
  blank. This is a *config default*, not the effective user at runtime; a Kubernetes
  `securityContext` can override it, which is why the rules treat an override separately.
- **packages 0 from no source** is the honest result, not a bug: the built-in reader understands
  npm lockfiles and dpkg status, and Alpine uses `apk`. This is exactly the gap Syft fills, and
  you will see it filled in step 5.
- **record** is the JSON file just written. Open it and you get the full file manifest (421
  filesystem entries, 87 of them regular files), the config facts, the layer history, and the
  archive hash.

Nothing was extracted, executed or mounted. The archive was parsed in memory.

---

## 4. Step 3 — the same image, different archive format

```
$ node dist/src/cli.js inspect /tmp/real-image/alpine-docker-save.tar --service alpine --records /tmp/walk/records-save
inspected alpine-docker-save.tar
  image      sha256:bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731
  format     docker-save (library/alpine:3.20)
  user       <implicit root> (root)
  packages   0 from no source
```

Same identity, same facts, different container format. If the reader had a format-specific bug,
this is where it would show: the image ID would differ or the file count would change. It does
not. (The test suite asserts this too, including for a compressed `docker save` archive whose
layers are `.tar.gz`, and for a multi-arch OCI index where the amd64 and arm64 entries differ.)

---

## 5. Step 4 — make a "next release" and compare it

To see a real comparison we need a second artifact. The dev script adds one file to the real
image and rebuilds the config the way a real build would:

```
$ python3 scripts/make-variant.py /tmp/real-image/alpine-oci.tar /tmp/real-image/alpine-variant-oci.tar
{
  "path": "/tmp/real-image/alpine-variant-oci.tar",
  "imageId": "sha256:c9d6c81d1d5d604f926f97dcf4a74d607017e05c70f29c19de441f79639a7c15",
  "layers": 2
}
```

It adds `/etc/rbx-demo-release.conf`, appends a diff_id, adds a history entry and changes the
revision label. The base layer is reused byte for byte, so the only differences are the ones we
made.

Now inspect it **against the approved baseline**:

```
$ node dist/src/cli.js inspect /tmp/real-image/alpine-variant-oci.tar --service alpine \
    --records /tmp/walk/records --fixture alpine-variant \
    --baseline sha256:bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731
inspected alpine-variant-oci.tar
  image      sha256:c9d6c81d1d5d604f926f97dcf4a74d607017e05c70f29c19de441f79639a7c15
  format     oci-layout (rbx-demo/alpine:variant-2)
  service    alpine (fixture alpine-variant, 2 layers)
  user       <implicit root> (root)
  packages   0 from no source
  verdict    attention (3 finding(s))
    [info] RBX-PROVENANCE-MISMATCH: Source revision label differs from the approved baseline (expected for a new build; provenance verification is a separate check)
    [info] RBX-FILES-CHANGED: 1 file(s) added, 0 modified, 0 removed relative to the baseline
    [advisory] RBX-NO-INVENTORY: No package inventory could be built
  record     /tmp/walk/records/c9d6c81d…7c15.json
```

What the tool decided, and why:

- **`RBX-FILES-CHANGED` (info)** — one file added. Informational because a new build adding a file
  is normal. It would have become a blocking finding only if a rule said so, which it does not.
- **`RBX-PROVENANCE-MISMATCH` (info)** — the revision label changed from none to `demo-variant-2`.
  Expected for a new build, so it is recorded rather than flagged for review. If the label had
  stayed the same while the content changed, that would be a different conversation; the tool
  records the fact, the rule decides.
- **`RBX-NO-INVENTORY` (advisory)** — the built-in reader still cannot see apk packages. Advisory,
  not blocking, because the SBOM check later does see them; the rule that fires on this is a
  warning about relying on a single source.
- **verdict `attention`** is the archive-diff verdict: differences exist, none blocking. The label
  is deliberately not "clean".

**What would have changed the decision:** a change to `config.User` from a non-root value to root
adds `RBX-IDENTITY-ROOT`, which is blocking. Here both images are already implicit-root, so the
identity did not change and no blocking finding appears. That asymmetry is worth remembering: the
tool flags *regressions against the baseline you approved*, not absolute badness. Alpine being
root by default is caught by the release rules, not by the diff.

---

## 6. Step 5 — the four scanners, and the question each answers

The `checks` command runs the external tools over the same archive and stores one normalized
record per check. Baseline first:

```
$ node dist/src/cli.js checks /tmp/real-image/alpine-oci.tar --service alpine \
    --out /tmp/walk --records /tmp/walk/records --tools ./tools/bin --policies policies
alpine bf8527eb54c3 (oci-layout)
  pass    syft-sbom          syft 1.58.0 - syft 1.58.0 catalogued 14 component(s) from the archive (built-in reader: 0, 0 identical).
  pass    grype-vulns        grype 0.124.0 - 6 advisory match(es): 0 critical, 3 high, 3 medium, 0 low, 0 negligible; 2 have a published fix.
  pass    gitleaks-secrets   gitleaks 8.30.1 - no credential pattern matched the 86 file(s).
  absent  provenance         rbx-dsse-verify 1 - no provenance bundle was supplied, so provenance was not verified. This is not a pass.
  fail    conftest-policy    conftest 0.71.1 - 1 release rule(s) denied the release; 2 warning(s); 10 rule(s) passed.
  denied by policy:
    - RBX-POLICY-ROOT: image sha256:bf8527eb…a731 defaults to root (config.User="") and no verified non-root deployment override is recorded
  warnings:
    - RBX-POLICY-INVENTORY-SOURCE: the built-in reader found no packages for this artifact; the inventory relies on the SBOM (14 components), so the two sources cannot be cross-checked
    - RBX-POLICY-PROVENANCE: provenance is "absent", so the artifact's build origin is unverified
```

The exit code is 2, which is how a CI job would see "blocked".

**Syft — what is actually installed in this image?**

```
components: 14 (all apk), CycloneDX components: 92, built-in reader: 0, 14 identical to nothing
apk|alpine-baselayout|3.6.5-r0, apk|busybox|1.36.1-r31, apk|libcrypto3|3.3.7-r0, apk|libssl3|3.3.7-r0,
apk|musl|1.2.5-r3, apk|zlib|1.3.2-r0 … (14 total)
```

Syft answers "which packages and versions are present", from files inside the image. The
CycloneDX document has 92 components because it also lists the OS and distro entries; only the 14
with a package URL are packages, and the tool counts them separately so the numbers cannot be
quietly mixed. The cross-check line is the useful part: built-in reader 0, Syft 14, zero overlap.
That is not a failure, it is a measured coverage difference — and it is why the rules warn when
the inventory depends on a single source.

**Grype — which known advisories match those versions?**

```
6 matches: 0 critical, 3 high, 3 medium; 2 with a published fix
database: schema v6.1.11, built 2026-12-22T06:20:55Z (0 days old), status valid
```

Grype answers "does this exact version appear in an advisory database, and is there a fixed
version". It does not answer "is this exploitable in your app": a match is a triage item. The
database snapshot is recorded with every result, and a database older than seven days is called
out as stale rather than reported as clean.

**Gitleaks — did a credential get shipped inside the image?**

```
no credential pattern matched the 86 files
```

Gitleaks answers "does any file inside the image look like it contains a secret". The scan runs on
a temporary copy of the image filesystem, which is deleted afterwards. The stored finding keeps
only rule, image-relative path and line number; the candidate value and the matched line are
discarded before anything is written, and the stored payload is then searched for every candidate
the scanner reported to prove none survived. No token is ever validated against a service.

**Conftest — do our own release rules pass?**

```
1 denied, 2 warnings, 10 passed
```

Covered in the next section, because it is the part you will actually change.

**Provenance — where did this artifact come from?**

```
absent: no provenance bundle was supplied, so provenance was not verified. This is not a pass.
```

Provenance answers "does a signed statement cover this exact image digest, and does the signature
verify". With no bundle it is `absent`, and absent is treated as unmet by the rules. When a bundle
is supplied the tool verifies the DSSE signature against a public key and checks the statement's
subject digest against the image ID; it does not establish *who* built it, because that needs a
trust root (Sigstore/Rekor) that is out of scope.

Per-check timing from the stored bundle on this run: Syft 2.0 s, Grype 6.8 s, Gitleaks 1.8 s,
Conftest 0.4 s. The first run after a cold start can take much longer while Grype verifies its
database.

---

## 7. Step 6 — the rules file, and how the gate is reached

The rules live in `policies/rbx.rego` and are ordinary Rego evaluated by Conftest. They do not
rescan anything: they read one normalized JSON document that the checks produce. Here is a real
excerpt of that document for the variant:

```json
{
  "release": {
    "image_id": "sha256:c9d6c81d…7c15",
    "service": "alpine",
    "revision": "demo-variant-2",
    "format": "oci-layout",
    "layer_count": 2,
    "user": { "raw": "", "kind": "implicit-root", "is_root": true },
    "inventory": { "packages": 0, "sources": [], "sbom_components": 14 },
    "baseline_image_id": "sha256:bf8527eb…a731"
  },
  "baseline": { "present": true, "verdict": "attention", "blocking_findings": [], "advisory_findings": [...] },
  "checks": {
    "sbom":      { "status": "pass", "components": 14 },
    "vulns":     { "status": "pass", "db_built": "2026-12-22T06:20:55Z", "db_age_days": 0, "total": 6, "critical": 0, "high": 3, "introduced": 0, "resolved": 0 },
    "secrets":   { "status": "pass", "findings": [] },
    "provenance":{ "status": "absent", "subject_matches": false, "signature_valid": false, "builder_id": null }
  },
  "deployment": { "environment": "staging", "image_id": "sha256:c9d6c81d…7c15", "points_at_release": true, "run_as_user": null, "run_as_non_root": null, "override_verified": false }
}
```

The rules, and what each one is for:

| Rule | Kind | Fires when |
| --- | --- | --- |
| `RBX-POLICY-ROOT` | deny | the image defaults to root and no verified non-root deployment override is recorded |
| `RBX-POLICY-ROOT-OVERRIDE` | warn | the image defaults to root but the manifest asks for a non-root identity — intent, not enforcement |
| `RBX-POLICY-INVENTORY` | deny | neither the built-in reader nor the SBOM found any package |
| `RBX-POLICY-INVENTORY-SOURCE` | warn | only one of the two inventory sources has data, so they cannot be cross-checked |
| `RBX-POLICY-SBOM` | deny | the SBOM check is not `pass` (blocked counts as not pass) |
| `RBX-POLICY-BASELINE` | deny | a blocking difference against the approved baseline is unresolved |
| `RBX-POLICY-VULN-SCAN` | warn | the advisory check is not `pass` |
| `RBX-POLICY-DB-STALE` | warn | the advisory database is more than 7 days old |
| `RBX-POLICY-DB-UNKNOWN` | warn | the scan ran but the database snapshot date could not be read |
| `RBX-POLICY-VULN-NEW` | warn | advisories were introduced relative to the baseline |
| `RBX-POLICY-SECRETS` / `-FOUND` | warn | the credential scan is not `pass`, or it matched something |
| `RBX-POLICY-PROVENANCE` | warn | provenance is not `pass` |

On this image exactly one rule denies: `RBX-POLICY-ROOT`, because Alpine is root by default and no
override was recorded. Two warn: inventory from one source only, and provenance absent. Ten pass.

**How the gate is reached** (in the pipeline and in the dashboard):

1. Any blocking archive difference → **Block**.
2. Any denied rule → **Block**.
3. Otherwise, any advisory difference or warning → **Review**.
4. Otherwise → **Allow (current rules)**.
5. A required check that could not run (`syft-sbom`, `grype-vulns`, `gitleaks-secrets`,
   `conftest-policy`) → **Block**, with the reason "required check X is blocked", even if nothing
   else objected.

**What would have changed this decision:** a deployment manifest with
`securityContext.runAsUser: 10001` turns the root deny into a warning — the demo shows exactly
that on the synthetic set, and the warning says plainly that the manifest is intent, not proof of
what the cluster enforces. Installing the tools would not change the deny; only the identity or the
rules would.

---

## 8. Step 7 — passed, failed, blocked, absent

These four words are the whole vocabulary, and they are not interchangeable:

| Status | Meaning | Example from this run |
| --- | --- | --- |
| `pass` | the check ran and produced a usable result within its threshold | Grype ran: 6 matches, threshold was `none`, so it passes as a check |
| `fail` | the check ran and crossed its threshold, or a rule denied | Conftest: 1 deny |
| `blocked` | the check could not run: tool missing, database unavailable, bundle missing | with the tools removed, all four checks read blocked |
| `absent` | the check was not requested for this artifact | provenance, because no bundle was supplied |
| `error` | the tool ran and produced unusable output | not seen in this run |

**Why blocked never counts as a pass.** A scan that did not happen says nothing about the image.
If blocked counted as clean, removing the tools would be the easiest way to pass a gate. So the
release rules require `pass` for the SBOM and the advisory scan, and the gate blocks on a required
check that is blocked. You can watch this: unzip the shipped bundle on a machine with no tools, run
`run.cmd pipeline`, and every release comes out **Block** with "required check syft-sbom is
blocked". That is the correct outcome, not a defect.

One nuance visible in this run: `grype-vulns` **passes** while reporting 6 matches. The check's
pass/fail is about whether it ran within its configured severity threshold (`none` here, meaning
advisory only). The matches are triage items, shown separately, with severity counts and fixed
versions. Setting `--threshold critical` makes the same scan fail; setting `--secret-block` makes a
credential match blocking. Those are switches, and the demo exercises them.

---

## 9. Step 8 — the artifacts you actually read

Everything below is a local file. There is no server.

**The dashboard** (`dashboard.html`) — the page to open first. It shows, for each release: the
image ID, the archive-diff label, the configured user, package counts from both inventory sources,
advisory matches with a triage priority, credential matches (redacted), provenance status, the
policy result, and the gate decision with its reasons. With the RE pack enabled there is also a
"Reverse-engineering checks: what each one actually found" table per release: one row per finding,
with the rule, the file and offset or address, the severity, and - for capa - the ATT&CK and MBC
ids that belong to that specific rule. Above the cards is a one-row-per-release
comparison table, and when a pair is configured, a field-by-field table.

**The comparison page** (`compare.html`) — two releases, field by field. From this walkthrough:

```
$ node dist/src/cli.js diff sha256:bf8527eb…a731 sha256:c9d6c81d…7c15 \
    --records /tmp/walk/records --checks /tmp/walk/checks \
    --vulns /tmp/walk/vulns --secrets /tmp/walk/secrets --out /tmp/walk/compare.html
Release bf8527eb54c3 -> Release c9d6c81d1d5d: 4 field(s) differ (Archive differences to review)
  Image ID: bf8527eb54c3 -> c9d6c81d1d5d
  Archive format: oci-layout, 1 layers -> oci-layout, 2 layers
  Source revision: none -> demo-variant-2
  Files: — (reference) -> added 1, modified 0, removed 0
```

Note the two conventions that keep it honest: reference-only rows show `— (reference)` instead of
inventing a baseline value, and a check that did not run shows `not run` instead of a zero.

**The archive report** (`report.html`) — the diff against the baseline, with the layer that
introduced each change, plus the deployment record. Its verdict column is labelled **archive diff
verdict**, because that is all it is: it does not include the scanners. In this walkthrough it says
`attention` while the dashboard says **Block**, and both are correct — different questions.

**The deployment record** ties an exact image ID to an environment:

```
$ node dist/src/cli.js deploy staging sha256:c9d6c81d…7c15 --ledger /tmp/walk/deployments.json \
    --note "walkthrough: staging rollout of the variant"
recorded staging -> c9d6c81d1d5d

$ node dist/src/cli.js status --records /tmp/walk/records --ledger /tmp/walk/deployments.json --service alpine --out /tmp/walk/report.html
staging: c9d6c81d1d5d -> archive diff attention; remediation not-needed (no blocking finding in this deployment)
report /tmp/walk/report.html
```

`deploy` writes a line to a local JSON file. It does not deploy anything. Its value is that a
deployment claim becomes checkable: if the ledger says an environment runs image X, and X has a
blocking finding, the remediation column says `pending-rollout` when a corrected image exists but
nobody rolled it out, `verified` only once the environment's recorded ID is the corrected one, and
`unknown` when the ID has no inspection record at all — never "clean".

---

## 10. Step 9 — the Docker path

Two commands use Docker, and both are blocked on this machine:

```
$ node scripts/rbx.mjs save-image alpine:3.20 --out images
Docker is not installed, so an image cannot be exported here.
Ask a colleague for a `docker save` tar, then run:  node scripts/rbx.mjs inspect <that.tar>

$ node scripts/rbx.mjs docker
Docker is not installed, so the container path cannot run here.
Use the no-Docker path instead:  node scripts/rbx.mjs demo   or   node scripts/rbx.mjs pipeline
```

When a daemon is available, `save-image` runs `docker save` (read-only) and prints the `inspect`
command to run next; `docker` builds the included `Dockerfile` — Node 22 plus the four pinned
tools, with the advisory database fetched once at build time — and runs the pipeline inside the
container, mounting `reports/` back out so the HTML lands on the host.

**Not verified here:** `docker build`, `docker save` and `docker load`. Those three need a real
daemon. Everything else in this document was executed.

---

## 11. Limits, stated plainly

- **No proof of exploitability.** A Grype match means the version appears in an advisory database.
  It says nothing about whether the vulnerable code is reachable, configured, or exposed.
- **No deployment.** `deploy` writes a local ledger line. Nothing is pushed, applied or restarted.
- **No network during inspection.** The tool reads bytes from disk. The only network use anywhere
  is the optional `grype db update` and the dev script that pulled this image.
- **Identity is the configured default.** A cluster can override it; the tool reads an override
  from a manifest you supply and labels it as intent, not enforcement.
- **Inventory is limited by its sources.** The built-in reader understands npm lockfiles and dpkg
  status only. Syft covers the rest when installed, and the cross-check reports where the two
  disagree.
- **Provenance is not identity.** The verifier proves a signature over a statement whose subject is
  this digest. It does not prove who built it without a trust root.
- **No Docker daemon here**, so load-compatibility of the archives is untested.
- **The ledger is a file.** It proves the linking logic, not that a pipeline exists.

---

## 12. The three ways this gets used for real

**1. Before a merge.** Build the image, `docker save` it, inspect against the approved baseline,
and run the checks. The gate answers one question: does this build introduce a blocking difference
or break a rule? Advisory counts are reviewed, not gated, by default, because a base image always
carries some. If it blocks, the reason names the rule and the evidence names the file and layer, so
the fix is usually obvious. Keep the JSON records next to the build as evidence.

**2. Before a deploy.** Inspect the exact artifact you are about to ship — not the one you built an
hour ago — and record its image ID in the environment ledger. Then the ledger is the audit trail:
this environment runs this digest, this digest passed these rules on this date, and this is the
evidence. If something goes wrong later, you can prove what was deployed and what was known about
it at the time.

**3. On an image someone handed you.** This is where it earns its keep with no setup: a tar from a
vendor, a colleague, or an old build. `run.cmd inspect vendor.tar --service whatever` gives you the
configured user, the package inventory, the file manifest, and — with the tools installed — the
advisory and credential picture, all without Docker, without pulling, and without running anything.
Add `--baseline` once you have an approved reference and the same command turns into a regression
check.

---

## 13. Command reference

```
run.cmd doctor                                  what is installed, what is blocked
run.cmd demo                                    core proof, no external tools
run.cmd pipeline [--out DIR]                    full chain + dashboard + compare + report
run.cmd inspect <archive> --service NAME [--baseline IMAGE_ID]
run.cmd save-image <image:tag> [--out DIR]      needs a Docker daemon
run.cmd docker [--out DIR]                      build the container and run the pipeline in it

node dist/src/cli.js checks <archive> --service NAME --out DIR [--baseline ID] [--tools DIR] [--policies DIR]
node dist/src/cli.js diff <idA> <idB> --records DIR --checks DIR --vulns DIR --secrets DIR --out compare.html
node dist/src/cli.js deploy <env> <imageId> --ledger FILE [--note TEXT]
node dist/src/cli.js status --records DIR --ledger FILE [--out report.html]
node dist/src/cli.js dashboard --records DIR --checks DIR --vulns DIR --secrets DIR --ledger FILE --out dashboard.html
```

Files produced by this walkthrough: `records/<imageid>.json`, `checks/<imageid>.json`,
`vulns/<imageid>.vulns.json`, `secrets/<shortid>.json`, `policy/<shortid>.json`,
`sbom/<shortid>/sbom.cyclonedx.json`, `scans/<shortid>/grype.json`, plus `dashboard.html`,
`compare.html`, `report.html` and `deployments.json`.
