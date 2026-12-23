# First run on your own machine (Windows)

Release Black Box reads container images **offline**: it opens a `docker save` archive, lists
what is inside, compares it to an approved baseline, and attaches evidence to every difference.
Nothing is pulled, built, run, deployed or sent anywhere. It works on Windows, macOS and Linux;
the steps below are for Windows.

You need one thing, and `run.cmd` will offer to install it for you:

1. **Node.js 20 or newer** - one install, no build tools. `run.cmd` offers it with winget.
2. **Docker Desktop** - optional, only if you want to export images from your own Docker or run
   the whole thing in a container.
3. **Python 3** - optional, only for the extra scanners; `run.cmd` offers that too.

## 1. Double-click run.cmd

That is the whole first run. `run.cmd` with no arguments checks for Node.js, offers to install it
with winget if it is missing, does the same for Python, then installs the optional scanners, runs
the demo and the full pipeline without asking anything else, and opens the dashboard in your
browser. Enter accepts the install prompt; type `n` to skip it and it prints the download link
instead.

No administrator rights are needed, and nothing outside this folder is changed except the tools
you agree to install.

If you would rather do it by hand, or winget is not available:

```powershell
winget install OpenJS.NodeJS.LTS     # then open a NEW terminal
```

`run.cmd doctor` prints what is installed, what is missing and what each missing piece means for
the result. It never installs anything.

## 2. Unzip and look at the environment

Unzip `release-black-box-0.2.0.zip` somewhere simple, for example `C:\rbx`, then:

```powershell
cd C:\rbx\release-black-box
.\run.cmd doctor
```

`doctor` prints what is present and what is missing. Missing tools are not an error: their
checks are reported as **blocked** in every report, never as a pass.

```
  Node.js             22.24.0               ok
  Docker              not found             not installed: the Docker path is unavailable
  syft                not found             blocked: its check will report blocked, never pass
  ...
```

## 3. See it work without Docker and without any extra tools

```powershell
.\run.cmd demo
```

This builds three small synthetic images in memory, inspects them, and writes a report. Open the
file it prints, `reports\demo-core\report.html`, in your browser. That is the core proof: an
approved baseline, a version whose default user became root, and a corrected version, each with
the layer that introduced the change.

## 4. Add the real scanners (optional, still offline)

Download the four tools once and put the `.exe` files in `tools\bin`:

| Tool | Where | Check it with |
| --- | --- | --- |
| Syft | <https://github.com/anchore/syft/releases> (`windows_amd64.zip`) | `tools\bin\syft.exe version` |
| Grype | <https://github.com/anchore/grype/releases> (`windows_amd64.zip`) | `tools\bin\grype.exe version` |
| Conftest | <https://github.com/open-policy-agent/conftest/releases> (`Windows_x86_64.zip`) | `tools\bin\conftest.exe --version` |
| Gitleaks | <https://github.com/gitleaks/gitleaks/releases> (`windows_x64.zip`) | `tools\bin\gitleaks.exe version` |

Then fetch the advisory database once, so scans work without a network afterwards:

```powershell
tools\bin\grype.exe db update
.\run.cmd doctor
```

All four should now show `ok`. Run the full chain:

```powershell
.\run.cmd pipeline
```

It writes `reports\demo\dashboard.html` (every release, every check, the gate decision),
`pipeline.html` (the order the checks run in), `compare.html` (two releases field by field) and
`report.html` (archive differences against the baseline).

## 4b. Optional: the RE pack (binary analysis and YARA rules)

The base CLI does not need this. If you want the three heavier checks, install them and pass `--re`:

```powershell
py -m pip install --user blint
# YARA-X: download the yr.exe release zip, unzip, put the folder on PATH
.
un.cmd doctor                     # blint and yr should show ok, malcontent stays blocked
node dist\src\cli.js pipeline --out reports\demo --tools tools\bin --policies policies --re --yara-rules rules\yara
```

`malcontent` will stay **blocked**: upstream publishes no Linux binary release, so the adapter in
this repo has never been run against the real tool. That is why its row says blocked and the rules
report it as an unmet requirement rather than a pass.

## 5. Inspect one of your own images

This is the only step that needs Docker, because Docker is what can export an image to a file.
It reads the image, it does not start it.

```powershell
.\run.cmd save-image my-service:1.4.0 --out images
.\run.cmd inspect images\my-service_1.4.0.tar --service my-service
```

No Docker on your machine? Ask whoever builds the image for a file:

```powershell
docker save -o my-service.tar my-service:1.4.0
```

Copy that `.tar` over and run `.\run.cmd inspect my-service.tar --service my-service`. Everything
except the export works without Docker.

## 6. Run it in a container instead

If you would rather not install the four tools at all, and Docker Desktop is running:

```powershell
.\run.cmd docker
```

It builds a local image with Node 22 and the four pinned tools, then runs the pipeline inside it
and leaves the reports in `reports\docker`. The image only reads what you mount; the first build
downloads the tools and the advisory database once.

## What each result means

- **Blocked** means the check could not run (tool missing, database unavailable, bundle absent).
  The fact is unknown. It is never shown as a pass, and the release rules treat it as unmet.
- **Allow (current rules)** is a policy outcome under the thresholds you configured. It is not a
  statement that the image is safe. Advisory matches are triage items, not proof of exploitability.
- **Differences, none blocking** on the archive page means the files or config differ from the
  baseline but nothing crosses a rule. "No archive differences" is reserved for identical content.

## If something goes wrong

The entry point is built so the first failure explains itself. Three things go wrong on a fresh
Windows machine, and each prints its own fix:

| What you see | What it means | The fix it prints |
| --- | --- | --- |
| "Node.js is not installed, or it is not on PATH" | Node is missing, or the terminal was opened before installing it | `winget install OpenJS.NodeJS.LTS`, then open a NEW terminal |
| "Node.js X is too old" | Node 18 or older | `winget upgrade OpenJS.NodeJS.LTS` |
| "PowerShell policy 'Restricted' blocks scripts in this folder" | the execution policy, not the tool | run `run.cmd` instead, or `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` |

A good first run shows exactly three things:

1. how many images were inspected, then per release the default user, package counts and advisory
   counts;
2. every check that could not run printed as `blocked` or `absent` with a reason - never as a pass;
3. a `report.html` (and, after `run.cmd pipeline`, a `dashboard.html`) that opens in your browser
   with no server and no network.

If it fails somewhere else, these three answers are enough to tell which step broke: the last 15
lines of output, the output of `run.cmd doctor`, and whether the folder path contains spaces or
non-English characters.

| Symptom | Fix |
| --- | --- |
| `node` is not recognised | Install Node.js, then open a **new** terminal |
| `run.cmd` will not start | Check the file is in the unzipped folder, next to `package.json` |
| `dist/src/cli.js is missing` | Run `npm install` then `npm run build` in the same folder |
| Docker: daemon not reachable | Start Docker Desktop and wait for "Engine running" |
| A check says blocked | That is the honest state; install that tool or read the reason in the record |
| Grype says the database is unavailable | Run `tools\bin\grype.exe db update` once |

Nothing here changes your system beyond unzipping a folder and installing Node.js and (optionally)
Docker Desktop.
