#!/usr/bin/env node
/**
 * One entry point for running Release Black Box locally, on Windows, macOS or Linux.
 *
 *   node scripts/rbx.mjs doctor
 *   node scripts/rbx.mjs demo
 *   node scripts/rbx.mjs pipeline
 *   node scripts/rbx.mjs inspect <archive.tar> [--service NAME]
 *   node scripts/rbx.mjs save-image <image:tag> --out images
 *
 * It only orchestrates: every inspection is done by dist/src/cli.js. It never installs
 * anything, never touches the network, and never needs administrator rights.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { platform, release } from "node:os";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const cli = join(root, "dist", "src", "cli.js");
const isWindows = platform() === "win32";

const C = isWindows
  ? { reset: "", dim: "", bold: "", green: "", yellow: "", red: "", cyan: "" }
  : { reset: "\x1b[0m", dim: "\x1b[2m", bold: "\x1b[1m", green: "\x1b[32m", yellow: "\x1b[33m", red: "\x1b[31m", cyan: "\x1b[36m" };

function say(line = "") {
  process.stdout.write(line + "\n");
}

function toolPath(name, extraDirs) {
  const exe = isWindows ? `${name}.exe` : name;
  for (const dir of [...extraDirs, ...(process.env.PATH ?? "").split(isWindows ? ";" : ":")]) {
    if (!dir) continue;
    const candidate = join(dir, exe);
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      /* keep looking */
    }
  }
  return null;
}

function run(command, args, opts = {}) {
  return spawnSync(command, args, { stdio: opts.quiet ? "pipe" : "inherit", encoding: "utf8", cwd: opts.cwd ?? root, env: process.env });
}

function version(command, args) {
  const result = spawnSync(command, args, { encoding: "utf8" });
  if (result.error) return null;
  const text = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  const m = /(\d+\.\d+(?:\.\d+)?)/.exec(text);
  return m?.[1] ?? null;
}

function home() {
  return process.env.USERPROFILE ?? process.env.HOME ?? root;
}

function countFiles(dir, suffix) {
  let n = 0;
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    const st = statSync(p);
    if (st.isDirectory()) n += countFiles(p, suffix);
    else if (entry.endsWith(suffix)) n += 1;
  }
  return n;
}

/** The Python launcher on Windows is `py -3`; elsewhere `python3`, falling back to `python`. */
function pythonCommand() {
  for (const candidate of isWindows ? [["py", ["-3"]], ["python", []], ["python3", []]] : [["python3", []], ["python", []]]) {
    const probe = spawnSync(candidate[0], [...candidate[1], "--version"], { encoding: "utf8" });
    if (probe.status === 0) return candidate[0];
  }
  return null;
}

function pythonVersion(python, args) {
  if (!python) return null;
  const probe = spawnSync(python, args, { encoding: "utf8" });
  const m = /^Version:\s*(\S+)$/m.exec(probe.stdout ?? "");
  return m?.[1] ?? null;
}

function toolsDir() {
  return process.env.RBX_TOOLS ? [resolve(process.env.RBX_TOOLS)] : [join(root, "tools", "bin")];
}

function doctor() {
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  const rows = [];
  rows.push(["Node.js", process.versions.node, nodeMajor >= 20 ? "ok" : "too old: need 20 or newer"]);
  rows.push(["Platform", `${platform()} ${release()}`, "info"]);

  const docker = toolPath("docker", []);
  const dockerVersion = docker ? version(docker, ["--version"]) : null;
  let dockerState = "not installed: the Docker path is unavailable";
  if (docker) {
    const info = spawnSync(docker, ["info", "--format", "{{.ServerVersion}}"], { encoding: "utf8" });
    const server = (info.stdout ?? "").trim();
    dockerState = info.status === 0 && server ? `daemon running (server ${server})` : "installed, daemon NOT reachable";
  }
  rows.push(["Docker", dockerVersion ?? "not found", dockerState]);

  for (const tool of [
    ["syft", ["version"]],
    ["grype", ["version"]],
    ["conftest", ["--version"]],
    ["gitleaks", ["version"]],
  ]) {
    const path = toolPath(tool[0], toolsDir());
    rows.push([tool[0], path ? version(path, tool[1]) ?? "found" : "not found", path ? "ok" : "blocked: its check will report blocked, never pass"]);
  }

  // The optional RE pack. Each tool is optional; a missing one is reported, never assumed.
  const py = pythonCommand();
  for (const [name, probe] of [
    ["blint", () => pythonVersion(py, ["-m", "pip", "show", "blint"])],
    ["capa", () => (toolPath("capa", [join(home(), ".local", "bin")]) ? version(toolPath("capa", [join(home(), ".local", "bin")]), ["--version"]) : null)],
    ["unblob", () => (toolPath("unblob", [join(home(), ".local", "bin")]) ? version(toolPath("unblob", [join(home(), ".local", "bin")]), ["--version"]) : null)],
  ]) {
    let v = null;
    try {
      v = probe();
    } catch {
      v = null;
    }
    rows.push([`${name} (RE pack)`, v ?? "not found", v ? "ok" : "blocked: its check reports blocked, never pass"]);
  }
  const yrPath = toolPath("yr", [...toolsDir(), join(home(), ".local", "bin")]);
  rows.push(["yr (RE pack)", yrPath ? version(yrPath, ["--version"]) ?? "found" : "not found", yrPath ? "ok" : "blocked: YARA rules cannot be applied"]);
  rows.push(["malcontent (RE pack)", "no Linux/Windows build", "blocked upstream: the adapter is untested against the real tool"]);
  const capaRules = join(root, "re-pack", "rules", "capa");
  const yaraRules = join(root, "rules", "yara");
  rows.push(["capa rules", existsSync(capaRules) ? `${countFiles(capaRules, ".yml")} rule file(s)` : "missing", existsSync(capaRules) ? "ok: pinned inside re-pack" : "run `run.cmd repack`"]);
  rows.push(["YARA rules", existsSync(yaraRules) ? `${countFiles(yaraRules, ".yar")} rule file(s)` : "missing", existsSync(yaraRules) ? "ok" : "run `run.cmd repack`"]);
  rows.push(["Python (for the RE pack)", py ?? "not found", py ? "ok" : "only needed for blint, capa and unblob"]);

  const built = existsSync(cli);
  rows.push(["Built tool (dist/)", built ? "present" : "missing", built ? "ok" : "run npm install && npm run build"]);
  rows.push(["Grype database", existsSync(join(root, "tools", "db")) ? "local copy" : "default cache", "run `grype db update` once to match advisories"]);

  if (process.argv.includes("--json")) {
    say(JSON.stringify({ node: process.versions.node, platform: platform(), docker: dockerState, tools: Object.fromEntries(rows.slice(3, 7).map((r) => [r[0], { version: r[1], state: r[2] }])), built: built }, null, 2));
    return nodeMajor >= 20 && built ? 0 : 1;
  }
  const width = Math.max(...rows.map((r) => r[0].length)) + 2;
  say(`${C.bold}Release Black Box - environment check${C.reset}`);
  for (const [name, value, state] of rows) {
    const tone = state.startsWith("ok") ? C.green : state.startsWith("blocked") || state.includes("NOT") || state.startsWith("too old") || state.startsWith("missing") ? C.yellow : C.dim;
    say(`  ${name.padEnd(width)}${String(value).padEnd(22)}${tone}${state}${C.reset}`);
  }
  say();
  say(`${C.dim}Nothing was installed or changed. A blocked check is reported as blocked in every report; it is never counted as a pass.${C.reset}`);
  return nodeMajor >= 20 && built ? 0 : 1;
}

function needBuild() {
  if (existsSync(cli)) return true;
  say(`${C.red}dist/src/cli.js is missing.${C.reset} From this folder run:  npm install   then   npm run build`);
  return false;
}

function pipeline(args) {
  if (!needBuild()) return 1;
  const out = args.out ?? join(root, "reports", "demo");
  mkdirSync(out, { recursive: true });
  const toolDir = toolsDir().find((d) => existsSync(d));
  const cliArgs = ["pipeline", "--out", out, "--policies", join(root, "policies")];
  if (toolDir) cliArgs.push("--tools", toolDir);
  say(`${C.bold}Running the full check chain${C.reset} ${C.dim}(offline, synthetic images)${C.reset}`);
  const result = run(process.execPath, [cli, ...cliArgs]);
  if (result.status !== 0) return result.status ?? 1;
  say();
  say(`${C.green}Done.${C.reset} Open these files in a browser:`);
  for (const name of ["dashboard.html", "pipeline.html", "compare.html", "report.html"]) {
    const path = join(out, name);
    if (existsSync(path)) say(`  ${path}`);
  }
  return 0;
}

function demo(args) {
  if (!needBuild()) return 1;
  const out = args.out ?? join(root, "reports", "demo-core");
  mkdirSync(out, { recursive: true });
  say(`${C.bold}Core demo${C.reset} ${C.dim}(no external tools needed)${C.reset}`);
  const result = run(process.execPath, [cli, "demo", "--out", out]);
  if (result.status !== 0) return result.status ?? 1;
  say();
  say(`${C.green}Done.${C.reset} Open ${join(out, "report.html")}`);
  say("");
  say(`${C.bold}A good first run shows three things:${C.reset}`);
  say("  1. a line that says how many images were inspected, then per release: user, packages, advisories");
  say("  2. every check that could not run printed as blocked/absent with a reason - never as a pass");
  say("  3. a report.html that opens in your browser with no server and no network");
  return 0;
}

function inspect(args) {
  if (!needBuild()) return 1;
  const archive = args._[0];
  if (!archive) {
    say("usage: node scripts/rbx.mjs inspect <archive.tar> [--service NAME]");
    return 1;
  }
  const path = resolve(archive);
  if (!existsSync(path)) {
    say(`${C.red}No such file:${C.reset} ${path}`);
    return 1;
  }
  const records = resolve(args.records ?? join(root, "reports", "records"));
  mkdirSync(records, { recursive: true });
  const cliArgs = ["inspect", path, "--service", args.service ?? "local-image", "--records", records];
  if (args.baseline) cliArgs.push("--baseline", args.baseline);
  return run(process.execPath, [cli, ...cliArgs]).status ?? 1;
}

function saveImage(args) {
  const image = args._[0];
  if (!image) {
    say("usage: node scripts/rbx.mjs save-image <image:tag> --out images");
    return 1;
  }
  const docker = toolPath("docker", []);
  if (!docker) {
    say(`${C.red}Docker is not installed${C.reset}, so an image cannot be exported here.`);
    say("Ask a colleague for a `docker save` tar, then run:  node scripts/rbx.mjs inspect <that.tar>");
    return 1;
  }
  const info = spawnSync(docker, ["info"], { encoding: "utf8" });
  if (info.status !== 0) {
    say(`${C.red}Docker is installed but the daemon is not reachable.${C.reset} Start Docker Desktop and run this again.`);
    return 1;
  }
  const out = resolve(args.out ?? join(root, "images"));
  mkdirSync(out, { recursive: true });
  const safe = image.replace(/[^A-Za-z0-9_.-]/g, "_");
  const tar = join(out, `${safe}.tar`);
  say(`Exporting ${image} to ${tar} (read-only: docker save does not run the image)`);
  const saved = spawnSync(docker, ["save", "-o", tar, image], { stdio: "inherit" });
  if (saved.status !== 0) return saved.status ?? 1;
  say(`${C.green}Saved.${C.reset} Next:  node scripts/rbx.mjs inspect "${tar}" --service ${image.split(":")[0].split("/").pop()}`);
  return 0;
}

function dockerRun(args) {
  const docker = toolPath("docker", []);
  if (!docker) {
    say(`${C.red}Docker is not installed${C.reset}, so the container path cannot run here.`);
    say("Use the no-Docker path instead:  node scripts/rbx.mjs demo   or   node scripts/rbx.mjs pipeline");
    return 1;
  }
  const info = spawnSync(docker, ["info", "--format", "{{.ServerVersion}}"], { encoding: "utf8" });
  if (info.status !== 0) {
    say(`${C.red}Docker is installed but its daemon is not reachable.${C.reset} Start Docker Desktop and run this again.`);
    return 1;
  }
  const tag = args.tag ?? "release-black-box:0.2";
  const reports = resolve(args.out ?? join(root, "reports", "docker"));
  mkdirSync(reports, { recursive: true });
  say(`Building ${tag} (pinned Node 22 + syft/grype/conftest/gitleaks, advisory database fetched once)...`);
  const build = spawnSync(docker, ["build", "-t", tag, root], { stdio: "inherit" });
  if (build.status !== 0) return build.status ?? 1;
  say("Running the pipeline inside the container; reports land on your machine.");
  const runArgs = ["run", "--rm", "-v", `${reports}:/app/reports/demo`, tag, "pipeline", "--out", "/app/reports/demo", "--policies", "/app/policies"];
  const result = spawnSync(docker, runArgs, { stdio: "inherit" });
  if (result.status !== 0) return result.status ?? 1;
  say(`${C.green}Done.${C.reset} Open ${join(reports, "dashboard.html")}`);
  return 0;
}


/**
 * Install the optional RE pack. This is the only command in this tool that touches the network,
 * and it only downloads the scanners themselves - never an image, never anything from a company.
 */
async function repack() {
  const python = pythonCommand();
  say(`${C.bold}RE pack${C.reset} ${C.dim}(binary analysis, capability detection, YARA rules, archive extraction)${C.reset}`);
  if (!python) {
    say(`${C.yellow}Python is not installed.${C.reset} blint, capa and unblob are Python tools.`);
    say("Install it once with:  winget install Python.Python.3.12");
    say("or from https://www.python.org/downloads/  (tick \"Add python.exe to PATH\")");
    return 1;
  }
  say(`Using ${python}. Installing blint, capa and unblob for the current user (no admin needed)...`);
  const pip = spawnSync(python, ["-m", "pip", "install", "--user", "--upgrade", "blint", "flare-capa", "unblob"], { stdio: "inherit" });
  if (pip.status !== 0) {
    say(`${C.yellow}pip exited with code ${pip.status}.${C.reset} The checks stay blocked; nothing else is affected.`);
    return pip.status ?? 1;
  }

  const yrPath = await installYaraX();
  if (!yrPath) {
    say(`${C.yellow}YARA-X (yr) could not be downloaded automatically.${C.reset}`);
    say("Get the release for your platform from https://github.com/VirusTotal/yara-x/releases");
    say(`and put the binary in ${join(root, "tools", "bin")}`);
  } else {
    say(`${C.green}YARA-X installed:${C.reset} ${yrPath}`);
  }
  say("");
  say(`${C.dim}malcontent is not part of this: upstream publishes no binary, so its check stays blocked by design.${C.reset}`);
  say("");
  return doctor();
}

/** Download the YARA-X CLI release for this platform into tools/bin. Returns its path or null. */
async function installYaraX() {
  const binDir = join(root, "tools", "bin");
  mkdirSync(binDir, { recursive: true });
  const wanted = isWindows ? /x86_64-pc-windows-msvc\.zip$/ : /x86_64-unknown-linux-gnu\.tar\.gz$/;
  try {
    const res = await fetch("https://api.github.com/repos/VirusTotal/yara-x/releases/latest", { headers: { "user-agent": "release-black-box" } });
    if (!res.ok) return null;
    const release = await res.json();
    const asset = (release.assets ?? []).find((a) => wanted.test(a.name));
    if (!asset) return null;
    say(`Downloading ${asset.name} (${Math.round(asset.size / 1024)} KB)...`);
    const file = await fetch(asset.browser_download_url);
    if (!file.ok) return null;
    const buffer = Buffer.from(await file.arrayBuffer());
    const archive = join(binDir, asset.name);
    writeFileSync(archive, buffer);
    const unpack = spawnSync("tar", ["-xf", archive, "-C", binDir], { encoding: "utf8" });
    if (unpack.status !== 0) return null;
    const exe = join(binDir, isWindows ? "yr.exe" : "yr");
    if (isWindows && !existsSync(exe)) {
      // The Windows release ships yr.exe inside a folder; move it next to the other tools.
      for (const entry of readdirSync(binDir)) {
        const candidate = join(binDir, entry, "yr.exe");
        if (existsSync(candidate)) {
          writeFileSync(exe, readFileSync(candidate));
          break;
        }
      }
    }
    return existsSync(exe) ? exe : null;
  } catch {
    return null;
  }
}


/**
 * Serve a reports directory over HTTP so a host (Render, Fly, a laptop) can show the dashboard.
 * Read-only, no uploads, no directory traversal, no external requests. Defaults to the demo
 * reports produced by `pipeline`.
 */
async function serve(args) {
  const { createServer } = await import("node:http");
  const dir = resolve(args.dir ?? join(root, "reports", "demo"));
  const port = Number(args.port ?? process.env.PORT ?? 8080);
  if (!existsSync(dir)) {
    say(`${C.red}No reports directory at${C.reset} ${dir}`);
    say("Run `node scripts/rbx.mjs pipeline` first, or pass --dir <folder>.");
    return 1;
  }
  const types = { ".html": "text/html; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".css": "text/css", ".md": "text/plain; charset=utf-8" };
  const server = createServer((req, res) => {
    const url = decodeURIComponent((req.url ?? "/").split("?")[0]);
    const rel = url === "/" ? "dashboard.html" : url.replace(/^\/+/, "");
    const target = resolve(dir, rel);
    if (!target.startsWith(dir + (isWindows ? "\\" : "/")) && target !== dir) {
      res.writeHead(403).end("forbidden");
      return;
    }
    if (!existsSync(target) || !statSync(target).isFile()) {
      // A missing page still tells the visitor what exists here.
      const listing = readdirSync(dir).filter((f) => f.endsWith(".html")).map((f) => `<li><a href="/${f}">${f}</a></li>`).join("");
      res.writeHead(404, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>Not found</title><h1>Not found: ${rel.replace(/[<>&]/g, "")}</h1><p>Available pages:</p><ul>${listing}</ul>`);
      return;
    }
    const ext = target.slice(target.lastIndexOf("."));
    res.writeHead(200, { "content-type": types[ext] ?? "application/octet-stream", "cache-control": "no-store" });
    res.end(readFileSync(target));
  });
  server.listen(port, "0.0.0.0", () => {
    say(`${C.bold}Release Black Box demo${C.reset} serving ${dir}`);
    say(`  http://localhost:${port}/`);
    say(`${C.dim}Read-only, no uploads, no external requests. Ctrl+C to stop.${C.reset}`);
  });
  await new Promise(() => {});
  return 0;
}

function usage() {
  say(`${C.bold}Release Black Box${C.reset} - offline release evidence for container images`);
  say("");
  say("  node scripts/rbx.mjs doctor                 what is installed and what is blocked");
  say("  node scripts/rbx.mjs demo                   core proof, no external tools");
  say("  node scripts/rbx.mjs pipeline [--out DIR]   full chain: SBOM, advisories, secrets, rules, dashboard");
  say("  node scripts/rbx.mjs inspect <archive.tar> [--service NAME]");
  say("  node scripts/rbx.mjs save-image <image:tag> [--out DIR]   needs a running Docker daemon");
  say("  node scripts/rbx.mjs docker [--out DIR]     build the container image and run the pipeline in it");
  say("  node scripts/rbx.mjs repack                 install the optional RE pack (needs network, once)");
  say("  node scripts/rbx.mjs serve [--dir DIR] [--port 8080]   serve the reports read-only (for a live demo)");
  say("");
  say(`${C.dim}On Windows, run.cmd does the same thing:  run.cmd doctor${C.reset}`);
  return 1;
}

function parse(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        out[key] = next;
        i++;
      } else out[key] = true;
    } else out._.push(arg);
  }
  return out;
}

const [command, ...rest] = process.argv.slice(2);
const args = parse(rest);
let code = 1;
switch (command) {
  case "doctor":
    code = doctor();
    break;
  case "demo":
    code = demo(args);
    break;
  case "pipeline":
    code = pipeline(args);
    break;
  case "inspect":
    code = inspect(args);
    break;
  case "save-image":
    code = saveImage(args);
    break;
  case "docker":
    code = dockerRun(args);
    break;
  case "repack":
    code = await repack();
    break;
  case "serve":
    code = await serve(args);
    break;
  default:
    code = usage();
}
process.exit(code);
