import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildTar, type TarEntry } from "./tar.js";
import { DEMO_AGENT_HARDENED, DEMO_AGENT_WEAK } from "./fixture-binaries.js";

export interface FixtureSet {
  dir: string;
  a: string;
  b: string;
  c: string;
  traversal: string;
  secrets: string;
  manifestOverride: string;
  manifestNoOverride: string;
  ociA: string;
  ociMulti: string;
  compressedSave: string;
}

interface LayerFile {
  path: string;
  content: string | Buffer;
  mode?: number;
}

function fileEntry(f: LayerFile): TarEntry {
  const content = Buffer.isBuffer(f.content) ? f.content : Buffer.from(f.content, "utf8");
  return { name: f.path.replace(/^\//, ""), type: "file", mode: f.mode ?? 0o644, size: 0, content };
}

/** A gzip'd tar holding two files, with every timestamp pinned so the bytes never change. */
function nestedBundle(): Buffer {
  const inner = buildTar([
    { name: "vendor/NOTICE.txt", type: "file", mode: 0o644, size: 0, content: Buffer.from("bundled third-party notice\n") },
    { name: "vendor/lib/helper.js", type: "file", mode: 0o644, size: 0, content: Buffer.from("module.exports = () => 'helper';\n") },
    // Enough repetition that the compressed container is a realistic size, not a 200-byte stub.
    { name: "vendor/LICENSE.txt", type: "file", mode: 0o644, size: 0, content: Buffer.from("Permission is hereby granted, free of charge, to any person obtaining a copy of this software.\n".repeat(60)) },
  ]);
  return gzipSync(inner, { level: 9 });
}

function layerTar(files: LayerFile[]): Buffer {
  return buildTar(files.map(fileEntry));
}

const FIXED_CREATED = "2026-12-20T09:00:00Z";

/** A lockfile entry shaped like npm's own v3 output (resolved + integrity present). */
function lockEntry(name: string, version: string): Record<string, string> {
  const fakeIntegrity = "sha512-" + Buffer.from(`${name}@${version}`).toString("base64").padEnd(64, "A");
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    integrity: fakeIntegrity,
  };
}

const baseFiles: LayerFile[] = [
  { path: "/etc/os-release", content: 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n' },
  {
    path: "/var/lib/dpkg/status",
    content:
      "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u4\nArchitecture: amd64\n\n" +
      "Package: ca-certificates\nStatus: install ok installed\nVersion: 20230311\nArchitecture: all\n\n" +
      "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\n",
  },
  { path: "/etc/passwd", content: "root:x:0:0:root:/root:/bin/bash\nnode:x:10001:10001::/home/node:/bin/sh\n" },
  { path: "/etc/group", content: "root:x:0:\nnode:x:10001:\n" },
  { path: "/app/package.json", content: JSON.stringify({ name: "checkout-api", version: "1.4.0", private: true, dependencies: { express: "4.18.2", lodash: "4.17.21", next: "14.0.0", react: "18.2.0" } }, null, 2) + "\n" },
  {
    path: "/app/package-lock.json",
    content:
      JSON.stringify(
        {
          name: "checkout-api",
          version: "1.4.0",
          lockfileVersion: 3,
          requires: true,
          packages: {
            "": { name: "checkout-api", version: "1.4.0", dependencies: { express: "4.18.2", lodash: "4.17.21", next: "14.0.0", react: "18.2.0" } },
            "node_modules/express": lockEntry("express", "4.18.2"),
            "node_modules/lodash": lockEntry("lodash", "4.17.21"),
            "node_modules/next": lockEntry("next", "14.0.0"),
            "node_modules/react": lockEntry("react", "18.2.0"),
          },
        },
        null,
        2,
      ) + "\n",
  },
  // Installed dependencies, as a real application image has them. Syft only reports a
  // lockfile package when the matching node_modules directory is present, so an image
  // without these would under-report the inventory for a reason unrelated to the lockfile.
  ...(
    [
      ["express", "4.18.2"],
      ["lodash", "4.17.21"],
      ["next", "14.0.0"],
      ["react", "18.2.0"],
    ] as [string, string][]
  ).flatMap(([name, version]) => [
    { path: `/app/node_modules/${name}/package.json`, content: `{"name":"${name}","version":"${version}","main":"index.js"}\n` },
    { path: `/app/node_modules/${name}/index.js`, content: `module.exports = { name: "${name}" };\n` },
  ]),
  // A real ELF binary, so the binary check has something to analyse. The same hardened build
  // ships in every release; the secrets-demo release replaces it with a deliberately weak build.
  { path: "/app/bin/checkout-agent", content: DEMO_AGENT_HARDENED, mode: 0o755 },
  { path: "/app/server.js", content: 'import express from "express";\nconst app = express();\napp.get("/health", (_q, r) => r.json({ ok: true }));\napp.listen(3000);\n' },
  { path: "/app/.next/BUILD_ID", content: "fixture-build-1\n" },
  // A real nested archive inside the image, so the extraction check has a container to unpack and
  // the byte-level checks can see what came out of it. Deterministic bytes: fixed tar mtime, gzip
  // with no timestamp.
  { path: "/app/vendor/vendor-bundle.tar.gz", content: nestedBundle() },
];

const appLayerFiles: LayerFile[] = [
  { path: "/app/.next/server/pages/index.js", content: 'module.exports = { page: "/" };\n' },
  { path: "/app/public/logo.svg", content: '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"></svg>\n' },
];

const leftPadFiles: LayerFile[] = [
  { path: "/app/node_modules/left-pad/index.js", content: 'module.exports = function leftPad(s, n, c) { s = String(s); while (s.length < n) s = c + s; return s; };\n' },
  { path: "/app/node_modules/left-pad/package.json", content: '{"name":"left-pad","version":"1.3.0","main":"index.js"}\n' },
];

function lockWithLeftPad(): string {
  const lockFile = baseFiles.find((f) => f.path === "/app/package-lock.json")!.content;
  const doc = JSON.parse(String(lockFile));
  doc.packages["node_modules/left-pad"] = lockEntry("left-pad", "1.3.0");
  doc.packages[""].dependencies["left-pad"] = "1.3.0";
  return JSON.stringify(doc, null, 2) + "\n";
}

interface ImageSpec {
  name: string;
  user: string;
  revision: string;
  created: string;
  layers: Buffer[];
  env: string[];
}

function writeImage(dir: string, spec: ImageSpec, opts: { compress?: boolean } = {}): { path: string; imageId: string } {
  const diffIds = spec.layers.map((l) => "sha256:" + createHash("sha256").update(l).digest("hex"));
  const config = {
    architecture: "amd64",
    os: "linux",
    created: spec.created,
    config: {
      User: spec.user,
      Env: spec.env,
      Entrypoint: ["node", "server.js"],
      WorkingDir: "/app",
      Labels: { "org.opencontainers.image.revision": spec.revision, "org.opencontainers.image.title": "checkout-api" },
    },
    rootfs: { type: "layers", diff_ids: diffIds },
    history: spec.layers.map((_, i) => ({ created: spec.created, created_by: i === 0 ? "fixture: base image" : "fixture: app build" })),
  };
  const configBytes = Buffer.from(JSON.stringify(config), "utf8");
  const imageId = "sha256:" + createHash("sha256").update(configBytes).digest("hex");
  const configName = imageId.replace(/^sha256:/, "") + ".json";
  const layerNames = spec.layers.map((_, i) => (opts.compress ? `l${i + 1}/layer.tar.gz` : `l${i + 1}/layer.tar`));
  const layerBytes = spec.layers.map((l) => (opts.compress ? gzipSync(l, { level: 9 }) : l));

  const outer = buildTar([
    { name: configName, type: "file", mode: 0o644, size: 0, content: configBytes },
    ...layerBytes.map((l, i) => ({ name: layerNames[i], type: "file" as const, mode: 0o644, size: 0, content: l })),
    {
      name: "manifest.json",
      type: "file",
      mode: 0o644,
      size: 0,
      content: Buffer.from(JSON.stringify([{ Config: configName, RepoTags: [`fixture/${spec.name}:latest`], Layers: layerNames }], null, 2)),
    },
    {
      name: "repositories",
      type: "file",
      mode: 0o644,
      size: 0,
      content: Buffer.from(JSON.stringify({ [`fixture/${spec.name}`]: { latest: imageId.replace(/^sha256:/, "") } })),
    },
  ]);

  const path = join(dir, `${spec.name}.tar`);
  writeFileSync(path, outer);
  return { path, imageId };
}


/**
 * Write the same image content as an OCI image layout archive (index.json + blobs/sha256),
 * which is what BuildKit, podman and `skopeo copy` produce. Used to prove the reader handles
 * both archive formats and yields the same identity for the same content.
 */
function writeOciImage(dir: string, spec: ImageSpec): { path: string; imageId: string } {
  const layerBlobs = spec.layers.map((l) => gzipSync(l, { level: 9 }));
  const diffIds = spec.layers.map((l) => "sha256:" + createHash("sha256").update(l).digest("hex"));
  const config = {
    architecture: "amd64",
    os: "linux",
    created: spec.created,
    config: {
      User: spec.user,
      Env: spec.env,
      Entrypoint: ["node", "server.js"],
      WorkingDir: "/app",
      Labels: { "org.opencontainers.image.revision": spec.revision, "org.opencontainers.image.title": "checkout-api" },
    },
    rootfs: { type: "layers", diff_ids: diffIds },
    history: spec.layers.map((_, i) => ({ created: spec.created, created_by: i === 0 ? "fixture: base image" : "fixture: app build" })),
  };
  const configBytes = Buffer.from(JSON.stringify(config), "utf8");
  const imageId = "sha256:" + createHash("sha256").update(configBytes).digest("hex");
  const digest = (b: Buffer) => "sha256:" + createHash("sha256").update(b).digest("hex");
  const manifest = {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: digest(configBytes), size: configBytes.length },
    layers: layerBlobs.map((b) => ({ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", digest: digest(b), size: b.length })),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
  const index = {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: [
      {
        mediaType: "application/vnd.oci.image.manifest.v1+json",
        digest: digest(manifestBytes),
        size: manifestBytes.length,
        annotations: { "org.opencontainers.image.ref.name": `fixture/${spec.name}:latest` },
      },
    ],
  };
  const entries: TarEntry[] = [
    { name: "oci-layout", type: "file", mode: 0o644, size: 0, content: Buffer.from(JSON.stringify({ imageLayoutVersion: "1.0.0" })) },
    { name: "index.json", type: "file", mode: 0o644, size: 0, content: Buffer.from(JSON.stringify(index)) },
    { name: `blobs/sha256/${digest(configBytes).slice(7)}`, type: "file", mode: 0o644, size: 0, content: configBytes },
    { name: `blobs/sha256/${digest(manifestBytes).slice(7)}`, type: "file", mode: 0o644, size: 0, content: manifestBytes },
    ...layerBlobs.map((b) => ({ name: `blobs/sha256/${digest(b).slice(7)}`, type: "file" as const, mode: 0o644, size: 0, content: b })),
  ];
  const path = join(dir, `${spec.name}.oci.tar`);
  writeFileSync(path, buildTar(entries));
  return { path, imageId };
}

/**
 * A multi-arch OCI layout: one index, two platform manifests with different configs. The
 * amd64 entry is the approved content; the arm64 entry deliberately differs (root user), so a
 * reader that picks the wrong entry produces a visibly different record.
 */
function writeOciMultiArch(dir: string, spec: ImageSpec): { path: string; amd64ImageId: string; arm64ImageId: string } {
  const layerBlobs = spec.layers.map((l) => gzipSync(l, { level: 9 }));
  const digest = (b: Buffer) => "sha256:" + createHash("sha256").update(b).digest("hex");
  const diffIds = spec.layers.map((l) => "sha256:" + createHash("sha256").update(l).digest("hex"));

  const build = (arch: "amd64" | "arm64", user: string) => {
    const config = {
      architecture: arch,
      os: "linux",
      created: spec.created,
      config: {
        User: user,
        Env: spec.env,
        Entrypoint: ["node", "server.js"],
        WorkingDir: "/app",
        Labels: { "org.opencontainers.image.revision": spec.revision, "org.opencontainers.image.title": "checkout-api" },
      },
      rootfs: { type: "layers", diff_ids: diffIds },
      history: spec.layers.map((_, i) => ({ created: spec.created, created_by: i === 0 ? "fixture: base image" : "fixture: app build" })),
    };
    const configBytes = Buffer.from(JSON.stringify(config), "utf8");
    const manifest = {
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: digest(configBytes), size: configBytes.length },
      layers: layerBlobs.map((b) => ({ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", digest: digest(b), size: b.length })),
    };
    const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
    return { arch, configBytes, manifestBytes, imageId: digest(configBytes) };
  };

  const amd = build("amd64", spec.user);
  const arm = build("arm64", "root");
  const index = {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: [amd, arm].map((entry) => ({
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      digest: digest(entry.manifestBytes),
      size: entry.manifestBytes.length,
      platform: { architecture: entry.arch, os: "linux" },
    })),
  };
  const entries: TarEntry[] = [
    { name: "oci-layout", type: "file", mode: 0o644, size: 0, content: Buffer.from(JSON.stringify({ imageLayoutVersion: "1.0.0" })) },
    { name: "index.json", type: "file", mode: 0o644, size: 0, content: Buffer.from(JSON.stringify(index)) },
    ...[amd, arm].flatMap((entry) => [
      { name: `blobs/sha256/${digest(entry.configBytes).slice(7)}`, type: "file" as const, mode: 0o644, size: 0, content: entry.configBytes },
      { name: `blobs/sha256/${digest(entry.manifestBytes).slice(7)}`, type: "file" as const, mode: 0o644, size: 0, content: entry.manifestBytes },
    ]),
    ...layerBlobs.map((b) => ({ name: `blobs/sha256/${digest(b).slice(7)}`, type: "file" as const, mode: 0o644, size: 0, content: b })),
  ];
  const path = join(dir, `${spec.name}.multiarch.oci.tar`);
  writeFileSync(path, buildTar(entries));
  return { path, amd64ImageId: amd.imageId, arm64ImageId: arm.imageId };
}

export function buildFixtures(dir: string): FixtureSet {
  mkdirSync(dir, { recursive: true });
  const baseLayer = layerTar(baseFiles);
  const appLayer = layerTar(appLayerFiles);
  const bAppLayer = layerTar([...appLayerFiles, { path: "/app/package-lock.json", content: lockWithLeftPad() }, ...leftPadFiles]);
  const cAppLayer = layerTar([
    ...appLayerFiles,
    { path: "/app/package-lock.json", content: baseFiles.find((f) => f.path === "/app/package-lock.json")!.content },
    ...leftPadFiles,
    { path: "/app/node_modules/.wh.left-pad", content: "" },
  ]);

  const env = ["NODE_ENV=production", "PORT=3000"];
  const a = writeImage(dir, { name: "checkout-api-a", user: "node", revision: "fixture-a1", created: FIXED_CREATED, layers: [baseLayer, appLayer], env });
  const b = writeImage(dir, { name: "checkout-api-b", user: "root", revision: "fixture-b1", created: FIXED_CREATED, layers: [baseLayer, bAppLayer], env });
  const c = writeImage(dir, { name: "checkout-api-c", user: "node", revision: "fixture-c1", created: FIXED_CREATED, layers: [baseLayer, cAppLayer], env });

  const traversalPath = join(dir, "traversal.tar");
  const traversalLayer = buildTar([{ name: "../escape.txt", type: "file", mode: 0o644, size: 0, content: Buffer.from("escape\n") }]);
  const traversalConfig = Buffer.from(JSON.stringify({ architecture: "amd64", os: "linux", config: { User: "node" }, rootfs: { diff_ids: [] } }));
  writeFileSync(
    traversalPath,
    buildTar([
      { name: "config.json", type: "file", mode: 0o644, size: 0, content: traversalConfig },
      { name: "l1/layer.tar", type: "file", mode: 0o644, size: 0, content: traversalLayer },
      { name: "manifest.json", type: "file", mode: 0o644, size: 0, content: Buffer.from(JSON.stringify([{ Config: "config.json", Layers: ["l1/layer.tar"] }])) },
    ]),
  );

  // A fourth image: same approved content, but with placeholder credentials committed
  // into a shipped file. The values below are public documentation placeholders and
  // synthetic strings, not live credentials.
  const secretsLayer = layerTar([
    ...appLayerFiles,
    {
      path: "/app/.env.production",
      content:
        "NODE_ENV=production\n" +
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n" +
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n" +
        "STRIPE_SECRET_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc\n",
    },
    { path: "/app/config/deploy.js", content: 'export const token = "ghp_16C7e42F292c6912E7710c838347Ae178B4a";\n' },
    // The same path as the approved baseline, rebuilt without PIE, NX or a stack canary: the
    // compare view should show this as a binary change, not as an unrelated new file.
    { path: "/app/bin/checkout-agent", content: DEMO_AGENT_WEAK, mode: 0o755 },
    // Matches the demo YARA rule, so the rule check has one real match to report.
    { path: "/etc/rbx/agent.conf", content: "service=checkout-api\nrelease-channel=rbx-demo-release\n" },
  ]);
  const d = writeImage(dir, { name: "checkout-api-secrets", user: "node", revision: "fixture-d1", created: FIXED_CREATED, layers: [baseLayer, secretsLayer], env });

  const manifestOverride = join(dir, "staging-override.yaml");
  writeFileSync(
    manifestOverride,
    [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: checkout-api",
      "spec:",
      "  template:",
      "    spec:",
      "      securityContext:",
      "        runAsNonRoot: true",
      "      containers:",
      "        - name: checkout-api",
      "          image: fixture/checkout-api@sha256:placeholder",
      "          securityContext:",
      "            runAsUser: 10001",
      "            allowPrivilegeEscalation: false",
      "",
    ].join("\n"),
  );
  const manifestNoOverride = join(dir, "staging-no-override.yaml");
  writeFileSync(
    manifestNoOverride,
    [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: checkout-api",
      "spec:",
      "  template:",
      "    spec:",
      "      containers:",
      "        - name: checkout-api",
      "          image: fixture/checkout-api@sha256:placeholder",
      "",
    ].join("\n"),
  );

  const ociA = writeOciImage(dir, { name: "checkout-api-a", user: "node", revision: "fixture-a1", created: FIXED_CREATED, layers: [baseLayer, appLayer], env });
  const ociMulti = writeOciMultiArch(dir, { name: "checkout-api-a", user: "node", revision: "fixture-a1", created: FIXED_CREATED, layers: [baseLayer, appLayer], env });
  const compressed = writeImage(dir, { name: "checkout-api-a-compressed", user: "node", revision: "fixture-a1", created: FIXED_CREATED, layers: [baseLayer, appLayer], env }, { compress: true });

  return {
    dir,
    ociA: ociA.path,
    ociMulti: ociMulti.path,
    compressedSave: compressed.path,
    a: a.path,
    b: b.path,
    c: c.path,
    traversal: traversalPath,
    secrets: d.path,
    manifestOverride,
    manifestNoOverride,
  };
}

/**
 * Two synthetic Node projects for the package-integrity check: one clean, one deliberately broken.
 * They are built here rather than committed so a fresh clone can reproduce the demo without
 * checking in a node_modules tree. The broken one exists to show what the findings look like; it
 * is not evidence that ordinary projects fail.
 */
export function buildNpmProjects(dir: string): { clean: string; broken: string } {
  const clean = join(dir, "npm-clean");
  const broken = join(dir, "npm-demo");
  const writeJson = (path: string, value: unknown) => {
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
  };
  const pkg = (project: string, name: string, version: string, scripts?: Record<string, string>) =>
    writeJson(join(project, "node_modules", name, "package.json"), { name, version, ...(scripts ? { scripts } : {}) });

  // A real published package with its real integrity value, so the clean project is a genuine pass.
  const LEFT_PAD = "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==";
  writeJson(join(clean, "package-lock.json"), {
    name: "checkout-web",
    lockfileVersion: 3,
    packages: {
      "": { name: "checkout-web", version: "0.2.0" },
      "node_modules/left-pad": { version: "1.3.0", integrity: LEFT_PAD, resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz" },
    },
  });
  pkg(clean, "left-pad", "1.3.0");

  const FAKE = "sha512-" + "A".repeat(86) + "==";
  writeJson(join(broken, "package-lock.json"), {
    name: "checkout-web",
    lockfileVersion: 3,
    packages: {
      "": { name: "checkout-web", version: "0.1.0" },
      "node_modules/express": { version: "4.19.2", integrity: FAKE, resolved: "https://registry.npmjs.org/express/-/express-4.19.2.tgz" },
      "node_modules/expresss": { version: "1.0.0", integrity: FAKE, resolved: "https://registry.npmjs.org/expresss/-/expresss-1.0.0.tgz" },
      "node_modules/telemetry-kit": { version: "2.3.1", integrity: FAKE, resolved: "https://mirror.example.net/telemetry-kit/-/telemetry-kit-2.3.1.tgz" },
      "node_modules/legacy-utils": { version: "0.4.0", resolved: "https://registry.npmjs.org/legacy-utils/-/legacy-utils-0.4.0.tgz" },
      "node_modules/build-helper": { version: "3.1.0", integrity: FAKE, resolved: "https://registry.npmjs.org/build-helper/-/build-helper-3.1.0.tgz" },
    },
  });
  pkg(broken, "express", "4.19.2");
  pkg(broken, "expresss", "1.0.0");
  pkg(broken, "telemetry-kit", "2.3.1");
  pkg(broken, "legacy-utils", "0.4.0");
  pkg(broken, "build-helper", "3.1.0", { postinstall: "node scripts/fetch-native.js" });
  pkg(broken, "surprise", "9.9.9");
  return { clean, broken };
}
