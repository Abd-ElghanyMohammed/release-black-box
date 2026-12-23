import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { parseTar } from "./tar.js";
function sha256(buf) {
    return createHash("sha256").update(buf).digest("hex");
}
function normalizeEntryPath(name) {
    const clean = name.replace(/\\/g, "/").replace(/^\.\//, "");
    if (clean.startsWith("/"))
        throw new Error(`absolute path in layer: ${name}`);
    const parts = clean.split("/").filter((p) => p.length > 0 && p !== ".");
    if (parts.includes(".."))
        throw new Error(`path traversal in layer entry: ${name}`);
    return "/" + parts.join("/");
}
function maybeGunzip(buf) {
    return buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b ? gunzipSync(buf) : buf;
}
function applyLayer(files, entries, layerIndex, counts) {
    let touched = 0;
    for (const entry of entries) {
        const path = normalizeEntryPath(entry.name);
        if (path === "/")
            continue;
        const base = path.slice(path.lastIndexOf("/") + 1);
        const parent = path.slice(0, path.lastIndexOf("/")) || "/";
        if (base === ".wh..wh..opq") {
            for (const key of [...files.keys()]) {
                if (key.startsWith(parent === "/" ? "/" : parent + "/"))
                    files.delete(key);
            }
            touched++;
            continue;
        }
        if (base.startsWith(".wh.")) {
            const target = `${parent === "/" ? "" : parent}/${base.slice(4)}`;
            for (const key of [...files.keys()]) {
                if (key === target || key.startsWith(target + "/"))
                    files.delete(key);
            }
            touched++;
            continue;
        }
        if (entry.type === "dir")
            continue;
        if (entry.type !== "file") {
            files.set(path, {
                path,
                layer: layerIndex,
                size: 0,
                sha256: sha256(Buffer.alloc(0)),
                mode: entry.mode,
                kind: entry.type === "symlink" ? "symlink" : "other",
                linkTarget: entry.linkname,
            });
            touched++;
            continue;
        }
        const content = entry.content ?? Buffer.alloc(0);
        files.set(path, {
            path,
            layer: layerIndex,
            size: content.length,
            sha256: sha256(content),
            mode: entry.mode,
            kind: "file",
            content: content.length <= 4 * 1024 * 1024 ? content : undefined,
        });
        touched++;
    }
    counts.push(touched);
}
function applyLayers(layerBlobs) {
    const files = new Map();
    const layerFileCounts = [];
    const layerDiffIds = [];
    layerBlobs.forEach((layer, index) => {
        const layerBytes = maybeGunzip(layer.bytes);
        layerDiffIds.push("sha256:" + sha256(layerBytes));
        applyLayer(files, parseTar(layerBytes), index, layerFileCounts);
    });
    return { files, layerFileCounts, layerDiffIds };
}
function historyEntries(config) {
    const out = [];
    for (const h of config.history ?? [])
        if (!h.empty_layer)
            out.push(h.created_by ?? "");
    return out;
}
/** Read a `docker save` archive (plain or gzipped tar). Nothing is extracted to disk. */
function readDockerSave(filePath, raw, label) {
    const outer = parseTar(maybeGunzip(raw));
    const byName = new Map(outer.map((e) => [e.name.replace(/^\.\//, ""), e]));
    const manifestEntry = byName.get("manifest.json");
    if (!manifestEntry?.content)
        throw new Error(`not a docker-save archive (no manifest.json): ${filePath}`);
    const manifest = JSON.parse(manifestEntry.content.toString("utf8"));
    const first = manifest[0];
    if (!first)
        throw new Error("empty manifest.json");
    const configEntry = byName.get(first.Config.replace(/^\.\//, ""));
    if (!configEntry?.content)
        throw new Error(`image config missing from archive: ${first.Config}`);
    const configBytes = configEntry.content;
    const config = JSON.parse(configBytes.toString("utf8"));
    const layerBlobs = first.Layers.map((layerPath) => {
        const entry = byName.get(layerPath.replace(/^\.\//, ""));
        if (!entry?.content)
            throw new Error(`layer missing from archive: ${layerPath}`);
        return { label: layerPath, bytes: entry.content };
    });
    const { files, layerFileCounts, layerDiffIds } = applyLayers(layerBlobs);
    return {
        source: label ?? filePath,
        format: "docker-save",
        imageId: "sha256:" + sha256(configBytes),
        configDigest: "sha256:" + sha256(configBytes),
        repoRef: first.RepoTags?.[0] ?? null,
        config,
        layerCount: first.Layers.length,
        layerDigests: layerBlobs.map((l) => "sha256:" + sha256(l.bytes)),
        layerDiffIds,
        layerCreatedBy: historyEntries(config),
        files,
        layerFileCounts,
    };
}
/**
 * Read an OCI image layout archive (`index.json` + `blobs/sha256/...`), which is what
 * BuildKit, `docker buildx --output type=oci`, podman and `skopeo copy` produce.
 */
function readOciLayout(filePath, raw, label) {
    const outer = parseTar(maybeGunzip(raw));
    const byName = new Map(outer.map((e) => [e.name.replace(/^\.\//, ""), e]));
    const indexEntry = byName.get("index.json");
    if (!indexEntry?.content)
        throw new Error(`not an OCI layout archive (no index.json): ${filePath}`);
    const index = JSON.parse(indexEntry.content.toString("utf8"));
    const blob = (digest) => {
        const name = `blobs/sha256/${digest.replace(/^sha256:/, "")}`;
        const entry = byName.get(name);
        if (!entry?.content)
            throw new Error(`blob missing from archive: ${digest}`);
        const bytes = entry.content;
        if ("sha256:" + sha256(bytes) !== digest)
            throw new Error(`blob digest mismatch for ${digest}`);
        return bytes;
    };
    // A multi-arch layout lists one manifest per platform; pick linux/amd64 when the
    // descriptors say which platform they are, otherwise take the first entry.
    const candidates = index.manifests ?? [];
    const first = candidates.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64") ?? candidates[0];
    if (!first)
        throw new Error("empty index.json");
    let manifestDoc = JSON.parse(blob(first.digest).toString("utf8"));
    let manifestDescriptor = first;
    if (manifestDoc.manifests?.length) {
        const pick = manifestDoc.manifests.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64") ?? manifestDoc.manifests[0];
        if (!pick)
            throw new Error("image index has no manifests");
        manifestDescriptor = pick;
        manifestDoc = JSON.parse(blob(pick.digest).toString("utf8"));
    }
    if (!manifestDoc.config || !manifestDoc.layers)
        throw new Error("image manifest is missing config or layers");
    const configBytes = blob(manifestDoc.config.digest);
    const config = JSON.parse(configBytes.toString("utf8"));
    const layerBlobs = manifestDoc.layers.map((l) => ({ label: l.digest, bytes: blob(l.digest) }));
    const { files, layerFileCounts, layerDiffIds } = applyLayers(layerBlobs);
    return {
        source: label ?? filePath,
        format: "oci-layout",
        imageId: "sha256:" + sha256(configBytes),
        configDigest: manifestDoc.config.digest,
        repoRef: manifestDescriptor.annotations?.["org.opencontainers.image.ref.name"] ?? first.annotations?.["org.opencontainers.image.ref.name"] ?? null,
        config,
        layerCount: layerBlobs.length,
        layerDigests: layerBlobs.map((l) => "sha256:" + sha256(l.bytes)),
        layerDiffIds,
        layerCreatedBy: historyEntries(config),
        files,
        layerFileCounts,
    };
}
/** Read a docker-save or OCI-layout image archive. Nothing is extracted to disk. */
export function readImageArchive(filePath, raw, label) {
    const outer = parseTar(maybeGunzip(raw));
    const names = new Set(outer.map((e) => e.name.replace(/^\.\//, "")));
    if (names.has("manifest.json"))
        return readDockerSave(filePath, raw, label);
    if (names.has("index.json") && names.has("oci-layout"))
        return readOciLayout(filePath, raw, label);
    throw new Error(`unrecognized image archive (expected docker-save manifest.json or OCI index.json): ${filePath}`);
}
