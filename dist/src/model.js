import { buildInventory, packageFiles } from "./inventory.js";
function asArray(v) {
    if (!v)
        return [];
    return Array.isArray(v) ? v : [v];
}
export function configFacts(archive) {
    const c = archive.config.config ?? {};
    const rawUser = (c.User ?? "").trim();
    const namePart = rawUser.split(":")[0] ?? "";
    let userKind = "non-root";
    if (rawUser === "")
        userKind = "implicit-root";
    else if (namePart === "root")
        userKind = "root-name";
    else if (namePart === "0")
        userKind = "root-uid";
    const env = {};
    for (const pair of c.Env ?? []) {
        const idx = pair.indexOf("=");
        if (idx > 0)
            env[pair.slice(0, idx)] = pair.slice(idx + 1);
    }
    const labels = c.Labels ?? {};
    return {
        defaultUser: rawUser,
        userIsRoot: userKind !== "non-root",
        userKind,
        env,
        entrypoint: asArray(c.Entrypoint),
        cmd: asArray(c.Cmd),
        workingDir: c.WorkingDir ?? "",
        sourceRevision: labels["org.opencontainers.image.revision"] ?? labels["com.codewealth.source-revision"] ?? labels["org.opencontainers.image.version"] ?? null,
        labels,
        created: archive.config.created ?? null,
    };
}
export function makeRecord(archive, opts) {
    const inv = buildInventory(archive.files);
    const packages = inv.packages.map((p) => ({ ...p, files: packageFiles(archive.files, p) }));
    const files = [...archive.files.values()]
        .map((f) => ({ path: f.path, layer: f.layer, size: f.size, sha256: f.sha256, kind: f.kind }))
        .sort((a, b) => a.path.localeCompare(b.path));
    return {
        imageId: archive.imageId,
        service: opts.service,
        fixtureId: opts.fixtureId,
        archiveName: opts.archiveName,
        archiveSha256: opts.archiveSha256,
        inspectedAt: opts.inspectedAt ?? new Date().toISOString(),
        format: archive.format,
        repoRef: archive.repoRef,
        layerCount: archive.layerCount,
        layerDigests: archive.layerDigests,
        layerCreatedBy: archive.layerCreatedBy,
        config: configFacts(archive),
        inventory: { packages, sources: inv.sources, notes: inv.notes },
        files,
        baselineImageId: opts.baselineImageId ?? null,
    };
}
export function shortId(imageId) {
    return imageId.replace(/^sha256:/, "").slice(0, 12);
}
