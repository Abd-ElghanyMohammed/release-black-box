#!/usr/bin/env python3
"""
Dev-only helper: pull a public image from Docker Hub into two local archive formats so the
reader can be checked against a real registry artifact.

  python3 scripts/pull-image.py library/alpine 3.20 /tmp/real-image

Writes:
  alpine-oci.tar        OCI image layout (index.json + blobs/sha256), what BuildKit/podman emit
  alpine-docker-save.tar  docker-save layout (manifest.json + <config digest>.json + <id>/layer.tar)
  expected.json         facts computed here, independently of the TypeScript reader

This script talks to the network; the tool itself never does.
"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request

ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def get(url, token=None, accept=None):
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if accept:
        req.add_header("Accept", accept)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read(), dict(r.headers)


def sha(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def add(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = 1700000000
    tar.addfile(info, io.BytesIO(data))


def main():
    repo, tag, out = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    token = json.loads(
        get(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull")[0]
    )["token"]
    base = f"https://registry-1.docker.io/v2/{repo}"

    index_bytes, index_headers = get(f"{base}/manifests/{tag}", token, ACCEPT)
    index = json.loads(index_bytes)
    if "manifests" in index:
        pick = next(
            m for m in index["manifests"] if m.get("platform", {}).get("os") == "linux" and m["platform"].get("architecture") == "amd64"
        )
        manifest_bytes, _ = get(f"{base}/manifests/{pick['digest']}", token, ACCEPT)
        manifest = json.loads(manifest_bytes)
    else:
        pick = None
        manifest, manifest_bytes = index, index_bytes

    config_bytes, _ = get(f"{base}/blobs/{manifest['config']['digest']}", token)
    assert sha(config_bytes) == manifest["config"]["digest"], "config digest mismatch"
    config = json.loads(config_bytes)

    layers = []
    for layer in manifest["layers"]:
        blob, _ = get(f"{base}/blobs/{layer['digest']}", token)
        assert sha(blob) == layer["digest"], "layer digest mismatch"
        layers.append((layer, blob))

    slug = repo.split("/")[-1]
    # OCI image layout: blobs kept exactly as the registry served them.
    with tarfile.open(os.path.join(out, f"{slug}-oci.tar"), "w") as tar:
        add(tar, "oci-layout", json.dumps({"imageLayoutVersion": "1.0.0"}).encode())
        entry = {
            "mediaType": manifest.get("mediaType", "application/vnd.oci.image.manifest.v1+json"),
            "digest": sha(manifest_bytes),
            "size": len(manifest_bytes),
            "annotations": {"org.opencontainers.image.ref.name": f"{repo}:{tag}"},
        }
        if pick:
            entry["platform"] = pick["platform"]
        add(tar, "index.json", json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [entry]}).encode())
        add(tar, f"blobs/sha256/{sha(manifest_bytes)[7:]}", manifest_bytes)
        add(tar, f"blobs/sha256/{sha(config_bytes)[7:]}", config_bytes)
        for layer, blob in layers:
            add(tar, f"blobs/sha256/{layer['digest'][7:]}", blob)

    # docker-save layout: uncompressed layer.tar files, config named by its digest.
    config_name = sha(config_bytes)[7:] + ".json"
    layer_names = [f"l{i + 1}/layer.tar" for i in range(len(layers))]
    with tarfile.open(os.path.join(out, f"{slug}-docker-save.tar"), "w") as tar:
        add(tar, config_name, config_bytes)
        for name, (layer, blob) in zip(layer_names, layers):
            raw = gzip.decompress(blob) if blob[:2] == b"\x1f\x8b" else blob
            add(tar, name, raw)
        add(
            tar,
            "manifest.json",
            json.dumps([{"Config": config_name, "RepoTags": [f"{repo}:{tag}"], "Layers": layer_names}]).encode(),
        )
        add(tar, "repositories", json.dumps({repo: {tag: sha(config_bytes)[7:]}}).encode())

    # Independent facts, computed without the TypeScript reader.
    files = {}
    for layer, blob in layers:
        raw = gzip.decompress(blob) if blob[:2] == b"\x1f\x8b" else blob
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            for member in t.getmembers():
                name = "/" + member.name.lstrip("./")
                base = os.path.basename(name)
                parent = os.path.dirname(name)
                if base == ".wh..wh..opq":
                    for k in [k for k in files if k.startswith(parent + "/")]:
                        del files[k]
                elif base.startswith(".wh."):
                    target = parent + "/" + base[4:]
                    for k in [k for k in files if k == target or k.startswith(target + "/")]:
                        del files[k]
                elif member.isfile():
                    files[name] = member.size

    expected = {
        "source": f"{repo}:{tag}",
        "registry": "registry-1.docker.io",
        "config_digest": sha(config_bytes),
        "config_size": len(config_bytes),
        "layer_digests": [layer["digest"] for layer, _ in layers],
        "diff_ids": config.get("rootfs", {}).get("diff_ids", []),
        "config_user": config.get("config", {}).get("User", ""),
        "architecture": config.get("architecture"),
        "os": config.get("os"),
        "file_count": len(files),
        "sample_files": sorted(files)[:8],
        "pulled_at": __import__("datetime").datetime.utcnow().isoformat() + "Z",
    }
    with open(os.path.join(out, "expected.json"), "w") as f:
        json.dump(expected, f, indent=2)
    print(json.dumps({k: v for k, v in expected.items() if k != "sample_files"}, indent=2))


if __name__ == "__main__":
    main()
