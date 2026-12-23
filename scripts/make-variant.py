#!/usr/bin/env python3
"""
Dev-only helper for the walkthrough: take a real OCI layout archive and produce a second,
"next release" layout that differs by exactly one added file.

  python3 scripts/make-variant.py /tmp/real-image/alpine-oci.tar /tmp/real-image/alpine-variant-oci.tar

The new layer is a gzipped tar containing /etc/rbx-demo-release.conf. The config gets a new
diff_id, a new history entry and a different revision label, so the image digest changes the way
a real rebuild would. The base layers are reused byte-for-byte.
"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile


def sha(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def read_tar(path):
    entries = {}
    with tarfile.open(path) as t:
        for m in t.getmembers():
            if m.isfile():
                entries[m.name] = t.extractfile(m).read()
    return entries


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 1735000000
    tar.addfile(info, io.BytesIO(data))


def main():
    src, dst = sys.argv[1], sys.argv[2]
    entries = read_tar(src)
    index = json.loads(entries["index.json"])
    manifest_digest = index["manifests"][0]["digest"]
    manifest = json.loads(entries[f"blobs/sha256/{manifest_digest[7:]}"])
    config_bytes = entries[f"blobs/sha256/{manifest['config']['digest'][7:]}"]

    # The new layer: one small file, added to the image the way a real build would add it.
    payload = b"# Added by the walkthrough variant build.\nrelease=demo-2\n"
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as t:
        add(t, "etc/rbx-demo-release.conf", payload)
    raw_layer = inner.getvalue()
    layer_blob = gzip.compress(raw_layer, 9)

    config = json.loads(config_bytes)
    config["created"] = "2026-12-23T00:00:00Z"
    config.setdefault("rootfs", {}).setdefault("diff_ids", []).append(sha(raw_layer))
    config.setdefault("config", {}).setdefault("Labels", {})["org.opencontainers.image.revision"] = "demo-variant-2"
    config.setdefault("history", []).append({"created": "2026-12-23T00:00:00Z", "created_by": "walkthrough: add /etc/rbx-demo-release.conf"})
    new_config = json.dumps(config).encode()

    new_manifest = {
        "schemaVersion": 2,
        "mediaType": manifest.get("mediaType", "application/vnd.oci.image.manifest.v1+json"),
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(new_config), "size": len(new_config)},
        "layers": list(manifest["layers"])
        + [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(layer_blob), "size": len(layer_blob)}],
    }
    manifest_bytes = json.dumps(new_manifest).encode()
    new_index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": new_manifest["mediaType"],
                "digest": sha(manifest_bytes),
                "size": len(manifest_bytes),
                "annotations": {"org.opencontainers.image.ref.name": "rbx-demo/alpine:variant-2"},
            }
        ],
    }

    with tarfile.open(dst, "w") as out:
        add(out, "oci-layout", entries["oci-layout"])
        add(out, "index.json", json.dumps(new_index).encode())
        add(out, f"blobs/sha256/{sha(manifest_bytes)[7:]}", manifest_bytes)
        add(out, f"blobs/sha256/{sha(new_config)[7:]}", new_config)
        for layer in manifest["layers"]:
            digest = layer["digest"]
            add(out, f"blobs/sha256/{digest[7:]}", entries[f"blobs/sha256/{digest[7:]}"])
        add(out, f"blobs/sha256/{sha(layer_blob)[7:]}", layer_blob)

    print(json.dumps({"path": dst, "imageId": sha(new_config), "layers": len(new_manifest["layers"])}, indent=2))


if __name__ == "__main__":
    main()
