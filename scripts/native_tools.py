#!/usr/bin/env python3
"""Install pinned native diagnostic binaries into a new, private datastore directory."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tarfile
from urllib.request import urlopen

from native_stack import require_allocation


# Digests supplied by the official GitHub release asset metadata, checked 2026-10-25.
ASSETS = (
    ("fabric", "https://github.com/hyperledger/fabric/releases/download/v2.5.16/hyperledger-fabric-linux-amd64-2.5.16.tar.gz",
     "18c91e7f2f11b601e6622cc70454d568af897707ee9adf111e9fa91a233881bf"),
    ("foundry", "https://github.com/foundry-rs/foundry/releases/download/v1.8.6/foundry_v1.8.6_linux_amd64.tar.gz",
     "58850106984038f3a7200f38a4182c8cb423d3a4f4c7848eacbc2453e6bc35fc"),
)


def install(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / "install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ready = root / "ready.json"
        if ready.exists():
            info = json.loads(ready.read_text())
            for name, digest in info["files"].items():
                if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
                    raise RuntimeError("installed native tool checksum mismatch")
            return
        info = dict(assets=[], files={})
        for name, url, digest in ASSETS:
            target = root / name
            if target.exists():
                raise RuntimeError(f"incomplete installation exists; review before replacement: {target}")
            archive = root / f"{name}.tar.gz"
            print(f"Downloading {url}", flush=True)
            with urlopen(url, timeout=120) as response, archive.open("wb") as output:
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
                raise RuntimeError(f"upstream archive checksum mismatch: {name}")
            target.mkdir(mode=0o700)
            with tarfile.open(archive) as source:
                members = [m for m in source if name == "fabric" or m.name.removeprefix("./") == "anvil"]
                source.extractall(target, members=members, filter="data")
            info["assets"].append(dict(name=name, url=url, sha256=digest))
            for path in target.rglob("*"):
                if path.is_file():
                    info["files"][str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
        for file in ("fabric/bin/orderer", "fabric/bin/peer", "fabric/config/core.yaml", "foundry/anvil"):
            if file not in info["files"]:
                raise RuntimeError(f"missing required native tool: {file}")
        ready.write_text(json.dumps(info, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    require_allocation()
    os.umask(0o077)
    install(args.root)
