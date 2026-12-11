#!/usr/bin/env python3
"""Keep the exact kernel build and test binaries of a validation run.

The CI runner is temporary: without this, the kernel the tests ran on is gone after the run. The
capture lets other tools analyse the same objects against the same kernel BTF offline, and replay
them on the same kernel image without recompiling. Run after run-selftests.sh and harness.py.

  capture.py [OUT]    default OUT: validation/kernel-build
  Env: KERNEL_SRC (default ~/linux), OBJCOPY (default objcopy)

OUT gets the kernel image, its raw BTF and .notes (build id) sections, .config, System.map, the
harness's compiled test objects with their test sources, the loader, the libbpf.a the loader links,
and manifest.json with
the kernel and repository commits, toolchain versions and a sha256 per file.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def out_of(*cmd, cwd=None) -> str:
    """First output line of a command, or "unknown" if it is missing or fails."""
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    except FileNotFoundError:
        return "unknown"
    lines = (r.stdout or r.stderr).strip().splitlines()
    return lines[0] if r.returncode == 0 and lines else "unknown"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def libbpf_version(header: Path) -> str:
    if not header.exists():
        return "unknown"
    v = dict(re.findall(r"#define LIBBPF_(MAJOR|MINOR)_VERSION (\d+)", header.read_text()))
    return f"{v['MAJOR']}.{v['MINOR']}" if len(v) == 2 else "unknown"


def main() -> int:
    ksrc = Path(os.environ.get("KERNEL_SRC", Path.home() / "linux"))
    sel = ksrc / "tools/testing/selftests/sched_ext"
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "validation/kernel-build"
    build = REPO / "validation/results/build"
    commit = out_of("git", "rev-parse", "HEAD", cwd=ksrc)
    if commit != (REPO / "KERNEL_COMMIT").read_text().strip():
        sys.exit(f"capture: {ksrc} is at {commit}, not the pinned KERNEL_COMMIT")
    if out.exists():
        shutil.rmtree(out)
    (out / "objects").mkdir(parents=True)

    image = ksrc / out_of("make", "-s", "image_name", cwd=ksrc)
    copies = {image.name: image, "config": ksrc / ".config", "System.map": ksrc / "System.map",
              "libbpf.a": sel / "build/obj/libbpf/libbpf.a", "loader": build / "loader"}
    copies |= {f"objects/{o.name}": o for o in sorted(build.glob("*.bpf.o"))}
    # each object's source, so a replay takes its expectations from the test that was built, not the checkout
    copies |= {f"tests/{t.parent.name}/{t.name}": t for o in build.glob("*.bpf.o")
               for t in (REPO / "validation/tests").glob(f"*/{o.name.removesuffix('.bpf.o')}.bpf.c")}
    missing = [str(p) for p in copies.values() if not p.is_file()]
    if missing or not any(build.glob("*.bpf.o")):
        sys.exit(f"capture: missing build outputs (run run-selftests.sh and harness.py first): {missing or build}")
    for name, src in copies.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out / name)
    # raw sections of vmlinux: .BTF is what /sys/kernel/btf/vmlinux serves, .notes carries the build id
    objcopy = os.environ.get("OBJCOPY", "objcopy")
    subprocess.run([objcopy, "--dump-section", f".BTF={out / 'kernel.btf'}",
                    "--dump-section", f".notes={out / 'notes'}", str(ksrc / "vmlinux"), str(out / ".vmlinux.discard")],
                   check=True)
    (out / ".vmlinux.discard").unlink()

    manifest = {
        "format": "scxa-kernel-build-v1",
        "kernel_version": (REPO / "KERNEL_VERSION").read_text().strip(),
        "kernel_commit": commit,
        "kernel_release": out_of("make", "-s", "kernelrelease", cwd=ksrc),
        "repository_commit": os.environ.get("GITHUB_SHA") or out_of("git", "rev-parse", "HEAD", cwd=REPO),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "image": image.name,
        "toolchain": {"cc": out_of("cc", "--version"), "clang": out_of("clang", "--version"),
                      "pahole": out_of("pahole", "--version"), "objcopy": out_of(objcopy, "--version"),
                      "libbpf": libbpf_version(sel / "build/include/bpf/libbpf_version.h"),
                      "virtme-ng": out_of("vng", "--version")},
        "files": {p.relative_to(out).as_posix(): {"sha256": sha256(p), "size": p.stat().st_size}
                  for p in sorted(out.rglob("*")) if p.is_file()},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(f"captured {len(manifest['files'])} files in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
