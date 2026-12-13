#!/usr/bin/env python3
"""Build each validation test, run it in a fresh VM and classify what the kernel did.

  harness.py [TEST.bpf.c ...]         host side; default: every validation/tests/{pass,fail}/*.bpf.c
  harness.py --replay DIR [TEST ...]  no build: run the objects, loader and test sources of a
                                      kernel-build capture (validation/vm/capture.py) on its kernel
                                      image, after checking the capture is complete and matches its
                                      manifest; each test first checks the booted kernel's BTF and
                                      build id against the capture
  harness.py guest [--offline-cpu N] OBJ LOADER SECS [BTF_SHA256 NOTES_SHA256]
                                      inside the VM (started by the host side)

Each test declares `scxa: invariant=<id> expect=<outcome> [kfunc=<name>] [rule=<catalog rule id>]
[reason="<substring>"] [offline_cpu=<n>]` in a comment; with reason, the outcome's reason must also contain that
substring. With offline_cpu, the guest takes that CPU offline (sysfs) before the scheduler is loaded.
Needs the kernel and the sched_ext selftests already built in $KERNEL_SRC (validation/vm/run-selftests.sh).
Env: KERNEL_SRC (default ~/linux), CPUS, MEM, SECS (seconds of load per test, default 5),
TIMEOUT (seconds per VM run including boot, default 120 + SECS).
"""
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parents[2]
TESTS = REPO / "validation" / "tests"
RESULTS = REPO / "validation" / "results"  # inside the repo: the guest cannot see the host's /tmp
OUTCOMES = ("verifier_reject", "runtime_error", "lockdep", "warn", "ok")  # what a test may expect
HARNESS_OUTCOMES = ("build_error", "harness_error", "timeout")  # the test could not be judged
FIELDS = ("invariant", "expect", "kfunc", "rule", "reason", "offline_cpu")
HEADER = re.compile(r"scxa:((?:\s+\w+=(?:\"[^\"]*\"|\S+))+)")
FIELD = re.compile(r"(\w+)=(?:\"([^\"]*)\"|(\S+))")
MARK = "SCXA_RESULT "
XLATED = re.compile(r"^SCXA_XLATED (\S+) (\d+) (\S*)$", re.M)
XLATED_ERR = re.compile(r"^SCXA_XLATED_ERR (\S+) (.*)$", re.M)
KFUNC = re.compile(r"^SCXA_KFUNC (\S+) (\d+) (\S+) btf_id=(-?\d+)$", re.M)
CAPTURE_FORMAT = "scxa-kernel-build-v1"
CAPTURE_FILES = ("bzImage", "kernel.btf", "notes", "config", "System.map", "loader", "libbpf.a")
CAPTURE_CONFIG = ("CONFIG_SCHED_CLASS_EXT=y", "CONFIG_DEBUG_INFO_BTF=y")
LOAD_LOG = "-- BEGIN PROG LOAD LOG --"

LOCKDEP = re.compile(
    r"^.*(WARNING: (possible |inconsistent lock|suspicious RCU|bad unlock|lock held|held lock|.*lock order)"
    r"|BUG: (sleeping function called|scheduling while atomic)).*$", re.M)
SCX_ERROR = re.compile(
    r'^.*sched_ext: BPF scheduler "([^"]+)" disabled \((runtime error|scx_bpf_error|runnable task stall)\).*$', re.M)
DISABLED = re.compile(r'^.*sched_ext: BPF scheduler "([^"]+)" disabled \(([^)]*)\).*$', re.M)
WARN = re.compile(r"^.*(WARNING: |BUG: |Oops).*$", re.M)


def parse_header(path):
    """Return {invariant, expect, kfunc, rule, reason, offline_cpu} from the test's `scxa:` comment."""
    m = HEADER.search(Path(path).read_text())
    h = dict.fromkeys(FIELDS, "")
    found = {k: a or b for k, a, b in FIELD.findall(m.group(1))} if m else {}
    h |= found
    if (h["expect"] not in OUTCOMES or not h["invariant"] or set(found) - set(FIELDS)
            or (h["offline_cpu"] and not h["offline_cpu"].isdigit())):
        raise ValueError(f"{path}: needs a `scxa: invariant=<id> expect=<{'|'.join(OUTCOMES)}> "
                         f"[kfunc=<name>] [rule=<id>] [reason=\"...\"] [offline_cpu=<n>]` comment")
    return h


def dump_evidence(log):
    """(status, kfuncs) from the loader's dump of the attached programs.

    status: "complete" (every kfunc call in every dumped program has exactly one resolution line),
    "none" (no dump: the load or attach failed, or a loader without the dump), or "incomplete: ..." /
    "invalid: ...". kfuncs ("prog:function#btf_id") is filled only when complete; the function may be
    "unresolved" or "ambiguous" with btf_id -1 when the kernel hid the target or kallsyms had aliases.
    """
    progs = {}
    for prog, n, hexed in XLATED.findall(log):
        n = int(n)
        if prog in progs or n == 0 or len(hexed) != 16 * n or not re.fullmatch(r"[0-9a-f]+", hexed):
            return f"invalid: malformed dump of {prog}", []
        raw = bytes.fromhex(hexed)  # struct bpf_insn: code, dst:4|src:4, off, imm (little endian)
        progs[prog] = {i for i in range(n) if raw[8 * i] == 0x85 and raw[8 * i + 1] >> 4 == 2}
    if XLATED_ERR.search(log):
        prog, why = XLATED_ERR.search(log).groups()
        return f"incomplete: no dump of {prog}: {why}", []
    if not progs:
        return ("invalid: kfunc lines without a dump" if KFUNC.search(log) else "none"), []
    seen = {}
    for prog, i, func, btf_id in KFUNC.findall(log):
        if int(i) not in progs.get(prog, ()) or (prog, int(i)) in seen:
            return f"invalid: {prog} insn {i} is not a kfunc call of the dump", []
        seen[prog, int(i)] = f"{prog}:{func}#{btf_id}"
    if any((prog, i) not in seen for prog, calls in progs.items() for i in calls):
        return "invalid: a kfunc call of the dump has no resolution", []
    return "complete", sorted(set(seen.values()))


def last_line(text):
    return (text.strip().splitlines() or [""])[-1]


def verifier_reason(out):
    log = out.split(LOAD_LOG)[-1].split("-- END PROG LOAD LOG --")[0]
    lines = [l.strip() for l in log.splitlines()
             if l.strip() and not l.startswith(("processed ", "verification time", "stack depth"))]
    return lines[-1] if lines else last_line(out)


def disabled_reason(dmesg, m):
    detail = re.search(rf"^.*sched_ext: {re.escape(m.group(1))}: (.*)$", dmesg, re.M)
    return f"{m.group(2)}: {detail.group(1).strip()}" if detail else m.group(2)


def classify(rc, out, dmesg, state="enabled"):
    """rc: loader exit code (0 = still attached at the end); state: /sys/kernel/sched_ext/state
    read at the end of the load. Returns (outcome, reason)."""
    if rc == 1:
        return "harness_error", f"loader exit 1: {last_line(out)}"
    if rc == 2:  # bpf_object__load() failed; only a kernel verifier log makes it a verifier reject
        if LOAD_LOG in out:
            return "verifier_reject", verifier_reason(out)
        return "harness_error", f"load failed without a verifier log: {last_line(out)}"
    if m := LOCKDEP.search(dmesg):
        return "lockdep", m.group(0).strip()
    if m := SCX_ERROR.search(dmesg):
        return "runtime_error", disabled_reason(dmesg, m)
    if m := WARN.search(dmesg):
        return "warn", m.group(0).strip()
    if rc != 0:
        return "runtime_error", f"loader exit {rc}: {last_line(out)}"
    if state != "enabled":  # e.g. scx_bpf_exit(): pr_info "disabled (unregistered from BPF)"
        m = DISABLED.search(dmesg)
        return "runtime_error", f"scheduler {state} under load" + (f": {disabled_reason(dmesg, m)}" if m else "")
    return "ok", ""


def debug_locks():
    """False if lockdep already turned itself off (it reports only once per boot)."""
    try:
        m = re.search(r"debug_locks:\s+(\d+)", Path("/proc/lockdep_stats").read_text())
    except OSError:
        return True
    return not m or m.group(1) != "0"


def booted_identity():
    """sha256 of the running kernel's BTF and .notes (build id); "" where unreadable."""
    ident = {}
    for key, path in (("btf_sha256", "/sys/kernel/btf/vmlinux"), ("notes_sha256", "/sys/kernel/notes")):
        try:
            ident[key] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:
            ident[key] = ""
    return ident


def take_offline(cpu, sysfs="/sys/devices/system/cpu"):
    """Take `cpu` offline; return why not, or "" once its online file reads 0."""
    online = Path(sysfs, f"cpu{cpu}", "online")
    try:
        online.write_text("0")
        state = online.read_text().strip()
    except OSError as e:
        return f"cannot take CPU {cpu} offline: {e}"
    return "" if state == "0" else f"CPU {cpu} still online after the offline request ({state!r})"


def guest(obj, loader, secs, expect_btf="", expect_notes="", offline_cpu=""):
    booted = booted_identity()

    def result(outcome, reason, rc=None, state=""):
        print(MARK + json.dumps({"outcome": outcome, "reason": reason, "loader_rc": rc, "scx_state": state,
                                 "booted": booted}))

    # a replay must run on the captured build: check before any object is loaded
    want = {"btf_sha256": expect_btf, "notes_sha256": expect_notes}
    if any(want.values()) and (not all(booted.values()) or booted != want):
        return result("harness_error", f"booted kernel is not the captured build: booted {booted}, captured {want}")
    if not debug_locks():
        print(f"--- dmesg ---\n{subprocess.run(['dmesg'], capture_output=True, text=True).stdout}")
        return result("harness_error", "lockdep was already disabled before the test (boot-time splat)")
    if offline_cpu:  # before dmesg -C: the hotplug messages are setup, not the test's outcome
        why = take_offline(offline_cpu)
        if why:
            return result("harness_error", why)
    subprocess.run(["dmesg", "-C"], check=True)
    print("--- loader ---", flush=True)  # streamed, so a host-side timeout still keeps it
    p = subprocess.Popen([loader, obj], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out, attached = [], False
    for line in p.stdout:  # until attached, or EOF if load/attach failed
        out.append(line)
        print(line, end="", flush=True)
        if line.startswith("SCXA_ATTACHED"):
            attached = True
            break
    if attached:
        # fork-heavy load drives select_cpu/enqueue/dispatch and task init/exit paths
        load = [subprocess.Popen(["sh", "-c", "while :; do /bin/true; done"]) for _ in range(os.cpu_count())]
        time.sleep(secs)
        state = Path("/sys/kernel/sched_ext/state").read_text().strip()
        for w in load:
            w.kill()
            w.wait()
    else:
        p.wait()
        state = Path("/sys/kernel/sched_ext/state").read_text().strip()
    rc = p.poll()
    if rc is None:
        p.terminate()
        rc = 0
    rest = p.communicate()[0]
    out.append(rest)
    print(rest, end="")
    time.sleep(1)  # let the disable work print
    dmesg = subprocess.run(["dmesg"], capture_output=True, text=True).stdout
    print(f"\n--- dmesg ---\n{dmesg}")
    result(*classify(rc, "".join(out), dmesg, state), rc, state)


def make_var(sel, var):
    rule = f"print-%:\n\t@echo $($*)\n"
    return subprocess.run(["make", "-s", "-C", sel, "-f", "Makefile", "-f", "-", f"print-{var}"],
                          input=rule, capture_output=True, text=True, check=True).stdout.strip()


def run_vm(cmd, cwd, timeout):
    """Run the VM; on timeout kill its whole process group (vng + qemu). Returns (log, timed_out)."""
    p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         start_new_session=True)
    try:
        return p.communicate(timeout=timeout)[0], False
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return p.communicate()[0], True


def verify_capture(cap):
    """manifest.json of a complete kernel-build capture whose files all match it.

    Integrity only: matching hashes say the files are the ones the manifest lists, not who produced them.
    """
    def bad(why):
        raise ValueError(f"{cap}: {why}")

    m = json.loads((cap / "manifest.json").read_text())
    files = m.get("files") if isinstance(m, dict) else None
    if not isinstance(files, dict) or m.get("format") != CAPTURE_FORMAT:
        bad(f"not a {CAPTURE_FORMAT} capture")
    if m.get("kernel_commit") != (REPO / "KERNEL_COMMIT").read_text().strip() \
            or m.get("kernel_version") != (REPO / "KERNEL_VERSION").read_text().strip():
        bad("not built from the pinned kernel")
    if not re.fullmatch(r"[0-9a-f]{40}", str(m.get("repository_commit"))) \
            or not re.fullmatch(r"[1-9][0-9]*", str(m.get("run_id"))) or m.get("image") != "bzImage":
        bad("repository commit, run id or image missing or malformed")
    for name in files:
        pp = PurePosixPath(name)
        if "\\" in name or pp.is_absolute() or ".." in pp.parts or pp.as_posix() != name:
            bad(f"unsafe path {name!r}")
    if {p.relative_to(cap).as_posix() for p in cap.rglob("*") if p.is_file()} - {"manifest.json"} != set(files):
        bad("files differ from the manifest")
    objects = [n for n in files if n.startswith("objects/") and n.endswith(".bpf.o")]
    missing = [n for n in CAPTURE_FILES if n not in files]
    missing += [f"source of {o}" for o in objects if len(captured_sources(files, o)) != 1]
    if missing or not objects:
        bad(f"incomplete: missing {missing or 'objects'}")
    for name, rec in files.items():
        data = (cap / name).read_bytes()
        if not data or len(data) != rec.get("size") or hashlib.sha256(data).hexdigest() != rec.get("sha256"):
            bad(f"{name} is empty or does not match the manifest")
    config = (cap / "config").read_text().splitlines()
    if any(c not in config for c in CAPTURE_CONFIG):
        bad(f"config lacks {CAPTURE_CONFIG}")
    return m


def captured_sources(files, obj):
    """The captured test source(s) an object was built from: tests/<dir>/<name>.bpf.c, one directory
    level (pass/, fail/, behaviour/), as capture.py copies them."""
    name = PurePosixPath(obj).name.removesuffix(".bpf.o")
    return [n for n in files if (p := PurePosixPath(n)).name == f"{name}.bpf.c"
            and len(p.parts) == 3 and p.parts[0] == "tests"]


def host(tests, replay=None):
    build, logs = RESULTS / "build", RESULTS / "logs"
    build.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    secs = os.environ.get("SECS", "5")
    timeout = float(os.environ.get("TIMEOUT", 120 + float(secs)))
    vng = ["vng", "--user", "root", "--cpus", os.environ.get("CPUS", "4"),
           "--memory", os.environ.get("MEM", "4G")]
    if replay:  # same image, objects, loader and test sources as the captured run: nothing is rebuilt
        cap = Path(replay).resolve()
        manifest = verify_capture(cap)
        files = manifest["files"]
        captured = sorted(captured_sources(files, n)[0] for n in files if n.startswith("objects/"))
        if tests:  # requested by file name; the captured copy is what runs and what sets expectations
            names = {Path(t).name for t in tests}
            unknown = names - {PurePosixPath(c).name for c in captured}
            if unknown:
                raise ValueError(f"{cap}: no captured test {sorted(unknown)}")
            captured = [c for c in captured if PurePosixPath(c).name in names]
        tests = [cap / c for c in captured]
        harness_rev = os.environ.get("GITHUB_SHA") or subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip()
        loader, vm_cwd = cap / "loader", cap
        os.chmod(loader, 0o755)  # artifact downloads drop the exec bit
        vng += ["--run", str(cap / manifest["image"]), "--"]
        expect_boot = [files["kernel.btf"]["sha256"], files["notes"]["sha256"]]
    else:
        ksrc = Path(os.environ.get("KERNEL_SRC", Path.home() / "linux"))
        sel = ksrc / "tools/testing/selftests/sched_ext"
        loader, vm_cwd, expect_boot = build / "loader", ksrc, []
        subprocess.run(["cc", "-O2", "-g", f"-I{sel}/build/include", f"-I{ksrc}/tools/include/uapi",
                        str(Path(__file__).parent / "loader.c"), f"{sel}/build/obj/libbpf/libbpf.a",
                        "-lelf", "-lz", "-lzstd", "-o", str(loader)], check=True)
        clang = make_var(sel, "CLANG") or "clang"
        cflags = shlex.split(make_var(sel, "BPF_CFLAGS"))
        vng += ["--"]

    outcomes = RESULTS / "outcomes.jsonl"
    outcomes.write_text("")
    failed = 0
    for test in tests:
        test = Path(test).resolve()
        name = test.name.removesuffix(".bpf.c")
        h = parse_header(test)
        obj = (cap / "objects" if replay else build) / f"{name}.bpf.o"
        if replay:
            label = "validation/" + test.relative_to(cap).as_posix()
            src = test.relative_to(cap).as_posix()
            replayed = {"capture_run": manifest["run_id"], "capture_commit": manifest["repository_commit"],
                        "object_sha256": files[f"objects/{name}.bpf.o"]["sha256"],
                        "source_sha256": files[src]["sha256"],
                        "harness_commit": harness_rev, "harness_run": os.environ.get("GITHUB_RUN_ID", "")}
        else:
            label = test.relative_to(REPO).as_posix() if test.is_relative_to(REPO) else test.as_posix()
            replayed = None
        # every record has the same keys, so consumers can parse outcomes.jsonl blindly
        r = {"test": label, **{k: h[k] for k in ("invariant", "kfunc", "rule", "expect")},
             "outcome": "", "reason": "", "loader_rc": None, "scx_state": "", "booted": {},
             "dump": "none", "kfuncs_called": [], "replay": replayed}
        if replay:
            cc = subprocess.CompletedProcess([], 0 if obj.is_file() else 1, "", f"no captured object {obj.name}")
        else:
            cc = subprocess.run([clang, *cflags, "-target", "bpf", "-c", str(test), "-o", str(obj)],
                                capture_output=True, text=True)
        if cc.returncode:
            r |= {"outcome": "build_error", "reason": last_line(cc.stderr)}
            log = cc.stderr
        else:
            offline = ["--offline-cpu", h["offline_cpu"]] if h["offline_cpu"] else []
            log, timed_out = run_vm(vng + ["python3", __file__, "guest", *offline, str(obj), str(loader), secs,
                                           *expect_boot], vm_cwd, timeout)
            r["dump"], r["kfuncs_called"] = dump_evidence(log)
            line = next((l for l in log.splitlines() if l.startswith(MARK)), None)
            if line:
                r |= json.loads(line[len(MARK):])
            elif timed_out:
                r |= {"outcome": "timeout", "reason": f"no result after {timeout:.0f}s (hang or deadlock?)"}
            else:
                r |= {"outcome": "harness_error", "reason": f"VM exited without a result: {last_line(log)}"}
        (logs / f"{name}.log").write_text(log)
        r["pass"] = r["outcome"] == h["expect"] and h["reason"] in r["reason"]
        failed += not r["pass"]
        with open(outcomes, "a") as f:  # per test, so a later hang or crash keeps earlier results
            f.write(json.dumps(r) + "\n")
        want = h["expect"] + (f' "{h["reason"]}"' if h["reason"] else "")
        print(f"{'PASS' if r['pass'] else 'FAIL'}  {r['test']}  expect={want} got={r['outcome']}  {r['reason']}",
              flush=True)

    print(f"\n{len(tests) - failed}/{len(tests)} matched expectations; logs in {logs}")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["guest"]:
        args, offline_cpu = sys.argv[2:], ""
        if args[:1] == ["--offline-cpu"]:
            offline_cpu, args = args[1], args[2:]
        guest(args[0], args[1], float(args[2]), *args[3:5], offline_cpu=offline_cpu)
    else:
        replay = sys.argv[2] if sys.argv[1:2] == ["--replay"] and len(sys.argv) > 2 else None
        tests = sys.argv[3:] if replay else sys.argv[1:]
        sys.exit(host(tests or sorted(TESTS.glob("*/*.bpf.c")), replay))
