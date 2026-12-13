import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import harness
from harness import REPO, TESTS, classify, dump_evidence, parse_header, verify_capture

VERIFIER_OUT = """libbpf: prog 't_enqueue': BPF program load failed: Permission denied
libbpf: prog 't_enqueue': -- BEGIN PROG LOAD LOG --
0: R1=ctx() R10=fp0
calling kernel function scx_bpf_dsq_move_to_local is not allowed
processed 4 insns (limit 1000000) max_states_per_insn 0 total_states 0
-- END PROG LOAD LOG --
loader: load failed: Permission denied
"""
SCX_ERR = """[    3.1] sched_ext: BPF scheduler "i3_insert_bogus_dsq" enabled
[    3.2] sched_ext: BPF scheduler "i3_insert_bogus_dsq" disabled (runtime error)
[    3.2] sched_ext: i3_insert_bogus_dsq: non-existent DSQ 0xcafef00d for sh[123]
"""
LOCKDEP = """[    4.0] ======================================================
[    4.0] WARNING: possible circular locking dependency detected
[    4.0] ------------[ cut here ]------------
"""
WARN = """[    5.0] ------------[ cut here ]------------
[    5.0] WARNING: CPU: 1 PID: 42 at kernel/sched/ext.c:1234 scx_foo+0x10/0x20
"""
UNREG = '[    6.0] sched_ext: BPF scheduler "t" disabled (unregistered from user space)\n'
BPF_EXIT = '[    6.0] sched_ext: BPF scheduler "t" disabled (unregistered from BPF)\n'


class Classify(unittest.TestCase):
    def test_verifier_reject(self):
        self.assertEqual(classify(2, VERIFIER_OUT, ""),
                         ("verifier_reject", "calling kernel function scx_bpf_dsq_move_to_local is not allowed"))

    def test_runtime_error_with_message(self):
        self.assertEqual(classify(0, "", SCX_ERR),
                         ("runtime_error", "runtime error: non-existent DSQ 0xcafef00d for sh[123]"))

    def test_lockdep_beats_warn(self):
        self.assertEqual(classify(0, "", LOCKDEP)[0], "lockdep")

    def test_warn(self):
        self.assertEqual(classify(0, "", WARN)[0], "warn")

    def test_clean_unregister_is_ok(self):
        self.assertEqual(classify(0, "SCXA_ATTACHED\n", UNREG), ("ok", ""))

    def test_exit_under_load_is_not_ok(self):
        self.assertEqual(classify(0, "SCXA_ATTACHED\n", BPF_EXIT, "disabled"),
                         ("runtime_error", "scheduler disabled under load: unregistered from BPF"))

    def test_load_failure_without_verifier_log(self):
        out = "libbpf: extern (func ksym) 'scx_bpf_kick_cpu': func_proto [1] incompatible with vmlinux [2]\n" \
              "loader: load failed: Invalid argument\n"
        self.assertEqual(classify(2, out, "")[0], "harness_error")

    def test_attach_failure_without_dmesg(self):
        self.assertEqual(classify(3, "loader: attach t_ops failed: Invalid argument\n", ""),
                         ("runtime_error", "loader exit 3: loader: attach t_ops failed: Invalid argument"))


class Headers(unittest.TestCase):
    def test_every_test_declares_invariant_and_outcome(self):
        for t in TESTS.glob("*/*.bpf.c"):
            h = parse_header(t)
            self.assertTrue(h["invariant"].startswith("I"), t)
            self.assertEqual(t.name.split("_")[0], h["invariant"], t)
            self.assertEqual(h["expect"] == "ok", t.parent.name in ("pass", "behaviour"), t)
            if h["rule"]:
                self.assertTrue(h["rule"].startswith(h["invariant"] + "."), t)

    def header(self, text):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "t.bpf.c")
            f.write_text(text)
            return parse_header(f)

    def test_all_fields(self):
        self.assertEqual(
            self.header('/* scxa: invariant=I1 expect=runtime_error kfunc=scx_bpf_cpuperf_set '
                        'rule=I1.rq_scx.rq_lock reason="Invalid target CPU" */\n'),
            {"invariant": "I1", "expect": "runtime_error", "kfunc": "scx_bpf_cpuperf_set",
             "rule": "I1.rq_scx.rq_lock", "reason": "Invalid target CPU", "offline_cpu": ""})
        self.assertEqual(self.header("/* scxa: invariant=I3 expect=ok offline_cpu=1 */\n")["offline_cpu"], "1")

    def test_bad_headers_rejected(self):
        for text in ("int x;\n", "/* scxa: invariant=I1 expect=ok typo=1 */\n",
                     "/* scxa: invariant=I1 expect=timeout */\n", "/* scxa: invariant=I1 expect=ok offline_cpu=x */\n"):
            self.assertRaises(ValueError, self.header, text)


PIN = (REPO / "KERNEL_COMMIT").read_text().strip()
HEADER_SRC = '/* scxa: invariant=I1 expect=ok kfunc=k rule=I1.original */\n'


def make_capture(d, test_dir="pass", **meta):
    files = {"bzImage": b"img", "kernel.btf": b"btf", "notes": b"notes", "System.map": b"map",
             "config": b"CONFIG_SCHED_CLASS_EXT=y\nCONFIG_DEBUG_INFO_BTF=y\n", "loader": b"ld",
             "libbpf.a": b"lib", "objects/t.bpf.o": b"obj", f"tests/{test_dir}/t.bpf.c": HEADER_SRC.encode()}
    for n, b in files.items():
        (d / n).parent.mkdir(parents=True, exist_ok=True)
        (d / n).write_bytes(b)
    m = {"format": "scxa-kernel-build-v1", "kernel_version": (REPO / "KERNEL_VERSION").read_text().strip(),
         "kernel_commit": PIN, "kernel_release": "7.1.0", "repository_commit": "a" * 40, "run_id": "1",
         "image": "bzImage", "toolchain": {},
         "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for n, b in files.items()}}
    m |= meta
    (d / "manifest.json").write_text(json.dumps(m))
    return m


class Capture(unittest.TestCase):
    def test_intact_capture(self):
        with tempfile.TemporaryDirectory() as t:
            make_capture(Path(t))
            self.assertEqual(verify_capture(Path(t))["run_id"], "1")

    def test_behaviour_source(self):
        # capture.py copies every tests/<dir>/, so behaviour/ sources must verify and replay too
        with tempfile.TemporaryDirectory() as t:
            make_capture(Path(t), test_dir="behaviour")
            self.assertEqual(verify_capture(Path(t))["run_id"], "1")

    def test_rejected(self):
        def drop(d, name):
            m = json.loads((d / "manifest.json").read_text())
            del m["files"][name]
            (d / name).unlink()
            (d / "manifest.json").write_text(json.dumps(m))

        cases = {
            "edited object": lambda d: (d / "objects/t.bpf.o").write_bytes(b"objX"),
            "unlisted file": lambda d: (d / "objects/u.bpf.o").write_bytes(b"other"),
            "other kernel": lambda d: make_capture(d, kernel_commit="0" * 40),
            "bad run id": lambda d: make_capture(d, run_id="0"),
            "no image": lambda d: drop(d, "bzImage"),
            "no btf": lambda d: drop(d, "kernel.btf"),
            "no source": lambda d: drop(d, "tests/pass/t.bpf.c"),
            "nested source": lambda d: (drop(d, "tests/pass/t.bpf.c"), make_capture(d, test_dir="pass/x")),
            "no objects": lambda d: drop(d, "objects/t.bpf.o"),
            "unsafe path": lambda d: make_capture(d, files={"../x": {"sha256": "0", "size": 1}}),
        }
        for case, change in cases.items():
            with self.subTest(case), tempfile.TemporaryDirectory() as t:
                d = Path(t)
                make_capture(d)
                change(d)
                self.assertRaises(ValueError, verify_capture, d)


class Replay(unittest.TestCase):
    def replay(self, cap, results):
        log = harness.MARK + json.dumps({"outcome": "ok", "reason": "", "loader_rc": 0, "scx_state": "enabled",
                                         "booted": {}})
        with mock.patch.object(harness, "RESULTS", results), \
                mock.patch.object(harness, "run_vm", return_value=(log, False)) as vm, \
                mock.patch("os.chmod"), redirect_stdout(io.StringIO()):
            harness.host([], str(cap))
        return [json.loads(l) for l in (results / "outcomes.jsonl").read_text().splitlines()], vm

    def test_expectations_come_from_the_capture(self):
        with tempfile.TemporaryDirectory() as t:
            cap, results = Path(t) / "cap", Path(t) / "results"
            cap.mkdir()
            make_capture(cap)
            (records,), vm = self.replay(cap, results)
            self.assertEqual(records["rule"], "I1.original")
            self.assertEqual(records["test"], "validation/tests/pass/t.bpf.c")
            self.assertEqual(records["replay"]["capture_run"], "1")
            self.assertEqual(records["replay"]["object_sha256"], hashlib.sha256(b"obj").hexdigest())
            # the guest is told which build it must have booted
            self.assertEqual(vm.call_args[0][0][-2:], [hashlib.sha256(b"btf").hexdigest(),
                                                       hashlib.sha256(b"notes").hexdigest()])


class Guest(unittest.TestCase):
    def run_guest(self, booted, want):
        out = io.StringIO()
        with mock.patch.object(harness, "booted_identity", return_value=booted), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("loader started")), \
                mock.patch("subprocess.run", side_effect=AssertionError("dmesg touched")), redirect_stdout(out):
            harness.guest("o", "l", 0, *want)
        return json.loads(out.getvalue().split(harness.MARK)[1])

    def test_wrong_or_unreadable_boot_stops_before_the_loader(self):
        want = ("b" * 64, "n" * 64)
        for booted in ({"btf_sha256": "x" * 64, "notes_sha256": "n" * 64},
                       {"btf_sha256": "b" * 64, "notes_sha256": ""},
                       {"btf_sha256": "", "notes_sha256": ""}):
            with self.subTest(booted=booted):
                r = self.run_guest(booted, want)
                self.assertEqual(r["outcome"], "harness_error")
                self.assertIn("not the captured build", r["reason"])
                self.assertEqual(r["booted"], booted)


class Offline(unittest.TestCase):
    def test_takes_the_cpu_offline(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "cpu1").mkdir()
            (Path(d) / "cpu1" / "online").write_text("1\n")
            self.assertEqual(harness.take_offline("1", d), "")
            self.assertEqual((Path(d) / "cpu1" / "online").read_text(), "0")

    def test_missing_cpu_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("cannot take CPU 7 offline", harness.take_offline("7", d))


def insn(code, src=0):
    return bytes([code, src << 4]) + bytes(6)


def xlated(prog, *insns):
    return f"SCXA_XLATED {prog} {len(insns)} {b''.join(insns).hex()}\n"


class Dump(unittest.TestCase):
    CALL = insn(0x85, 2)  # BPF_JMP | BPF_CALL, src_reg BPF_PSEUDO_KFUNC_CALL

    def test_complete(self):
        log = (xlated("t_dispatch", insn(0xb7), self.CALL, insn(0x95))
               + "SCXA_KFUNC t_dispatch 1 scx_bpf_dsq_move_to_local btf_id=109858\n")
        self.assertEqual(dump_evidence(log), ("complete", ["t_dispatch:scx_bpf_dsq_move_to_local#109858"]))

    def test_no_dump_is_not_an_empty_call_set(self):
        self.assertEqual(dump_evidence("loader: load failed\n"), ("none", []))

    def test_invalid_or_incomplete(self):
        good = xlated("p", insn(0xb7), self.CALL)
        for case, log in {
            "kfunc without dump": "SCXA_KFUNC p 999 f btf_id=1\n",
            "truncated hex": "SCXA_XLATED p 9 b7\nSCXA_KFUNC p 1 f btf_id=1\n",
            "index out of range": good + "SCXA_KFUNC p 999 f btf_id=1\n",
            "index not a kfunc call": good + "SCXA_KFUNC p 0 f btf_id=1\n",
            "call left unresolved": good,
            "dump failed": good + "SCXA_KFUNC p 1 f btf_id=1\nSCXA_XLATED_ERR q no translated instructions\n",
        }.items():
            with self.subTest(case):
                status, kfuncs = dump_evidence(log)
                self.assertNotEqual(status, "complete")
                self.assertEqual(kfuncs, [])

if __name__ == "__main__":
    unittest.main()
