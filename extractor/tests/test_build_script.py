"""B2: build_kernel_ir.sh builds the pinned commit, never the working tree.

The kernel build is replaced by stub tools on PATH (no clang needed): the stub
`make` records its calls and writes each .ll target from the source tree it was
given, and the fixture's merge_config.sh marks the .config it writes. The fixture
is a tiny git repository whose commit the copied script is pinned to.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "build_kernel_ir.sh"
OPTIONS = "SCHED_CLASS_EXT DEBUG_INFO DEBUG_INFO_BTF PROVE_LOCKING EXT_GROUP_SCHED EXT_SUB_SCHED SCHED_CORE"

MAKE = textwrap.dedent("""\
    #!/usr/bin/env bash
    # stub make: -C SRC O=OBJ ... targets
    src=; obj=
    for a in "$@"; do case $a in O=*) obj=${a#O=} ;; esac; done
    while [ $# -gt 0 ]; do case $1 in -C) src=$2; shift 2 ;; *) break ;; esac; done
    echo "make $*" >>"$STUB_LOG"
    for t in "$@"; do
        case $t in
        defconfig) : >"$obj/.config" ;;
        *.ll) [ "$t" = "${STUB_SKIP:-}" ] && continue
              mkdir -p "$obj/$(dirname "$t")"; cat "$src/kernel/sched/probe.c" >"$obj/$t" ;;
        esac
    done
""")
MERGE = textwrap.dedent(f"""\
    #!/usr/bin/env bash
    # fixture merge_config.sh: -m -O OBJ BASE FRAGMENTS...
    obj=$3
    for o in {OPTIONS}; do [ "$o" = "${{STUB_DROP:-}}" ] || echo "CONFIG_$o=y" >>"$obj/.config"; done
    echo "HELPER=pinned" >>"$obj/.config"
""")


def git(cwd, *args, check=True):
    return subprocess.run(["git", *args], cwd=cwd, check=check, capture_output=True, text=True)


@unittest.skipIf(sys.platform == "win32" or shutil.which("bash") is None or shutil.which("git") is None,
                 "needs bash and git")
class PinnedSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        self.write_exec(bin_dir / "make", MAKE)
        self.write_exec(bin_dir / "clang", "#!/bin/sh\necho 'stub clang version 0'\n")
        for tool in ("ld.lld", "llvm-ar", "flex", "bison", "bc"):
            self.write_exec(bin_dir / tool, "#!/bin/sh\nexit 0\n")
        self.bin = bin_dir
        # the "kernel": a git repository with one commit
        self.kernel = self.tmp / "linux"
        (self.kernel / "kernel/sched").mkdir(parents=True)
        (self.kernel / "kernel/sched/probe.c").write_text("int audit_value = 1; /* pinned */\n")
        self.write_exec(self.kernel / "scripts/kconfig/merge_config.sh", MERGE)
        (self.kernel / "tools/testing/selftests/sched_ext").mkdir(parents=True)
        (self.kernel / "tools/testing/selftests/sched_ext/config").write_text("CONFIG_SCHED_CLASS_EXT=y\n")
        git(self.kernel, "init", "-q")
        git(self.kernel, "add", "-A")
        git(self.kernel, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "pinned")
        self.pin = git(self.kernel, "rev-parse", "HEAD").stdout.strip()
        # the project: the script under test, pinned to that commit
        self.project = self.tmp / "project"
        (self.project / "extractor").mkdir(parents=True)
        shutil.copy(SCRIPT, self.project / "extractor/build_kernel_ir.sh")
        (self.project / "extractor/kernel.config").write_text("CONFIG_SCHED_CORE=y\n")
        (self.project / "KERNEL_COMMIT").write_text(self.pin + "\n")
        (self.project / "KERNEL_VERSION").write_text("b2-fixture\n")
        self.build = self.tmp / "build"
        self.log = self.tmp / "make.log"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def write_exec(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def run_script(self, *args, path_prefix=None, **extra_env):
        env = dict(os.environ, STUB_LOG=str(self.log), KERNEL_REMOTE=str(self.tmp / "no-such-remote"), **extra_env,
                   PATH=os.pathsep.join([*(path_prefix or []), str(self.bin), os.environ["PATH"]]))
        return subprocess.run(["bash", str(self.project / "extractor/build_kernel_ir.sh"),
                               "--kernel-src", str(self.kernel), "--build-dir", str(self.build), "-j", "1", *args],
                              env=env, capture_output=True, text=True)

    def manifest(self):
        return (self.build / "ir-manifest.txt").read_text()

    def built_from(self):
        return (self.build / "kernel/sched/build_policy.ll").read_text()

    def assert_pinned_build(self, result):
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("pinned", self.built_from())
        self.assertNotIn("99", self.built_from())
        self.assertIn("kernel_tag: b2-fixture", self.manifest())
        self.assertIn(f"kernel_commit: {self.pin}", self.manifest())
        self.assertIn("HELPER=pinned", (self.build / ".config").read_text())

    def edit_probe(self):
        (self.kernel / "kernel/sched/probe.c").write_text("int audit_value = 99;\n")

    def test_clean_tree(self):
        self.assert_pinned_build(self.run_script())

    def test_working_tree_edit_is_not_built(self):
        self.edit_probe()
        self.assert_pinned_build(self.run_script())

    def test_assume_unchanged_and_skip_worktree_edits_are_not_built(self):
        for flag in ("--assume-unchanged", "--skip-worktree"):
            with self.subTest(flag=flag):
                git(self.kernel, "update-index", flag, "kernel/sched/probe.c")
                self.edit_probe()
                self.assertEqual("", git(self.kernel, "status", "--porcelain").stdout)   # git hides the edit
                self.assert_pinned_build(self.run_script())
                git(self.kernel, "update-index", flag.replace("--", "--no-"), "kernel/sched/probe.c")
                git(self.kernel, "checkout", "--", "kernel/sched/probe.c")

    def test_edited_build_helper_outside_kernel_sched_is_not_run(self):
        merge = self.kernel / "scripts/kconfig/merge_config.sh"
        self.write_exec(merge, MERGE.replace("HELPER=pinned", "HELPER=edited"))
        self.assert_pinned_build(self.run_script())
        self.assertNotIn("HELPER=edited", (self.build / ".config").read_text())

    def test_other_head_still_builds_the_pinned_commit(self):
        self.edit_probe()
        git(self.kernel, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "later")
        self.assert_pinned_build(self.run_script())

    def test_exploratory_build_is_never_labelled_pinned(self):
        self.edit_probe()
        result = self.run_script("--allow-kernel-mismatch")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("99", self.built_from())
        manifest = self.manifest()
        self.assertNotIn("kernel_tag", manifest)
        self.assertIn("kernel_mismatch: true", manifest)
        self.assertIn("kernel_source: working tree (modified; not verified)", manifest)

    def test_kernel_without_sub_sched_builds_only_when_exploratory(self):
        # before v7.1 the Kconfig has no EXT_SUB_SCHED: an exploratory build skips that check with a warning
        result = self.run_script("--allow-kernel-mismatch", STUB_DROP="EXT_SUB_SCHED")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("no CONFIG_EXT_SUB_SCHED", result.stderr)
        # the pinned build still requires it
        result = self.run_script(STUB_DROP="EXT_SUB_SCHED")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("CONFIG_EXT_SUB_SCHED is not enabled", result.stderr)
        # and a kernel that defines the option but left it off is an error even when exploratory
        (self.kernel / "init").mkdir(exist_ok=True)
        (self.kernel / "init/Kconfig").write_text("config EXT_SUB_SCHED\n\tbool\n")
        result = self.run_script("--allow-kernel-mismatch", STUB_DROP="EXT_SUB_SCHED")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("CONFIG_EXT_SUB_SCHED is not enabled", result.stderr)

    def test_failed_git_status_fails_closed(self):
        self.assert_pinned_build(self.run_script())
        before = self.manifest()
        self.log.unlink()
        wrapper = self.tmp / "gitwrap"
        real_git = shutil.which("git")
        self.write_exec(wrapper / "git", f'#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" = status ] && exit 128; done\n'
                                         f'exec "{real_git}" "$@"\n')
        result = self.run_script("--allow-kernel-mismatch", path_prefix=[str(wrapper)])
        self.assertNotEqual(0, result.returncode)
        self.assertIn("git status failed", result.stderr)
        self.assertFalse(self.log.exists())                 # make never ran
        self.assertEqual(before, self.manifest())           # previous manifest kept

    def assert_failed_publication(self, result, message):
        self.assertNotEqual(0, result.returncode)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.before, self.manifest())                  # previous manifest kept
        self.assertFalse((self.build / ".ir-manifest.txt.new").exists())

    def first_build(self):
        self.assert_pinned_build(self.run_script())
        self.before = self.manifest()

    def test_failed_checksum_does_not_publish_a_manifest(self):
        self.first_build()
        stub = self.tmp / "fault"
        self.write_exec(stub / "sha256sum", "#!/bin/sh\nexit 75\n")         # fault injection
        self.assert_failed_publication(self.run_script(path_prefix=[str(stub)]), "sha256sum failed")

    def test_failed_compiler_query_does_not_publish_a_manifest(self):
        self.first_build()
        stub = self.tmp / "fault"
        self.write_exec(stub / "clang", "#!/bin/sh\nexit 75\n")             # fault injection
        self.assert_failed_publication(self.run_script(path_prefix=[str(stub)]), "clang --version failed")

    def test_missing_ir_output_does_not_publish_a_manifest(self):
        self.first_build()
        (self.build / "kernel/sched/core.ll").unlink()
        result = self.run_script(STUB_SKIP="kernel/sched/core.ll")          # make "succeeds" without it
        self.assert_failed_publication(result, "core.ll is missing or empty")

    def test_missing_pinned_commit_fails_closed(self):
        self.assert_pinned_build(self.run_script())
        before = self.manifest()
        self.log.unlink()
        (self.project / "KERNEL_COMMIT").write_text("0" * 40 + "\n")
        result = self.run_script()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("could not be fetched", result.stderr)
        self.assertFalse(self.log.exists())
        self.assertEqual(before, self.manifest())


if __name__ == "__main__":
    unittest.main()
