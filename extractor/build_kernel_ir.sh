#!/usr/bin/env bash
# Build LLVM IR (with DWARF debug info) for the sched_ext parts of the pinned kernel.
#
#   extractor/build_kernel_ir.sh [--kernel-src DIR] [--build-dir DIR] [-j N]
#                                [--allow-kernel-mismatch]
#
# Output (in --build-dir, default extractor/build/):
#   src/                           pristine snapshot of the pinned commit (the build input)
#   kernel/sched/build_policy.ll   ext.c, ext_idle.c (and the other policy files)
#   kernel/sched/core.ll
#   .config                        the exact configuration used
#   ir-manifest.txt                kernel commit, toolchain, config hash, IR hashes
#
# Only `make prepare` and the two .ll targets are built, not a full kernel.
# The kernel git repository defaults to $KERNEL_SRC, then ~/linux; it is created
# and the pinned commit fetched if missing. The build never reads that repository's
# working tree: the pinned commit (KERNEL_COMMIT, else the v7.1 default below) is
# exported from the object store with `git archive` into src/, so local edits, index
# flags (assume-unchanged, skip-worktree) and edited build helpers cannot reach it.
# --allow-kernel-mismatch builds the working tree as it is instead, for exploratory
# runs; the manifest then says kernel_mismatch and never names the pinned tag.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
remote=${KERNEL_REMOTE:-https://github.com/torvalds/linux.git}
ksrc=${KERNEL_SRC:-$HOME/linux}
build=$repo/extractor/build
jobs=$(nproc)
allow_mismatch=0

while [ $# -gt 0 ]; do
	case $1 in
	--kernel-src) ksrc=$2; shift 2 ;;
	--build-dir) build=$2; shift 2 ;;
	-j) jobs=$2; shift 2 ;;
	--allow-kernel-mismatch) allow_mismatch=1; shift ;;
	-h|--help) sed -n '2,21p' "$0"; exit 0 ;;
	*) echo "error: unknown argument $1" >&2; exit 2 ;;
	esac
done

# Pin: KERNEL_COMMIT and KERNEL_VERSION from the repository root (A1). The v7.1
# values below are only a fallback for a checkout without them.
pin_tag=v7.1
pin_commit=8cd9520d35a6c38db6567e97dd93b1f11f185dc6
if [ -f "$repo/KERNEL_COMMIT" ]; then
	pin_commit=$(grep -v '^#' "$repo/KERNEL_COMMIT" | head -n1 | tr -d '[:space:]')
fi
if grep -qv '^\(#\|TBD\)' "$repo/KERNEL_VERSION" 2>/dev/null; then
	pin_tag=$(grep -v '^#' "$repo/KERNEL_VERSION" | head -n1 | tr -d '[:space:]')
fi

for tool in clang ld.lld llvm-ar make flex bison bc; do
	command -v "$tool" >/dev/null || { echo "error: $tool not found (see extractor/README.md)" >&2; exit 1; }
done

if [ ! -e "$ksrc" ]; then
	echo "fetching $pin_tag ($pin_commit) into $ksrc"
	git init -q "$ksrc"
	git -C "$ksrc" fetch -q --depth 1 "$remote" "$pin_commit"
	git -C "$ksrc" checkout -q FETCH_HEAD
fi
ksrc=$(cd "$ksrc" && pwd)

mkdir -p "$build"
build=$(cd "$build" && pwd)
manifest=$build/ir-manifest.txt
new_manifest=$build/.ir-manifest.txt.new
rm -f "$new_manifest"

if [ "$allow_mismatch" = 1 ]; then
	# Exploratory: the working tree as it is. Its bytes are not verified, so it is
	# never labelled with the pinned tag, even when HEAD is the pinned commit.
	head=$(git -C "$ksrc" rev-parse --verify HEAD) || { echo "error: $ksrc is not a git tree" >&2; exit 1; }
	tree_status=$(git -C "$ksrc" status --porcelain --untracked-files=no) ||
		{ echo "error: git status failed in $ksrc" >&2; exit 1; }
	tree_state=clean
	[ -z "$tree_status" ] || tree_state=modified
	echo "warning: building the working tree of $ksrc ($head, $tree_state), not the pinned $pin_tag" >&2
	src=$ksrc
	{
		echo "kernel_mismatch: true (pinned $pin_tag = $pin_commit)"
		echo "kernel_commit: $head"
		echo "kernel_source: working tree ($tree_state; not verified)"
	} >"$new_manifest"
else
	# Pinned: export the commit from the object store. Nothing from the working tree,
	# the index or its flags is read, and every file make uses comes from the commit.
	if ! git -C "$ksrc" cat-file -e "$pin_commit^{commit}" 2>/dev/null; then
		echo "fetching $pin_tag ($pin_commit) into $ksrc"
		git -C "$ksrc" fetch -q --depth 1 "$remote" "$pin_commit" ||
			{ echo "error: pinned commit $pin_commit is not in $ksrc and could not be fetched" >&2; exit 1; }
	fi
	src=$build/src
	rm -rf "$src"
	mkdir -p "$src"
	git -C "$ksrc" archive --format=tar "$pin_commit" | tar -x -C "$src" ||
		{ echo "error: could not export $pin_commit from $ksrc" >&2; rm -rf "$src"; exit 1; }
	{
		echo "kernel_tag: $pin_tag"
		echo "kernel_commit: $pin_commit"
		echo "kernel_source: git archive of $pin_commit into src/"
	} >"$new_manifest"
fi

kmake() { make -C "$src" O="$build" LLVM=1 -j"$jobs" "$@"; }

kmake defconfig >/dev/null
"$src/scripts/kconfig/merge_config.sh" -m -O "$build" "$build/.config" \
	"$src/tools/testing/selftests/sched_ext/config" "$repo/extractor/kernel.config" >/dev/null
kmake olddefconfig >/dev/null

# Fail loudly if Kconfig dropped an option the analysis depends on.
# EXT_SUB_SCHED selects which scx_prog_sched()/scx_task_on_sched() definitions are built
# (ext_internal.h:1419/1433 vs 1473/1479); the fixture and the catalog cite the first ones.
# An exploratory build (--allow-kernel-mismatch) of a kernel whose Kconfig has no EXT_SUB_SCHED
# (before v7.1) skips that one check with a warning; the pinned build always requires it.
for opt in SCHED_CLASS_EXT DEBUG_INFO DEBUG_INFO_BTF PROVE_LOCKING EXT_GROUP_SCHED EXT_SUB_SCHED SCHED_CORE; do
	if [ "$opt" = EXT_SUB_SCHED ] && [ "$allow_mismatch" = 1 ] &&
		! grep -rqsx "config EXT_SUB_SCHED" --include='Kconfig*' "$src/init" "$src/kernel"; then
		echo "warning: this kernel has no CONFIG_EXT_SUB_SCHED; building without it" >&2
		continue
	fi
	grep -q "^CONFIG_$opt=y" "$build/.config" || { echo "error: CONFIG_$opt is not enabled after olddefconfig" >&2; exit 1; }
done

kmake prepare >/dev/null
kmake kernel/sched/build_policy.ll kernel/sched/core.ll

# Every value of the manifest is computed in a checked assignment and validated: a
# failed query or a missing output stops here, before the previous manifest is replaced.
fail() { echo "error: $*" >&2; rm -f "$new_manifest"; exit 1; }
sha256_of() {
	local out
	[ -s "$1" ] || fail "$1 is missing or empty after the build"
	out=$(sha256sum "$1") || fail "sha256sum failed on $1"
	out=${out%% *}
	[[ $out =~ ^[0-9a-f]{64}$ ]] || fail "sha256sum gave no digest for $1"
	printf '%s' "$out"
}
clang_version=$(clang --version) || fail "clang --version failed"
clang_version=${clang_version%%$'\n'*}
[ -n "$clang_version" ] || fail "clang --version printed nothing"
config_sha=$(sha256_of "$build/.config") || exit 1
ir_lines=
for ll in kernel/sched/build_policy.ll kernel/sched/core.ll; do
	ir_sha=$(sha256_of "$build/$ll") || exit 1
	ir_lines+="ir: $ll $ir_sha"$'\n'
done
{
	echo "clang: $clang_version"
	echo "config_sha256: $config_sha"
	printf '%s' "$ir_lines"
} >>"$new_manifest"
# Only a complete build replaces the previous manifest. A failed make can still have
# changed files in the build directory; the manifest then describes the previous build,
# so check its hashes (or rebuild) before trusting the files next to it.
mv "$new_manifest" "$manifest"
cat "$manifest"
