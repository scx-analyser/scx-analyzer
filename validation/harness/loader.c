// SPDX-License-Identifier: GPL-2.0
/*
 * Generic sched_ext loader: lets a test be a single .bpf.c with no user-space skeleton.
 *
 *   loader OBJ    open OBJ, fill its __SCX_* enum constants from vmlinux BTF (what
 *                 SCX_ENUM_INIT() does for skeletons), load it, attach every struct_ops
 *                 map, dump the translated programs, print "SCXA_ATTACHED", then stay
 *                 attached until killed.
 *
 * Dump, per loaded program, while attached (needs root for raw call targets):
 *   SCXA_XLATED <prog> <n_insns> <hex of the kernel's translated instructions>
 *   SCXA_KFUNC <prog> <insn index> <resolved function> btf_id=<vmlinux BTF FUNC id or -1>
 *   SCXA_XLATED_ERR <prog> <why>   when a loaded program's instructions cannot be read
 * The function is "unresolved" when the kernel hides the target and "ambiguous" when
 * kallsyms has several aliases at it and not exactly one is a BTF FUNC.
 * On x86 the verifier rewrites a kfunc call's imm to the target's offset from
 * __bpf_call_base (fixup_kfunc_call()), so the function the kernel actually calls is
 * named through /proc/kallsyms.
 *
 * Exit codes: 1 open/setup error, 2 load (verifier) failure, 3 attach failure.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

static int vmlinux_enum(const struct btf *btf, const char *name, __u64 *val)
{
	__u32 id, n = btf__type_cnt(btf);

	for (id = 1; id < n; id++) {
		const struct btf_type *t = btf__type_by_id(btf, id);
		__u16 i, vlen = btf_vlen(t);

		if (btf_is_enum(t)) {
			const struct btf_enum *e = btf_enum(t);

			for (i = 0; i < vlen; i++, e++)
				if (!strcmp(btf__name_by_offset(btf, e->name_off), name)) {
					*val = btf_kflag(t) ? (__u64)(__s64)e->val : (__u32)e->val;
					return 0;
				}
		} else if (btf_is_enum64(t)) {
			const struct btf_enum64 *e = btf_enum64(t);

			for (i = 0; i < vlen; i++, e++)
				if (!strcmp(btf__name_by_offset(btf, e->name_off), name)) {
					*val = btf_enum64_value(e);
					return 0;
				}
		}
	}
	return -ENOENT;
}

/* scx headers declare enum values as `const volatile u64 __SCX_FOO` in .rodata. */
static int fill_scx_enums(struct bpf_object *obj)
{
	struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
	struct btf *btf = bpf_object__btf(obj), *vmlinux;
	const struct btf_var_secinfo *vs;
	const struct btf_type *sec;
	char *data;
	size_t size;
	int id, i;

	if (!rodata || !btf)
		return 0;
	id = btf__find_by_name_kind(btf, ".rodata", BTF_KIND_DATASEC);
	if (id < 0)
		return 0;
	vmlinux = btf__load_vmlinux_btf();
	if (!vmlinux) {
		fprintf(stderr, "loader: cannot load vmlinux BTF\n");
		return -1;
	}
	sec = btf__type_by_id(btf, id);
	data = bpf_map__initial_value(rodata, &size);
	vs = btf_var_secinfos(sec);
	for (i = 0; i < btf_vlen(sec); i++, vs++) {
		const char *name = btf__name_by_offset(btf, btf__type_by_id(btf, vs->type)->name_off);
		__u64 val;

		if (strncmp(name, "__SCX_", 6) || vs->size != sizeof(val) ||
		    vmlinux_enum(vmlinux, name + 2, &val))
			continue; /* unknown on this kernel: stays 0, like SCX_ENUM_INIT */
		memcpy(data + vs->offset, &val, sizeof(val));
	}
	btf__free(vmlinux);
	return 0;
}

#define MAX_ALIASES 8

static const char *kallsyms = "/proc/kallsyms"; /* a file in the loader's own tests */

/*
 * Kernel text symbols at addr (aliases share an address). Returns how many there are, which may
 * exceed MAX_ALIASES: only the first MAX_ALIASES are stored, and the caller must not treat a
 * truncated set as complete.
 */
static int ksyms_at(unsigned long long addr, char names[MAX_ALIASES][256])
{
	FILE *f = fopen(kallsyms, "r");
	unsigned long long a;
	char type, sym[256];
	int n = 0;

	if (!f)
		return 0;
	while (fscanf(f, "%llx %c %255s%*[^\n]", &a, &type, sym) == 3)
		if (a == addr && (type == 't' || type == 'T') && n++ < MAX_ALIASES)
			snprintf(names[n - 1], sizeof(names[0]), "%s", sym);
	fclose(f);
	return n;
}

/* The FUNC named name in btf: its id if there is exactly one, 0 if none, -1 if several. */
static int btf_func_unique(const struct btf *btf, const char *name)
{
	__u32 i, n = btf__type_cnt(btf);
	int found = 0;

	for (i = 1; i < n; i++) {
		const struct btf_type *t = btf__type_by_id(btf, i);

		if (btf_is_func(t) && !strcmp(btf__name_by_offset(btf, t->name_off), name)) {
			if (found)
				return -1;
			found = i;
		}
	}
	return found;
}

/*
 * The function a call target names: the one alias that is a FUNC in vmlinux BTF (a kfunc
 * always is) with a unique name, or the only alias. Too many aliases, several BTF FUNC
 * aliases or a FUNC name that BTF holds twice stay "ambiguous" with btf_id -1, never a guess.
 */
static void resolve(unsigned long long addr, const struct btf *vmlinux, char *name, size_t len, int *id)
{
	char names[MAX_ALIASES][256];
	int n = ksyms_at(addr, names), i, hits = 0, hit = -1, hit_id = 0, dup = 0;

	*id = -1;
	if (n > MAX_ALIASES) {
		snprintf(name, len, "ambiguous");
		return;
	}
	for (i = 0; vmlinux && i < n; i++) {
		int fid = btf_func_unique(vmlinux, names[i]);

		if (fid < 0)
			dup = 1;
		else if (fid > 0 && hits++ == 0) {
			hit = i;
			hit_id = fid;
		}
	}
	if (!dup && hits == 1) {
		snprintf(name, len, "%s", names[hit]);
		*id = hit_id;
	} else if (!dup && hits == 0 && n == 1) {
		snprintf(name, len, "%s", names[0]);
	} else {
		snprintf(name, len, n ? "ambiguous" : "unresolved");
	}
}

static unsigned long long ksym_addr(const char *name)
{
	FILE *f = fopen(kallsyms, "r");
	unsigned long long a, found = 0;
	char type, sym[256];

	if (!f)
		return 0;
	while (fscanf(f, "%llx %c %255s%*[^\n]", &a, &type, sym) == 3)
		if (!strcmp(sym, name)) {
			found = a;
			break;
		}
	fclose(f);
	return found;
}

/* Print what the kernel actually runs: the translated instructions and each kfunc target. */
static void dump_xlated(struct bpf_object *obj)
{
	unsigned long long base = ksym_addr("__bpf_call_base");
	struct btf *vmlinux = btf__load_vmlinux_btf();
	struct bpf_program *prog;

	bpf_object__for_each_program(prog, obj) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info), i, n;
		struct bpf_insn *insns;
		int fd = bpf_program__fd(prog);

		if (fd < 0)
			continue; /* not loaded (autoload off) */
		if (bpf_prog_get_info_by_fd(fd, &info, &len) || !info.xlated_prog_len ||
		    info.xlated_prog_len % sizeof(*insns)) {
			printf("SCXA_XLATED_ERR %s no translated instructions (len %u)\n",
			       bpf_program__name(prog), info.xlated_prog_len);
			continue;
		}
		n = info.xlated_prog_len / sizeof(*insns);
		insns = calloc(n, sizeof(*insns));
		if (!insns) {
			printf("SCXA_XLATED_ERR %s out of memory\n", bpf_program__name(prog));
			continue;
		}
		memset(&info, 0, sizeof(info));
		info.xlated_prog_len = n * sizeof(*insns);
		info.xlated_prog_insns = (__u64)(unsigned long)insns;
		len = sizeof(info);
		if (bpf_prog_get_info_by_fd(fd, &info, &len) || info.xlated_prog_len != n * sizeof(*insns)) {
			printf("SCXA_XLATED_ERR %s second info call failed or changed size\n", bpf_program__name(prog));
			free(insns);
			continue;
		}
		printf("SCXA_XLATED %s %u ", bpf_program__name(prog), n);
		for (i = 0; i < n * sizeof(*insns); i++)
			printf("%02x", ((unsigned char *)insns)[i]);
		printf("\n");
		for (i = 0; i < n; i++) {
			char name[256] = "unresolved";
			int id = -1;

			if (insns[i].code != (BPF_JMP | BPF_CALL) || insns[i].src_reg != BPF_PSEUDO_KFUNC_CALL)
				continue;
			/* imm is 0 when the kernel hides raw addresses (not root / kptr_restrict) */
			if (base && insns[i].imm)
				resolve(base + (long long)insns[i].imm, vmlinux, name, sizeof(name), &id);
			printf("SCXA_KFUNC %s %u %s btf_id=%d\n", bpf_program__name(prog), i, name, id);
		}
		free(insns);
	}
	btf__free(vmlinux);
}

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_map *map;

	if (argc != 2) {
		fprintf(stderr, "usage: %s OBJ.bpf.o\n", argv[0]);
		return 1;
	}
	obj = bpf_object__open_file(argv[1], NULL);
	if (!obj) {
		fprintf(stderr, "loader: cannot open %s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	if (fill_scx_enums(obj))
		return 1;
	if (bpf_object__load(obj)) {
		fprintf(stderr, "loader: load failed: %s\n", strerror(errno));
		return 2;
	}
	bpf_object__for_each_map(map, obj) {
		if (bpf_map__type(map) != BPF_MAP_TYPE_STRUCT_OPS)
			continue;
		if (!bpf_map__attach_struct_ops(map)) {
			fprintf(stderr, "loader: attach %s failed: %s\n",
				bpf_map__name(map), strerror(errno));
			return 3;
		}
	}
	dump_xlated(obj);
	printf("SCXA_ATTACHED\n");
	fflush(stdout);
	pause(); /* SIGTERM closes the link fds, which unregisters the scheduler */
	return 0;
}
