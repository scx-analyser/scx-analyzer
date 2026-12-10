// SPDX-License-Identifier: GPL-2.0
/*
 * Tests for the loader's kfunc target resolution, on a kallsyms file and a BTF built here.
 * Built and run in CI against the selftests' libbpf (see validation-vm.yml); exits 1 on failure.
 */
#define main loader_main
#include "loader.c"
#undef main

static int failed;

static void check(const char *what, const char *syms, struct btf *btf,
		  const char *want_name, int want_id)
{
	char path[] = "/tmp/scxa-kallsyms-XXXXXX", name[256];
	int fd = mkstemp(path), id;
	FILE *f = fdopen(fd, "w");

	fputs(syms, f);
	fclose(f);
	kallsyms = path;
	resolve(0x1234, btf, name, sizeof(name), &id);
	unlink(path);
	if (strcmp(name, want_name) || id != want_id) {
		printf("FAIL %s: got %s#%d, want %s#%d\n", what, name, id, want_name, want_id);
		failed = 1;
	} else {
		printf("ok   %s\n", what);
	}
}

static int add_func(struct btf *btf, const char *name)
{
	int proto = btf__add_func_proto(btf, 0);

	return btf__add_func(btf, name, BTF_FUNC_GLOBAL, proto);
}

int main(void)
{
	struct btf *btf = btf__new_empty();
	int only = add_func(btf, "only"), i;
	char many[1024] = "";

	add_func(btf, "first");
	add_func(btf, "ninth");
	add_func(btf, "same");
	add_func(btf, "same");

	check("one alias, one FUNC", "1234 T only\n", btf, "only", only);
	check("FUNC alias among non-FUNC aliases", "1234 T x\n1234 t only\n1234 T y\n", btf, "only", only);
	check("one alias, no FUNC", "1234 T helper\n", btf, "helper", -1);
	check("no symbol at the address", "9999 T only\n", btf, "unresolved", -1);
	check("two FUNC aliases", "1234 T only\n1234 T first\n", btf, "ambiguous", -1);
	check("FUNC name held twice in BTF", "1234 T same\n", btf, "ambiguous", -1);
	/* nine aliases, FUNCs first and ninth: the ninth is past the stored set */
	strcat(many, "1234 T first\n");
	for (i = 2; i <= 8; i++)
		sprintf(many + strlen(many), "1234 T a%d\n", i);
	strcat(many, "1234 T ninth\n");
	check("more aliases than stored", many, btf, "ambiguous", -1);
	btf__free(btf);
	return failed;
}
