/*
 * Reference output generator for testdata/golden.
 *
 * Links against the C libmagic and prints, for every input file, flag set
 * and access mode (magic_file / magic_buffer), the result libmagic returns.
 * The Go test TestGolden compares the package against this output.
 *
 * This program is a development tool only; nothing in the Go package uses
 * it. See scripts/golden/generate.sh.
 *
 * Output: one line per case, tab separated:
 *     mode <TAB> flagset <TAB> file <TAB> result
 * Backslash, newline and tab in the result are written as \\, \n and \t.
 * A NULL result is written as "ERR: " followed by magic_error().
 */
#include <magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct {
	const char *name;
	int flags;
} sets[] = {
	{ "default", 0 },
	{ "mime", MAGIC_MIME },
	{ "mime-type", MAGIC_MIME_TYPE },
	{ "mime-encoding", MAGIC_MIME_ENCODING },
	{ "extension", MAGIC_EXTENSION },
	{ "apple", MAGIC_APPLE },
	{ "continue", MAGIC_CONTINUE },
	{ "continue-mime", MAGIC_CONTINUE | MAGIC_MIME },
	{ "continue-extension", MAGIC_CONTINUE | MAGIC_EXTENSION },
	{ "raw", MAGIC_RAW },
};

static void
emit(const char *mode, const char *set, const char *file, const char *r,
    magic_t m)
{
	const char *p;

	printf("%s\t%s\t%s\t", mode, set, file);
	if (r == NULL) {
		const char *e = magic_error(m);
		printf("ERR: ");
		r = e ? e : "(null)";
	}
	for (p = r; *p; p++) {
		switch (*p) {
		case '\\':
			fputs("\\\\", stdout);
			break;
		case '\n':
			fputs("\\n", stdout);
			break;
		case '\t':
			fputs("\\t", stdout);
			break;
		default:
			putchar(*p);
		}
	}
	putchar('\n');
}

int
main(int argc, char **argv)
{
	size_t s;
	int i;

	if (argc < 3) {
		fprintf(stderr, "usage: %s magicfile file...\n", argv[0]);
		return 2;
	}
	for (s = 0; s < sizeof(sets) / sizeof(sets[0]); s++) {
		magic_t m = magic_open(sets[s].flags);
		if (m == NULL || magic_load(m, argv[1]) != 0) {
			fprintf(stderr, "cannot load %s: %s\n", argv[1],
			    m ? magic_error(m) : "magic_open failed");
			return 1;
		}
		for (i = 2; i < argc; i++) {
			FILE *f;
			char *data;
			long n;

			emit("file", sets[s].name, argv[i],
			    magic_file(m, argv[i]), m);

			if ((f = fopen(argv[i], "rb")) == NULL) {
				perror(argv[i]);
				return 1;
			}
			fseek(f, 0, SEEK_END);
			n = ftell(f);
			rewind(f);
			data = malloc(n ? (size_t)n : 1);
			if (data == NULL ||
			    fread(data, 1, (size_t)n, f) != (size_t)n) {
				perror(argv[i]);
				return 1;
			}
			fclose(f);
			emit("buffer", sets[s].name, argv[i],
			    magic_buffer(m, data, (size_t)n), m);
			free(data);
		}
		magic_close(m);
	}
	return 0;
}
