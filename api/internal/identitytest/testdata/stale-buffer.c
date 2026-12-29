/*
 * An LD_PRELOAD library for the pinned FreeRADIUS image, built by
 * radius_deviceid_test.go. talloc_array does not clear what it returns, so
 * a buffer's unused bytes are whatever was there before. This ends every
 * new character array in one unpaired backslash, just before the byte kept
 * for its NUL. The byte before the backslash is cleared, because a leftover
 * backslash there would pair with it and the two would parse as one.
 *
 * It is built with no C library, so a glibc host can build it for the
 * image's musl; dlsym comes from the server's own.
 */
extern void *dlsym(void *handle, const char *name);

#define RTLD_NEXT ((void *)-1L)

typedef void *(*alloc_fn)(const void *, __SIZE_TYPE__, unsigned, const char *);

void *_talloc_array(const void *ctx, __SIZE_TYPE__ size, unsigned count, const char *type)
{
	static alloc_fn next;
	char *p;

	if (!next) next = (alloc_fn)dlsym(RTLD_NEXT, "_talloc_array");
	p = next(ctx, size, count, type);
	if (p && size == 1 && count >= 3) p[count - 3] = 0;
	if (p && size == 1 && count >= 2) p[count - 2] = '\\';
	return p;
}
