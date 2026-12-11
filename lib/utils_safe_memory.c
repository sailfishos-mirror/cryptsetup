// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * utils_safe_memory - safe memory helpers
 *
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <string.h>
#include <pthread.h>
#include <sys/mman.h>
#include "internal.h"

struct safe_allocation {
	size_t size;
	bool locked;
	char data[0] __attribute__((aligned(8)));
};
#define OVERHEAD offsetof(struct safe_allocation, data)

/*
 * Memory locks apply to whole pages and do not nest, but small allocations
 * share pages. Count locked allocations per page and unlock the page
 * only if the last one is released.
 *
 * The table is indexed by a hash of the page number. A collision of two pages
 * can only keep a page locked for a longer time, it never unlocks a used page.
 */
#define SAFE_PAGES 1024
static unsigned int safe_pages[SAFE_PAGES];
static pthread_mutex_t safe_pages_mutex = PTHREAD_MUTEX_INITIALIZER;

static unsigned int *safe_page_count(uintptr_t page, size_t pagesize)
{
	uintptr_t n = page / pagesize;

	/* Mix in upper bits, malloc arenas are aligned to large boundaries. */
	n ^= (n >> 10) ^ (n >> 20);

	return &safe_pages[n % SAFE_PAGES];
}

static void safe_page_put(uintptr_t page, size_t pagesize)
{
	unsigned int *count = safe_page_count(page, pagesize);

	if (--(*count) == 0)
		munlock((void *)page, pagesize);
}

/* Only the first and the last page can be shared with other allocations. */
static void safe_pages_range(const struct safe_allocation *alloc, size_t pagesize,
			     uintptr_t *first, uintptr_t *last)
{
	uintptr_t start = (uintptr_t)alloc;

	*first = start - start % pagesize;
	start += alloc->size + OVERHEAD - 1;
	*last = start - start % pagesize;
}

static void safe_lock(struct safe_allocation *alloc)
{
	size_t pagesize = crypt_getpagesize();
	uintptr_t first, last;

	safe_pages_range(alloc, pagesize, &first, &last);

	pthread_mutex_lock(&safe_pages_mutex);

	/* Ignore failure if it is over limit. */
	if (!mlock(alloc, alloc->size + OVERHEAD)) {
		(*safe_page_count(first, pagesize))++;
		if (last != first)
			(*safe_page_count(last, pagesize))++;
		alloc->locked = true;
	}

	pthread_mutex_unlock(&safe_pages_mutex);
}

static void safe_unlock(struct safe_allocation *alloc)
{
	size_t pagesize = crypt_getpagesize();
	uintptr_t first, last;

	safe_pages_range(alloc, pagesize, &first, &last);

	if (last - first > pagesize)
		munlock((void *)(first + pagesize), last - first - pagesize);

	pthread_mutex_lock(&safe_pages_mutex);

	safe_page_put(first, pagesize);
	if (last != first)
		safe_page_put(last, pagesize);

	pthread_mutex_unlock(&safe_pages_mutex);

	alloc->locked = false;
}

/*
 * Replacement for memset(s, 0, n) on stack that can be optimized out
 * Also used in safe allocations for explicit memory wipe.
 */
void crypt_safe_memzero(void *data, size_t size)
{
	if (!data)
		return;

	return crypt_backend_memzero(data, size);
}

/* Memcpy helper to avoid spilling sensitive data through additional registers */
void *crypt_safe_memcpy(void *dst, const void *src, size_t size)
{
	if (!dst || !src)
		return NULL;

	return crypt_backend_memcpy(dst, src, size);
}

/* safe allocations */
void *crypt_safe_alloc(size_t size)
{
	struct safe_allocation *alloc;

	if (!size || size > (SIZE_MAX - OVERHEAD))
		return NULL;

	alloc = malloc(size + OVERHEAD);
	if (!alloc)
		return NULL;

	crypt_backend_memzero(alloc, size + OVERHEAD);
	alloc->size = size;

	safe_lock(alloc);

	/* coverity[leaked_storage] */
	return &alloc->data;
}

void crypt_safe_free(void *data)
{
	struct safe_allocation *alloc;
	volatile size_t *s;
	void *p;

	if (!data)
		return;

	p = (char *)data - OVERHEAD;
	alloc = (struct safe_allocation *)p;

	crypt_backend_memzero(data, alloc->size);

	if (alloc->locked)
		safe_unlock(alloc);

	s = (volatile size_t *)&alloc->size;
	*s = 0x55aa55aa;
	free(alloc);
}

void *crypt_safe_realloc(void *data, size_t size)
{
	struct safe_allocation *alloc;
	void *new_data;
	void *p;

	new_data = crypt_safe_alloc(size);

	if (new_data && data) {

		p = (char *)data - OVERHEAD;
		alloc = (struct safe_allocation *)p;

		if (size > alloc->size)
			size = alloc->size;

		crypt_backend_memcpy(new_data, data, size);
	}

	crypt_safe_free(data);
	return new_data;
}

size_t crypt_safe_alloc_size(const void *data)
{
	const void *p;

	if (!data)
		return 0;

	p = (const char *)data - OVERHEAD;

	return ((const struct safe_allocation *)p)->size;
}
