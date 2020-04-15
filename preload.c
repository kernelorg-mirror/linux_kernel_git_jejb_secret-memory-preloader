#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>

#include <linux/memfd.h>

/* bits to get memfd_create to work */
#define MFD_SECRET 0x0008U
#define MFD_SECRET_IOCTL '-'
#define MFD_SECRET_EXCLUSIVE	_IOW(MFD_SECRET_IOCTL, 0x13, unsigned long)
#define MFD_SECRET_UNCACHED	_IOW(MFD_SECRET_IOCTL, 0x14, unsigned long)

/* glibc should have defined this by now, sigh */
static inline int memfd_create(const char *name, unsigned int flags)
{
	return syscall(__NR_memfd_create, name, flags);
}



#define PAGE_SIZE 4096

static void *secure_page;

static void check(int cond, const char *str)
{
	if (cond) {
		perror(str);
		exit(1);
	}
}

void __attribute__ ((constructor)) preload_setup(void)
{
	int fd = memfd_create("secure", MFD_CLOEXEC|MFD_SECRET);
	int ret;
	void *p;

	check(fd < 0, "memfd_create");

	ret = ioctl(fd, MFD_SECRET_EXCLUSIVE);
	check(ret < 0, "ioctl");

	ret = ftruncate(fd, PAGE_SIZE);
	check(ret < 0, "ftruncate");

	p = mmap(NULL, PAGE_SIZE, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
	check(p == MAP_FAILED, "mmap");

	secure_page = p;
}

void *CRYPTO_malloc(size_t size, const char *file, int line)
{
	printf("in crypto malloc from %s:%d\n", file, line);
	if (size < PAGE_SIZE)
		return secure_page;
	else
		return NULL;
}
