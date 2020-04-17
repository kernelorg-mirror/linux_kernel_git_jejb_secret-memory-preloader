#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>

#define CHUNK_SIZE 256
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(a[0]))

static void *myalloc(void)
{
	size_t size = (random() &0xfff);
	return OPENSSL_malloc(size);
}

int main(int argc, const char *argv[])
{
	void *mem[7];
	int i;

	printf("\nAlloc array\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i++)
		mem[i] = myalloc();

	printf("\nFree array ascending\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i++)
		OPENSSL_free(mem[i]);

	printf("\nAlloc array\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i++)
		mem[i] = myalloc();

	printf("\nFree array descending\n\n");
	for (i = ARRAY_SIZE(mem) - 1; i >=0;  i--)
		OPENSSL_free(mem[i]);

	printf("\nAlloc array\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i++)
		mem[i] = myalloc();

	printf("\nFree *2\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i += 2)
		OPENSSL_free(mem[i]);
	printf("\nFree holes\n\n");
	for (i = 1; i < ARRAY_SIZE(mem); i += 2)
		OPENSSL_free(mem[i]);

	
	printf("\nAlloc array for split\n\n");
	mem[1] = OPENSSL_malloc(0x10000);
	mem[0] = OPENSSL_malloc(1);
	OPENSSL_free(mem[1]);

	for (i = 1; i < ARRAY_SIZE(mem); i++)
		mem[i] = myalloc();

	printf("\nFree *2\n\n");
	for (i = 0; i < ARRAY_SIZE(mem); i += 2)
		OPENSSL_free(mem[i]);
	printf("\nFree holes\n\n");
	for (i = 1; i < ARRAY_SIZE(mem); i += 2)
		OPENSSL_free(mem[i]);

	

	exit(0);
}
	
