LIBS=-lcrypto

all: preload.so openssl_test

clean:
	rm -f *.o *.so openssl_test preload_test

check: preload_test preload.so
	LD_PRELOAD=./preload.so MALLOC_DEBUG=1 ./preload_test

%.so: %.c
	gcc -g -shared -fPIC -o $@ $^

%: %.o
	gcc -g -o $@ $^ $(LIBS)

%.o: %.c
	gcc -g -c $^
