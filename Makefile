LIBS=-lcrypto

all: preload.so openssl_test

clean:
	rm -f *.o *.so openssl_test

%.so: %.c
	gcc -g -shared -fPIC -o $@ $^

%: %.o
	gcc -g -o $@ $^ $(LIBS)

%.o: %.c
	gcc -g -c $^
