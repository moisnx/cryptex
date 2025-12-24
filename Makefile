CC=gcc
CFLAGS=-Wall -g -lsodium

cryptex: main.c
	$(CC) $(CFLAGS) main.c -o cryptex

clean:
	rm -f cipher
