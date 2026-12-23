CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
SRC = src/ark_telnet.c src/hdgl_atoms.c src/hdgl_phimix.c src/hdgl_substrate.c

ark_telnet: $(SRC)
	$(CC) $(CFLAGS) -Iinclude $(SRC) -o $@ -lm

clean:
	$(RM) ark_telnet
