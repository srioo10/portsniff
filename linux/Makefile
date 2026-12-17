CFLAGS ?= -std=gnu11 -Wall -Wextra -Werror -O1 -g $(SAN)

portsniff: portsniff.c ../main/verdict.c ../main/verdict.h
	$(CC) $(CFLAGS) -I../main -o $@ portsniff.c ../main/verdict.c

clean:
	rm -f portsniff

.PHONY: clean
