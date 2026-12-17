# CI adds SAN="-fsanitize=address,undefined"
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O1 -g $(SAN)

test: test_verdict
	./test_verdict
	$(MAKE) -C ../linux SAN="$(SAN)"
	sh test_linux.sh

test_verdict: test_verdict.c ../main/verdict.c ../main/verdict.h
	$(CC) $(CFLAGS) -I../main -o $@ test_verdict.c ../main/verdict.c

clean:
	rm -f test_verdict

.PHONY: test clean
