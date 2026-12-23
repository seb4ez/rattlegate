CC      := gcc
CFLAGS  := -std=c11 -O3 -Wall -Wextra -Werror -Wformat=2 -Wshadow -fstack-protector-strong -D_FORTIFY_SOURCE=2 -D_POSIX_C_SOURCE=200809L
SAN_FLAGS := -std=c11 -g -O1 -Wall -Wextra -Werror -Wformat=2 -Wshadow -fsanitize=address,undefined -fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L

CORE_SRCS := src/sha256.c src/rules.c src/analyzer.c src/refinement.c

.PHONY: all test clean bench

all: rattlegate

rattlegate: $(CORE_SRCS) src/main.c src/rattlegate.h
	$(CC) $(CFLAGS) $(CORE_SRCS) src/main.c -o rattlegate

test_asan: $(CORE_SRCS) tests/test_rattlegate.c src/rattlegate.h
	$(CC) $(SAN_FLAGS) $(CORE_SRCS) tests/test_rattlegate.c -o test_asan

test: rattlegate test_asan
	./test_asan

clean:
	rm -f rattlegate test_asan
