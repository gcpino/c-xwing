CC      ?= cc
AR      ?= ar
NM      ?= nm
CFLAGS  ?= -std=c11 -O3 -Wall -Wextra -Werror -Wpedantic
INCLUDES = -Iinclude

LIB_SRCS = src/fips202.c src/x25519.c src/mlkem768.c src/xwing.c
LIB_OBJS = $(LIB_SRCS:src/%.c=build/%.o)
STATIC_LIB = build/libxwing.a

.PHONY: all test ct-check bench demo symbol-check clean

all: $(STATIC_LIB) build/test_kat build/test_ct_dudect build/bench build/hybrid_handshake

build:
	mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(STATIC_LIB): $(LIB_OBJS)
	$(AR) rcs $@ $(LIB_OBJS)

build/test_kat: tests/test_kat.c $(STATIC_LIB) | build
	$(CC) $(CFLAGS) $(INCLUDES) -Itests $< $(STATIC_LIB) -o $@

build/test_ct_dudect: tests/test_ct_dudect.c $(STATIC_LIB) | build
	$(CC) $(CFLAGS) $(INCLUDES) $< $(STATIC_LIB) -lm -o $@

build/bench: tests/bench.c $(STATIC_LIB) | build
	$(CC) $(CFLAGS) $(INCLUDES) $< $(STATIC_LIB) -o $@

build/hybrid_handshake: examples/hybrid_handshake.c $(STATIC_LIB) | build
	$(CC) $(CFLAGS) $(INCLUDES) $< $(STATIC_LIB) -o $@

test: build/test_kat
	./build/test_kat

ct-check: build/test_ct_dudect
	./build/test_ct_dudect

bench: build/bench
	./build/bench

demo: build/hybrid_handshake
	./build/hybrid_handshake

symbol-check: $(STATIC_LIB)
	@if $(NM) -u $(STATIC_LIB) | grep -E '(malloc|calloc|realloc|free|fopen|printf|socket|clock_gettime)'; then \
		echo "[FAIL] unexpected heap/OS symbols found in $(STATIC_LIB)"; exit 1; \
	else \
		echo "[PASS] Zero heap or OS symbols in $(STATIC_LIB)"; \
	fi

clean:
	rm -rf build
