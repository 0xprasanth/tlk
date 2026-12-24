CFLAGS ?= -O2
OPENSSL_PREFIX ?= $(firstword $(wildcard /opt/homebrew/opt/openssl /usr/local/opt/openssl))
ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

SOURCES = tlock.c editor.c
BUILD_FLAGS = -std=c11 -Wall -Wextra -Wpedantic
SANITIZE_FLAGS = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all

tlock: $(SOURCES) tlock.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(SOURCES) $(LDFLAGS) -lcrypto $(LDLIBS) -o $@

tlock-sanitize: $(SOURCES) tlock.h
	clang $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(SANITIZE_FLAGS) $(SOURCES) $(LDFLAGS) -lcrypto $(LDLIBS) -o $@

.PHONY: clean
clean:
	rm -f tlock tlock-sanitize
	rm -rf tlock-sanitize.dSYM

.PHONY: test
test: tlock
	TLOCK_TEST_BINARY=./$< python3 tests/cli.py

.PHONY: test-sanitize
test-sanitize: tlock-sanitize
	ASAN_OPTIONS=abort_on_error=1 UBSAN_OPTIONS=abort_on_error=1 \
		TLOCK_TEST_BINARY=./$< python3 tests/cli.py

PREFIX ?= /usr/local
.PHONY: install
install: tlock
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 tlock "$(DESTDIR)$(PREFIX)/bin/tlock"
