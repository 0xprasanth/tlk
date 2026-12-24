CFLAGS ?= -O2
OPENSSL_PREFIX ?= $(firstword $(wildcard /opt/homebrew/opt/openssl /usr/local/opt/openssl))
ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

tlock: tlock.c editor.c tlock.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -Wpedantic tlock.c editor.c $(LDFLAGS) -lcrypto $(LDLIBS) -o $@

.PHONY: clean
clean:
	rm -f tlock

.PHONY: test
test: tlock
	python3 tests/cli.py

PREFIX ?= /usr/local
.PHONY: install
install: tlock
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 tlock "$(DESTDIR)$(PREFIX)/bin/tlock"
