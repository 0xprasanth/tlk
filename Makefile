CFLAGS ?= -O2
LIBCRYPTO ?= -lcrypto
OPENSSL_PREFIX ?= $(firstword $(wildcard /opt/homebrew/opt/openssl /usr/local/opt/openssl))
ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

SOURCES = src/tlk.c src/editor.c
BUILD_FLAGS = -std=c11 -Wall -Wextra -Wpedantic
SANITIZE_FLAGS = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all

tlk: $(SOURCES) src/tlk.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(SOURCES) $(LDFLAGS) $(LIBCRYPTO) $(LDLIBS) -o $@

tlk-sanitize: $(SOURCES) src/tlk.h
	clang $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(SANITIZE_FLAGS) $(SOURCES) $(LDFLAGS) $(LIBCRYPTO) $(LDLIBS) -o $@

.PHONY: clean
clean:
	rm -f tlk tlk-sanitize
	rm -rf tlk-sanitize.dSYM

.PHONY: test
test: tlk
	TLK_TEST_BINARY=./$< python3 tests/cli.py

.PHONY: test-sanitize
test-sanitize: tlk-sanitize
	ASAN_OPTIONS=abort_on_error=1 UBSAN_OPTIONS=abort_on_error=1 \
		TLK_TEST_BINARY=./$< python3 tests/cli.py

PREFIX ?= /usr/local
.PHONY: install
install: tlk LICENSE completions/tlk.bash completions/_tlk
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/licenses/tlk"
	install -d "$(DESTDIR)$(PREFIX)/share/bash-completion/completions" "$(DESTDIR)$(PREFIX)/share/zsh/site-functions"
	install -m 0644 completions/tlk.bash "$(DESTDIR)$(PREFIX)/share/bash-completion/completions/tlk"
	install -m 0644 completions/_tlk "$(DESTDIR)$(PREFIX)/share/zsh/site-functions/_tlk"
	install -m 0644 LICENSE "$(DESTDIR)$(PREFIX)/share/licenses/tlk/LICENSE"
	install -m 0755 tlk "$(DESTDIR)$(PREFIX)/bin/tlk"
