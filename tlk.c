#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#define _FILE_OFFSET_BITS 64
#include "tlk.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

enum command { LOCK, COPY, VIEW, EDIT, UNLOCK };
static const unsigned char magic[] = {'T','L','O','C','K',1};
enum { SALT = sizeof magic, NONCE = SALT + 16, HEADER = NONCE + 12,
       TAG = 16, OVERHEAD = HEADER + TAG, PASS_MAX_BYTES = 128, CHUNK = 1 << 20 };
struct secrets {
    char pass[PASS_MAX_BYTES + 2];
    char confirmation[PASS_MAX_BYTES + 2];
    unsigned char key[32];
};
static const uint64_t max_payload = (UINT64_C(1) << 36) - 32;

static const char usage[] =
    "Usage: tlk lock FILE                  Encrypt in place\n"
    "       tlk lock --keep-original FILE  Create FILE.tlk and keep FILE\n"
    "       tlk view FILE                  Print plaintext to stdout\n"
    "       tlk edit FILE                  Edit and re-encrypt in place\n"
    "       tlk unlock FILE                Restore plaintext in place\n"
    "       tlk --version                  Print version\n"
    "Enter a passphrase of 1 to 128 bytes at the terminal.\n";

volatile sig_atomic_t interrupted;

static void interrupt(int sig)
{
    interrupted = sig;
}

static bool prompt(int fd, const char *text, char *pass, const sigset_t *mask)
{
    if (dprintf(fd, "%s", text) < 0)
        return false;
    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(fd, &ready);
    if (pselect(fd + 1, &ready, NULL, NULL, NULL, mask) != 1)
        return false;
    ssize_t n = read(fd, pass, PASS_MAX_BYTES + 2);
    dprintf(fd, "\n");
    if (n < 2 || n > PASS_MAX_BYTES + 1 || pass[n-1] != '\n' || memchr(pass, 0, (size_t)n)) {
        fprintf(stderr, "Enter 1 to 128 bytes without NUL.\n");
        return false;
    }
    pass[n-1] = 0;
    return true;
}

static bool get_passphrase(struct secrets *secrets, bool confirm)
{
    int fd = open("/dev/tty", O_RDWR | O_NONBLOCK);
    if (fd < 0 && errno == EPERM && tcgetsid(STDERR_FILENO) == getsid(0) &&
        (fcntl(STDERR_FILENO, F_GETFL) & O_ACCMODE) == O_RDWR)
        fd = dup(STDERR_FILENO);
    struct termios old;
    if (fd < 0 || fd >= FD_SETSIZE || tcgetpgrp(fd) != getpgrp() || tcgetattr(fd, &old) < 0) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "A foreground terminal is required.\n");
        return false;
    }

    struct termios hidden = old;
    hidden.c_lflag |= ICANON | ISIG;
    hidden.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
    sigset_t all, saved;
    sigfillset(&all);
    if (sigprocmask(SIG_BLOCK, &all, &saved) < 0) {
        perror("sigprocmask");
        close(fd);
        return false;
    }
    bool ok = !interrupted && tcsetattr(fd, TCSAFLUSH, &hidden) == 0 &&
              prompt(fd, "Passphrase: ", secrets->pass, &saved);
    if (ok && confirm) {
        ok = prompt(fd, "Confirm passphrase: ", secrets->confirmation, &saved);
        if (ok && CRYPTO_memcmp(secrets->pass, secrets->confirmation,
                                sizeof secrets->confirmation)) {
            fprintf(stderr, "Passphrases do not match.\n");
            ok = false;
        }
        OPENSSL_cleanse(secrets->confirmation, sizeof secrets->confirmation);
    }
    if (tcsetattr(fd, TCSAFLUSH, &old) < 0) {
        perror("Could not restore terminal");
        ok = false;
    }
    close(fd);
    sigprocmask(SIG_SETMASK, &saved, NULL);
    return ok && !interrupted;
}

static void release(struct bytes file)
{
    OPENSSL_clear_free(file.data, file.len);
}

static struct bytes payload(struct bytes envelope)
{
    return (struct bytes){envelope.data + HEADER, envelope.len - OVERHEAD};
}

static bool transform(struct bytes envelope, struct secrets *secrets, bool lock)
{
    unsigned char *buf = envelope.data;
    size_t len = envelope.len - OVERHEAD;
    unsigned char *data = buf + HEADER, *tag = data + len;
    if (lock) {
        memcpy(buf, magic, sizeof magic);
        if (RAND_bytes(buf + SALT, 16) != 1 || RAND_bytes(buf + NONCE, 12) != 1)
            return false;
    }

    bool ok = EVP_PBE_scrypt(secrets->pass, strlen(secrets->pass), buf + SALT, 16,
                             131072, 8, 1, 256ULL << 20, secrets->key, sizeof secrets->key) == 1;

    EVP_CIPHER_CTX *ctx = ok ? EVP_CIPHER_CTX_new() : NULL;
    int n;
    ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, secrets->key, buf + NONCE, lock) == 1 &&
         EVP_CipherUpdate(ctx, NULL, &n, buf, HEADER) == 1;
    OPENSSL_cleanse(secrets->key, sizeof secrets->key);

    while (ok && len && !interrupted) {
        int count = len > CHUNK ? CHUNK : (int)len;
        ok = EVP_CipherUpdate(ctx, data, &n, data, count) == 1 && n == count;
        data += count;
        len -= (size_t)count;
    }
    unsigned char tail[EVP_MAX_BLOCK_LENGTH];
    ok = ok && !interrupted &&
         (lock || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG, tag) == 1) &&
         EVP_CipherFinal_ex(ctx, tail, &n) == 1 && n == 0 &&
         (!lock || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(tail, sizeof tail);
    return ok;
}

bool load_at(int dir, const char *path, struct bytes *file, struct stat *snapshot)
{
    int fd = openat(dir, path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        perror(path);
        return false;
    }
    bool ok = false;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror(path);
        goto done;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
        fprintf(stderr, "Expected a regular file with a single link.\n");
        goto done;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > max_payload + OVERHEAD ||
        (uintmax_t)st.st_size > SIZE_MAX) {
        fprintf(stderr, "File too large.\n");
        goto done;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *data = OPENSSL_malloc(len ? len : 1);
    if (!data) {
        fprintf(stderr, "Out of memory.\n");
        goto done;
    }
    size_t left = len;
    while (left && !interrupted) {
        ssize_t n = read(fd, data + (len - left), left > CHUNK ? CHUNK : left);
        if (n <= 0)
            break;
        left -= (size_t)n;
    }
    unsigned char extra;
    ssize_t tail = read(fd, &extra, 1);
    OPENSSL_cleanse(&extra, 1);
    if (left || tail != 0) {
        fprintf(stderr, "Input changed size or could not be read.\n");
        OPENSSL_clear_free(data, len);
        goto done;
    }
    if (snapshot)
        *snapshot = st;
    *file = (struct bytes){data, len};
    ok = true;
done:
    close(fd);
    return ok;
}

bool write_all(int fd, const unsigned char *data, size_t len)
{
    while (len > 0 && !interrupted) {
        ssize_t n = write(fd, data, len > CHUNK ? CHUNK : len);
        if (n <= 0)
            return false;
        data += n;
        len -= (size_t)n;
    }
    return !interrupted;
}

static bool matches(struct bytes a, struct bytes b)
{
    return a.len == b.len && CRYPTO_memcmp(a.data, b.data, a.len) == 0;
}

static bool unchanged(const struct stat *a, const struct stat *b)
{
#ifdef __APPLE__
    struct timespec first = a->st_ctimespec, second = b->st_ctimespec;
#else
    struct timespec first = a->st_ctim, second = b->st_ctim;
#endif
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && first.tv_sec == second.tv_sec &&
           first.tv_nsec == second.tv_nsec;
}

static bool verify(const char *tmp, struct bytes plain, struct secrets *secrets)
{
    struct bytes check = {0};
    struct stat staged, current;
    if (!load_at(AT_FDCWD, tmp, &check, &staged))
        return false;
    bool ok;
    if (secrets) {
        ok = check.len == plain.len + OVERHEAD &&
             !memcmp(check.data, magic, sizeof magic) &&
             transform(check, secrets, false) && matches(payload(check), plain);
    } else {
        ok = matches(check, plain);
    }
    release(check);
    ok = ok && lstat(tmp, &current) == 0 && unchanged(&staged, &current);
    if (!ok)
        fprintf(stderr, "Output verification failed. Original left unchanged.\n");
    return ok;
}

static bool replace(const char *tmp, const char *path, const struct stat *snapshot)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        perror(path);
        return false;
    }
    struct stat current;
    bool ok = false;
    if (flock(fd, LOCK_EX | LOCK_NB) || lstat(path, &current) ||
        !unchanged(snapshot, &current)) {
        fprintf(stderr, "File busy or changed during operation. Refusing to replace it.\n");
    } else if (!interrupted) {
        ok = rename(tmp, path) == 0;
        if (!ok)
            perror(path);
    }
    close(fd);
    return ok;
}

static bool publish(const char *path, const struct stat *snapshot,
                    struct bytes plain, struct secrets *secrets)
{
    struct bytes output = plain;
    if (secrets) {
        if (plain.len > max_payload || plain.len > SIZE_MAX - OVERHEAD) {
            fprintf(stderr, "File too large to encrypt.\n");
            return false;
        }
        output.len = plain.len + OVERHEAD;
        output.data = OPENSSL_malloc(output.len);
        if (!output.data) {
            fprintf(stderr, "Out of memory.\n");
            return false;
        }
        memcpy(output.data + HEADER, plain.data, plain.len);
        if (!transform(output, secrets, true)) {
            fprintf(stderr, "Encryption failed.\n");
            release(output);
            return false;
        }
    }

    const char *slash = strrchr(path, '/');
    size_t prefix = slash ? (size_t)(slash - path + 1) : 0;
    const char pattern[] = ".tlk.XXXXXX";
    char *tmp = malloc(prefix + sizeof pattern);
    if (!tmp) {
        if (secrets)
            release(output);
        perror("malloc");
        return false;
    }
    memcpy(tmp, path, prefix);
    memcpy(tmp + prefix, pattern, sizeof pattern);
    int fd = mkstemp(tmp);
    bool ok = fd >= 0 && fchmod(fd, 0600) == 0 &&
              write_all(fd, output.data, output.len) && fsync(fd) == 0;
    if (secrets)
        release(output);
    if (!ok && !interrupted)
        perror(path);
    if (fd >= 0 && close(fd)) {
        perror(path);
        ok = false;
    }

    ok = ok && !interrupted && verify(tmp, plain, secrets) && !interrupted;
    if (ok && snapshot) {
        ok = replace(tmp, path, snapshot);
    } else if (ok && link(tmp, path)) {
        perror(path);
        ok = false;
    }
    if (fd >= 0 && (!ok || !snapshot) && unlink(tmp))
        perror(tmp);
    free(tmp);
    return ok;
}

static bool run(enum command cmd, const char *path, struct bytes input,
                const struct stat *snapshot, struct secrets *secrets)
{
    if (cmd == LOCK)
        return publish(path, snapshot, input, secrets);
    if (cmd == COPY) {
        size_t size = strlen(path) + sizeof ".tlk";
        char *dest = malloc(size);
        if (!dest) {
            perror("malloc");
            return false;
        }
        snprintf(dest, size, "%s.tlk", path);
        bool ok = publish(dest, NULL, input, secrets);
        if (ok)
            fprintf(stderr, "Created %s. The original plaintext remains on disk.\n", dest);
        free(dest);
        return ok;
    }

    if (!transform(input, secrets, false)) {
        fprintf(stderr, "Wrong passphrase or damaged file.\n");
        return false;
    }
    struct bytes plain = payload(input);
    if (cmd == VIEW) {
        if (write_all(STDOUT_FILENO, plain.data, plain.len))
            return true;
        if (!interrupted)
            perror("stdout");
        return false;
    }
    if (cmd == UNLOCK)
        return publish(path, snapshot, plain, NULL);

    struct bytes edited = {0};
    bool ok = edit(&plain, &edited) && !interrupted &&
              (matches(plain, edited) || publish(path, snapshot, edited, secrets));
    release(edited);
    return ok;
}

int main(int argc, char **argv)
{
    enum command cmd;
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        fputs(usage, stdout);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        puts("tlk 0.3.0");
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "lock") && !strcmp(argv[2], "--keep-original"))
        cmd = COPY;
    else if (argc == 3 && !strcmp(argv[1], "lock") && strcmp(argv[2], "--keep-original"))
        cmd = LOCK;
    else if (argc == 3 && !strcmp(argv[1], "view"))
        cmd = VIEW;
    else if (argc == 3 && !strcmp(argv[1], "edit"))
        cmd = EDIT;
    else if (argc == 3 && !strcmp(argv[1], "unlock"))
        cmd = UNLOCK;
    else {
        fputs(usage, stderr);
        return 2;
    }

    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP, SIGPIPE, SIGXFSZ};
    struct sigaction action = {.sa_handler = interrupt};
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++)
        if (sigaction(signals[i], &action, NULL))
            return 1;

    const char *path = argv[argc - 1];
    struct stat snapshot;
    struct bytes input;
    if (!load_at(AT_FDCWD, path, &input, &snapshot))
        return 1;

    bool locking = cmd == LOCK || cmd == COPY;
    bool marked = input.len >= sizeof magic - 1 && !memcmp(input.data, magic, sizeof magic - 1);
    bool ok = false;
    if (locking && marked) {
        fprintf(stderr, "Already encrypted or starts with the reserved TLOCK signature.\n");
    } else if (!locking && (input.len < OVERHEAD || memcmp(input.data, magic, sizeof magic))) {
        fprintf(stderr, "Invalid or unsupported tlk file.\n");
    } else {
        struct secrets *secrets = mmap(NULL, sizeof *secrets, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANON, -1, 0);
        if (secrets == MAP_FAILED) {
            perror("Could not allocate passphrase and key memory");
        } else {
            if (mlock(secrets, sizeof *secrets) < 0)
                perror("Warning: could not lock passphrase and key memory");
            ok = get_passphrase(secrets, locking) && run(cmd, path, input, &snapshot, secrets);
            OPENSSL_cleanse(secrets, sizeof *secrets);
            munmap(secrets, sizeof *secrets);
        }
    }
    release(input);
    if (interrupted)
        fprintf(stderr, "Interrupted.\n");
    return ok ? 0 : 1;
}
