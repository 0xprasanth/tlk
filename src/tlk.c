#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#define _FILE_OFFSET_BITS 64
#include "tlk.h"
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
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

enum command { SKIP, LOCK, COPY, VIEW, EDIT, UNLOCK, STATUS, VERIFY, PASSWD };
enum file_state { UNLOCKED, LOCKED, TRUNCATED, UNSUPPORTED };
static const unsigned char magic[] = {'T','L','O','C','K',1};
enum { SALT = sizeof magic, NONCE = SALT + 16, HEADER = NONCE + 12,
       TAG = 16, OVERHEAD = HEADER + TAG, PASS_MAX_BYTES = 128, CHUNK = 1 << 20 };
struct secrets {
    char pass[PASS_MAX_BYTES + 2];
    char confirmation[PASS_MAX_BYTES + 2];
    unsigned char key[32];
};
static const uint64_t max_payload = (UINT64_C(1) << 36) - 32;

static const struct command_info {
    enum command cmd;
    const char *name;
    const char *description;
} commands[] = {
    {LOCK, "lock", "Encrypt in place"},
    {VIEW, "view", "Print authenticated plaintext to stdout"},
    {EDIT, "edit", "Edit and re-encrypt in place"},
    {UNLOCK, "unlock", "Restore plaintext in place"},
    {STATUS, "status", "Print locked or unlocked based on the header"},
    {VERIFY, "verify", "Authenticate without printing or changing the file"},
    {PASSWD, "passwd", "Change the passphrase in place"},
};

static void usage(FILE *out, const struct command_info *only)
{
    if (only && (only->cmd == LOCK || only->cmd == UNLOCK)) {
        fprintf(out, "Usage: tlk %s [--recursive] [--resume] PATH...\n%s.\n", only->name, only->description);
    } else if (only) {
        fprintf(out, "Usage: tlk %s FILE\n%s.\n", only->name, only->description);
    } else {
        fputs("Usage: tlk COMMAND FILE\n"
              "       tlk COMMAND --help\n"
              "       tlk --help\n"
              "       tlk --version\n\n", out);
        for (size_t i = 0; i < sizeof commands / sizeof *commands; i++)
            fprintf(out, "  %-8s %s\n", commands[i].name, commands[i].description);
        fputs("\nUse -- before a filename that starts with a dash.\n", out);
    }
    if (!only || only->cmd == LOCK || only->cmd == UNLOCK)
        fputs("Use --recursive to include directories and hidden files.\n"
              "After a partial batch, retry with --resume and the same passphrase.\n", out);
    if (!only || only->cmd == LOCK)
        fputs("Use tlk lock --keep-original FILE to create FILE.tlk and keep FILE.\n", out);
    if (only && only->cmd == STATUS)
        fputs("No passphrase required. Use tlk verify FILE to check integrity.\n", out);
    if (only && only->cmd == VERIFY)
        fputs("Exits silently on success. A wrong passphrase or damaged file returns 1.\n", out);
    if (only && only->cmd == PASSWD)
        fputs("Enter the current passphrase, then enter the new passphrase twice.\n", out);
    if (!only || only->cmd != STATUS)
        fputs("Enter passphrases of 1 to 128 bytes at the terminal when prompted.\n", out);
}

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

static bool get_passphrase(struct secrets *secrets, const char *label, const char *confirmation)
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
              prompt(fd, label, secrets->pass, &saved);
    if (ok && confirmation) {
        ok = prompt(fd, confirmation, secrets->confirmation, &saved);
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

bool load_at(int dir, const char *path, struct bytes *file)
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
    *file = (struct bytes){data, len};
    ok = true;
done:
    close(fd);
    return ok;
}

static enum file_state classify(struct bytes input, uint64_t size)
{
    if (input.len < sizeof magic - 1 || memcmp(input.data, magic, sizeof magic - 1))
        return UNLOCKED;
    if (input.len < sizeof magic)
        return TRUNCATED;
    if (memcmp(input.data, magic, sizeof magic))
        return UNSUPPORTED;
    return size < OVERHEAD ? TRUNCATED : LOCKED;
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

struct input {
    uint64_t len;
    int fd;
    const unsigned char *data;
};

struct output {
    enum { DISCARD, WRITE, STORE, COMPARE } kind;
    union {
        int fd;
        unsigned char *data;
        struct input expected;
    };
};

struct source_file {
    const char *path;
    int fd;
    const struct stat *snapshot;
};

static bool read_stream(struct input input, uint64_t offset, unsigned char *data, size_t len)
{
    if (input.data) {
        memcpy(data, input.data + (size_t)offset, len);
        return !interrupted;
    }

    while (len && !interrupted) {
        ssize_t n = pread(input.fd, data, len, (off_t)offset);
        if (n <= 0)
            return false;
        offset += (size_t)n;
        data += n;
        len -= (size_t)n;
    }
    return !interrupted;
}

static bool write_stream(const struct output *output, uint64_t offset,
                         const unsigned char *data, size_t len, unsigned char *check)
{
    switch (output->kind) {
    case DISCARD:
        return true;
    case WRITE:
        return write_all(output->fd, data, len);
    case STORE:
        memcpy(output->data + (size_t)offset, data, len);
        return true;
    case COMPARE:
        return read_stream(output->expected, offset, check, len) &&
               CRYPTO_memcmp(data, check, len) == 0;
    }
    return false;
}

static bool transform(struct input input, const struct output *output,
                      struct secrets *secrets, bool lock, int capture)
{
    unsigned char header[HEADER], tag[TAG];
    uint64_t len = input.len;
    if (lock) {
        if (len > max_payload)
            return false;
        memcpy(header, magic, sizeof magic);
        if (RAND_bytes(header + SALT, 16) != 1 || RAND_bytes(header + NONCE, 12) != 1)
            return false;
    } else {
        if (len < OVERHEAD || len > max_payload + OVERHEAD ||
            !read_stream(input, 0, header, sizeof header) ||
            memcmp(header, magic, sizeof magic))
            return false;
        len -= OVERHEAD;
    }
    if (output->kind == COMPARE && output->expected.len != len)
        return false;

    bool ok = !interrupted &&
              EVP_PBE_scrypt(secrets->pass, strlen(secrets->pass), header + SALT, 16,
                             131072, 8, 1, 256ULL << 20, secrets->key, sizeof secrets->key) == 1;
    EVP_CIPHER_CTX *ctx = ok ? EVP_CIPHER_CTX_new() : NULL;
    int n;
    ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, secrets->key,
                                  header + NONCE, lock) == 1 &&
         EVP_CipherUpdate(ctx, NULL, &n, header, HEADER) == 1;
    OPENSSL_cleanse(secrets->key, sizeof secrets->key);

    size_t scratch_len = output->kind == COMPARE ? 2 * CHUNK : CHUNK;
    unsigned char *scratch = ok ? OPENSSL_malloc(scratch_len) : NULL;
    ok = ok && scratch && !interrupted;
    if (ok && lock)
        ok = write_all(output->fd, header, sizeof header);
    if (ok && capture >= 0)
        ok = write_all(capture, header, sizeof header);
    for (uint64_t offset = 0; ok && offset < len; ) {
        int count = len - offset > CHUNK ? CHUNK : (int)(len - offset);
        ok = read_stream(input, offset + (lock ? 0 : HEADER), scratch, (size_t)count) &&
             (capture < 0 || write_all(capture, scratch, (size_t)count)) &&
             EVP_CipherUpdate(ctx, scratch, &n, scratch, count) == 1 && n == count &&
             write_stream(output, offset, scratch, (size_t)count, scratch + CHUNK);
        offset += (size_t)count;
    }

    if (ok && !lock) {
        ok = read_stream(input, HEADER + len, tag, sizeof tag) &&
             (capture < 0 || write_all(capture, tag, sizeof tag)) &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG, tag) == 1;
    }
    unsigned char tail[EVP_MAX_BLOCK_LENGTH];
    ok = ok && !interrupted && EVP_CipherFinal_ex(ctx, tail, &n) == 1 && n == 0;
    if (ok && lock) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG, tag) == 1 &&
             write_all(output->fd, tag, sizeof tag);
    }
    OPENSSL_cleanse(tail, sizeof tail);
    OPENSSL_clear_free(scratch, scratch_len);
    EVP_CIPHER_CTX_free(ctx);
    return ok && !interrupted;
}

static bool still_current(const char *path, int fd, const struct stat *snapshot)
{
    struct stat opened, named;
    return fstat(fd, &opened) == 0 && opened.st_nlink == 1 &&
           unchanged(snapshot, &opened) && lstat(path, &named) == 0 &&
           unchanged(snapshot, &named);
}

static bool verify(const char *tmp, const struct stat *staged, struct input input,
                   struct secrets *secrets, bool lock)
{
    int fd = open(tmp, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        perror(tmp);
        return false;
    }

    struct input saved = {.len = (uint64_t)staged->st_size, .fd = fd};
    struct output compare = {.kind = COMPARE, .expected = lock ? input : saved};
    bool ok = still_current(tmp, fd, staged) &&
              transform(lock ? saved : input, &compare, secrets, false, -1) &&
              still_current(tmp, fd, staged);
    close(fd);
    if (!ok && !interrupted)
        fprintf(stderr, "Output verification failed. Original left unchanged.\n");
    return ok;
}

static bool publish(const struct source_file *source, const char *dest, enum command cmd,
                    struct input input, struct secrets *secrets)
{
    bool lock = cmd != UNLOCK;
    if (lock && input.len > max_payload) {
        fprintf(stderr, "File too large to encrypt.\n");
        return false;
    }

    const char *slash = strrchr(dest, '/');
    size_t prefix = slash ? (size_t)(slash - dest + 1) : 0;
    const char pattern[] = ".tlk.XXXXXX";
    char *tmp = malloc(prefix + sizeof pattern);
    if (!tmp) {
        perror("malloc");
        return false;
    }
    memcpy(tmp, dest, prefix);
    memcpy(tmp + prefix, pattern, sizeof pattern);
    int fd = mkstemp(tmp);
    struct stat staged;
    struct output output = {.kind = WRITE, .fd = fd};
    bool ok = fd >= 0 && fchmod(fd, 0600) == 0;
    if (ok) {
        ok = transform(input, &output, secrets, lock, -1);
        if (!ok && !interrupted)
            fprintf(stderr, "Could not write temporary output.\n");
        if (ok && (fsync(fd) || fstat(fd, &staged))) {
            perror(tmp);
            ok = false;
        }
    } else {
        perror(tmp);
    }
    if (fd >= 0 && close(fd)) {
        perror(tmp);
        ok = false;
    }

    ok = ok && !interrupted && verify(tmp, &staged, input, secrets, lock);
    if (ok && cmd != COPY && flock(source->fd, LOCK_EX | LOCK_NB)) {
        fprintf(stderr, "File busy or changed during operation. Refusing to replace it.\n");
        ok = false;
    }
    if (ok && !still_current(source->path, source->fd, source->snapshot)) {
        fprintf(stderr, "File changed during operation. Original left unchanged.\n");
        ok = false;
    }
    if (ok && !interrupted) {
        struct stat current;
        if (lstat(tmp, &current) || !unchanged(&staged, &current)) {
            fprintf(stderr, "Output changed during operation. Original left unchanged.\n");
            ok = false;
        } else {
            ok = (cmd == COPY ? link(tmp, dest) : rename(tmp, dest)) == 0;
            if (!ok)
                perror(dest);
        }
    } else {
        ok = false;
    }
    if (fd >= 0 && (!ok || cmd == COPY) && unlink(tmp))
        perror(tmp);
    free(tmp);
    return ok;
}

static bool authenticate(struct input input, const struct output *out, struct secrets *secrets,
                         int capture)
{
    bool ok = transform(input, out, secrets, false, capture);
    if (!ok && !interrupted)
        fprintf(stderr, "Could not authenticate file. Check the passphrase, file integrity and temporary space.\n");
    return ok;
}

static bool update_file(enum command cmd, const struct source_file *source, struct input input, struct secrets *secrets)
{
    if (input.len < OVERHEAD || input.len - OVERHEAD > SIZE_MAX) {
        fprintf(stderr, "File too large to update.\n");
        return false;
    }

    struct bytes plain = {.len = (size_t)(input.len - OVERHEAD)};
    plain.data = OPENSSL_malloc(plain.len ? plain.len : 1);
    if (!plain.data) {
        fprintf(stderr, "Out of memory.\n");
        return false;
    }

    struct output plaintext = {.kind = STORE, .data = plain.data};
    struct bytes edited = {0};
    bool ok = authenticate(input, &plaintext, secrets, -1) &&
              still_current(source->path, source->fd, source->snapshot);
    if (ok && cmd == PASSWD) {
        OPENSSL_cleanse(secrets, sizeof *secrets);
        ok = get_passphrase(secrets, "New passphrase: ", "Confirm new passphrase: ") &&
             publish(source, source->path, cmd,
                     (struct input){.len = plain.len, .data = plain.data}, secrets);
    } else if (ok) {
        ok = edit(&plain, &edited) && !interrupted &&
             (matches(plain, edited) ||
              publish(source, source->path, cmd,
                      (struct input){.len = edited.len, .data = edited.data}, secrets));
    }
    release(edited);
    release(plain);
    return ok;
}

static bool run(enum command cmd, const char *path,
                const struct stat *snapshot, struct secrets *secrets)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        perror(path);
        return false;
    }
    struct source_file source = {.path = path, .fd = fd, .snapshot = snapshot};
    struct input input = {.len = (uint64_t)snapshot->st_size, .fd = fd};
    bool ok = false;
    if (!still_current(path, fd, snapshot)) {
        fprintf(stderr, "File changed during operation. Original left unchanged.\n");
    } else if (cmd == LOCK) {
        ok = publish(&source, path, LOCK, input, secrets);
    } else if (cmd == COPY) {
        size_t size = strlen(path) + sizeof ".tlk";
        char *dest = malloc(size);
        if (!dest) {
            perror("malloc");
        } else {
            snprintf(dest, size, "%s.tlk", path);
            ok = publish(&source, dest, COPY, input, secrets);
            if (ok)
                fprintf(stderr, "Created %s. The original plaintext remains on disk.\n", dest);
            free(dest);
        }
    } else if (cmd == EDIT || cmd == PASSWD) {
        ok = update_file(cmd, &source, input, secrets);
    } else {
        struct output discard = {.kind = DISCARD};
        FILE *capture = cmd == VERIFY ? NULL : tmpfile();
        if (cmd != VERIFY && !capture) {
            perror("Could not create ciphertext snapshot");
        } else {
            int capture_fd = capture ? fileno(capture) : -1;
            ok = authenticate(input, &discard, secrets, capture_fd);
            if (ok && !still_current(path, fd, snapshot)) {
                fprintf(stderr, "File changed during operation.\n");
                ok = false;
            }
            if (ok && capture) {
                input.fd = capture_fd;
                if (cmd == VIEW) {
                    struct output stdout_stream = {.kind = WRITE, .fd = STDOUT_FILENO};
                    ok = transform(input, &stdout_stream, secrets, false, -1);
                    if (!ok && !interrupted)
                        perror("stdout");
                } else {
                    ok = publish(&source, path, UNLOCK, input, secrets);
                }
            }
            if (capture)
                fclose(capture);
        }
    }
    close(fd);
    return ok;
}

struct target {
    char *path;
    struct stat snapshot;
    enum command action;
};

struct batch {
    struct target *files;
    size_t count, capacity;
};

static bool inspect(struct target *file, enum command cmd, bool resume)
{
    int fd = open(file->path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        perror(file->path);
        return false;
    }
    unsigned char prefix[sizeof magic];
    struct stat *st = &file->snapshot;
    bool ok = !fstat(fd, st) && S_ISREG(st->st_mode) && st->st_nlink == 1 &&
              st->st_size >= 0;
    size_t n = ok && (uintmax_t)st->st_size < sizeof prefix ? (size_t)st->st_size : sizeof prefix;
    ok = ok && read(fd, prefix, n) == (ssize_t)n;
    close(fd);
    if (!ok) {
        fprintf(stderr, "%s: expected a readable regular file with a single link.\n", file->path);
        return false;
    }

    enum file_state state = classify((struct bytes){prefix, n}, (uint64_t)st->st_size);
    if (state == TRUNCATED || state == UNSUPPORTED) {
        fprintf(stderr, "%s: %s.\n", file->path,
                state == TRUNCATED ? "truncated TLOCK file" : "unsupported TLOCK version");
        return false;
    }
    bool locked = state == LOCKED;
    if ((uintmax_t)st->st_size > max_payload + (locked ? OVERHEAD : 0)) {
        fprintf(stderr, "%s: file too large.\n", file->path);
        return false;
    }
    if (cmd == STATUS) {
        const char *result = locked ? "locked\n" : "unlocked\n";
        ok = write_all(STDOUT_FILENO, (const unsigned char *)result, strlen(result));
        if (!ok && !interrupted)
            perror("stdout");
        return ok;
    }
    file->action = cmd;
    if (resume && cmd == LOCK && locked)
        file->action = VERIFY;
    else if (resume && cmd == UNLOCK && !locked)
        file->action = SKIP;
    else if ((cmd == LOCK || cmd == COPY) && locked) {
        fprintf(stderr, "%s: already encrypted or starts with the reserved TLOCK signature.\n", file->path);
        return false;
    } else if (cmd != LOCK && cmd != COPY && !locked) {
        fprintf(stderr, "%s: invalid or unsupported tlk file.\n", file->path);
        return false;
    }
    return true;
}

static int compare_identity(const void *a, const void *b)
{
    const struct stat *left = &((const struct target *)a)->snapshot;
    const struct stat *right = &((const struct target *)b)->snapshot;
    if (left->st_dev != right->st_dev)
        return left->st_dev < right->st_dev ? -1 : 1;
    return (left->st_ino > right->st_ino) - (left->st_ino < right->st_ino);
}

static int compare_work_order(const void *a, const void *b)
{
    const struct target *left = a, *right = b;
    if ((left->action == VERIFY) != (right->action == VERIFY))
        return left->action == VERIFY ? -1 : 1;
    return strcmp(left->path, right->path);
}

static bool collect(struct batch *batch, char **paths, enum command cmd, bool recursive, bool resume)
{
    FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!tree) {
        perror("fts_open");
        return false;
    }
    bool ok = false;
    FTSENT *entry;
    while (!interrupted && (entry = fts_read(tree))) {
        if (recursive && (entry->fts_info == FTS_D || entry->fts_info == FTS_DP))
            continue;
        if (entry->fts_info != FTS_F) {
            if (entry->fts_info == FTS_ERR || entry->fts_info == FTS_NS || entry->fts_info == FTS_DNR)
                fprintf(stderr, "%s: %s\n", entry->fts_path, strerror(entry->fts_errno));
            else if (entry->fts_info == FTS_D)
                fprintf(stderr, "%s: use --recursive for directories.\n", entry->fts_path);
            else
                fprintf(stderr, "%s: expected a regular file.\n", entry->fts_path);
            goto done;
        }
        if (entry->fts_level && !strncmp(entry->fts_name, ".tlk.", 5) &&
            strlen(entry->fts_name) == 11) {
            fprintf(stderr, "%s: inspect and move possible temporary file before retrying.\n",
                    entry->fts_path);
            goto done;
        }
        if (batch->count == batch->capacity) {
            size_t capacity = batch->capacity ? batch->capacity * 2 : 16;
            if (capacity > SIZE_MAX / sizeof *batch->files)
                goto done;
            struct target *files = realloc(batch->files, capacity * sizeof *files);
            if (!files) {
                perror("realloc");
                goto done;
            }
            batch->files = files;
            batch->capacity = capacity;
        }
        struct target *file = &batch->files[batch->count++];
        file->path = strdup(entry->fts_path);
        if (!file->path || !inspect(file, cmd, resume))
            goto done;
    }
    if (interrupted)
        goto done;
    if (errno)
        perror("fts_read");
    else if (!batch->count)
        fprintf(stderr, "No files found.\n");
    else
        ok = true;
done:
    fts_close(tree);
    return ok;
}

static bool process(struct batch *batch, enum command cmd, bool bulk)
{
    qsort(batch->files, batch->count, sizeof *batch->files, compare_identity);
    size_t pending = 0;
    for (size_t i = 0; i < batch->count; i++) {
        struct target *file = &batch->files[i];
        if (i && !compare_identity(file, &batch->files[i-1])) {
            fprintf(stderr, "%s: file selected more than once.\n", file->path);
            return false;
        }
        pending += file->action == cmd;
    }
    if (bulk)
        fprintf(stderr, "%zu of %zu files pending.\n", pending, batch->count);
    if (!pending && cmd == UNLOCK)
        return true;

    struct secrets *secrets = mmap(NULL, sizeof *secrets, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANON, -1, 0);
    if (secrets == MAP_FAILED) {
        perror("Could not allocate passphrase and key memory");
        return false;
    }
    if (mlock(secrets, sizeof *secrets) < 0)
        perror("Warning: could not lock passphrase and key memory");
    const char *label = cmd == PASSWD ? "Current passphrase: " : "Passphrase: ";
    bool confirm = pending && (cmd == LOCK || cmd == COPY);
    bool ok = get_passphrase(secrets, label, confirm ? "Confirm passphrase: " : NULL);
    qsort(batch->files, batch->count, sizeof *batch->files, compare_work_order);
    for (size_t i = 0; ok && i < batch->count; i++) {
        struct target *file = &batch->files[i];
        if (file->action == SKIP)
            continue;
        ok = !interrupted && run(file->action, file->path, &file->snapshot, secrets);
        if (bulk && !ok)
            fprintf(stderr, "Stopped at %s. Fix the problem and retry with --resume.\n", file->path);
        else if (bulk && file->action == cmd)
            fprintf(stderr, "%s %s\n", cmd == LOCK ? "Locked" : "Unlocked", file->path);
    }
    OPENSSL_cleanse(secrets, sizeof *secrets);
    munmap(secrets, sizeof *secrets);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        usage(stdout, NULL);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        puts("tlk 1.0.0-rc.1");
        return 0;
    }
    const struct command_info *info = NULL;
    for (size_t i = 0; argc > 1 && i < sizeof commands / sizeof *commands; i++)
        if (!strcmp(argv[1], commands[i].name))
            info = &commands[i];
    if (!info) {
        if (argc < 2)
            fputs("Missing command.\n", stderr);
        else if (!strcmp(argv[1], "--version") || !strcmp(argv[1], "--help"))
            fprintf(stderr, "%s takes no arguments.\n", argv[1]);
        else
            fprintf(stderr, "Unknown command '%s'.\n", argv[1]);
        usage(stderr, NULL);
        return 2;
    }
    if (argc == 3 && !strcmp(argv[2], "--help")) {
        usage(stdout, info);
        return 0;
    }
    enum command cmd = info->cmd;
    int first = 2;
    bool resume = false, recursive = false;
    for (; first < argc && argv[first][0] == '-'; first++) {
        if (!strcmp(argv[first], "--")) {
            first++;
            break;
        }
        if (!strcmp(argv[first], "--recursive") && !recursive)
            recursive = true;
        else if (!strcmp(argv[first], "--resume") && !resume)
            resume = true;
        else if (!strcmp(argv[first], "--keep-original") && cmd == LOCK)
            cmd = COPY;
        else {
            fprintf(stderr, "Unknown or repeated option '%s'. Use -- before a filename.\n", argv[first]);
            goto invalid;
        }
    }
    bool bulk = recursive || resume || argc - first > 1;
    if (first >= argc || (bulk && cmd != LOCK && cmd != UNLOCK))
        goto invalid;
    for (int i = first; i < argc; i++) {
        if (!argv[i][0])
            goto invalid;
        size_t len = strlen(argv[i]);
        if (len > 1 && argv[i][len-1] == '/') {
            while (len > 1 && argv[i][len-1] == '/')
                argv[i][--len] = 0;
            struct stat st;
            if (lstat(argv[i], &st) || !S_ISDIR(st.st_mode)) {
                fprintf(stderr, "%s: expected a directory.\n", argv[i]);
                return 1;
            }
        }
    }

    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP, SIGPIPE, SIGXFSZ};
    struct sigaction action = {.sa_handler = interrupt};
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++)
        if (sigaction(signals[i], &action, NULL))
            return 1;

    struct batch batch = {0};
    bool ok = collect(&batch, argv + first, cmd, recursive, resume) &&
              (cmd == STATUS || process(&batch, cmd, bulk));
    for (size_t i = 0; i < batch.count; i++)
        free(batch.files[i].path);
    free(batch.files);
    if (interrupted)
        fprintf(stderr, "Interrupted.\n");
    return ok && !interrupted ? 0 : 1;
invalid:
    usage(stderr, info);
    return 2;
}
