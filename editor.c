#define _DARWIN_C_SOURCE
#define _XOPEN_SOURCE 700
#define _FILE_OFFSET_BITS 64
#include "tlock.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static bool clear_directory(int fd)
{
    DIR *dir = fdopendir(fd);
    if (!dir) {
        close(fd);
        return false;
    }

    bool ok = true;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno)
                ok = false;
            break;
        }

        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, ".."))
            continue;
        if (unlinkat(fd, name, 0) == 0)
            continue;

        int child = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0 || !clear_directory(child) || unlinkat(fd, name, AT_REMOVEDIR) < 0)
            ok = false;
    }
    return closedir(dir) == 0 && ok;
}

static bool run_editor(char *editor, char *path)
{
    char *custom[] = {editor, path, NULL};
    char *fallback[] = {"/usr/bin/vi", "-u", "NONE", "-i", "NONE", "-n", "--cmd",
                        "set nomodeline nobackup nowritebackup shortmess+=F", path, NULL};
    char **args = editor && *editor ? custom : fallback;

    int tty = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    struct termios saved;
    bool have_termios = tty >= 0 && tcgetattr(tty, &saved) == 0;

    bool ok = false;
    if (!interrupted) {
        pid_t child;
        int error = posix_spawn(&child, args[0], NULL, NULL, args, environ);
        if (error) {
            fprintf(stderr, "tlock: cannot launch editor %s: %s\n", args[0], strerror(error));
        } else {
            int status;
            for (;;) {
                int options = WNOHANG;
                if (interrupted) {
                    kill(child, SIGKILL);
                    options = 0;
                }
                pid_t done = waitpid(child, &status, options);
                if (done == child) {
                    ok = !interrupted && WIFEXITED(status) && WEXITSTATUS(status) == 0;
                    if (!ok && !interrupted)
                        fputs("tlock: editor exited unsuccessfully\n", stderr);
                    break;
                }
                if (done < 0 && errno != EINTR) {
                    perror("tlock: waiting for editor");
                    break;
                }
                if (done == 0) {
                    const struct timespec delay = {.tv_nsec = 20000000};
                    nanosleep(&delay, NULL);
                }
            }
        }
    }

    if (!ok && have_termios)
        tcsetattr(tty, TCSANOW, &saved);
    if (tty >= 0)
        close(tty);
    return ok;
}

bool edit(const struct bytes *plain, struct bytes *edited)
{
    const char *variable = "EDITOR";
    char *editor = getenv(variable);
    if (!editor || !*editor) {
        variable = "VISUAL";
        editor = getenv(variable);
    }
    if (editor && *editor && editor[0] != '/') {
        fprintf(stderr, "tlock: %s must be an absolute path to an editor executable\n", variable);
        return false;
    }

    const char *base = getenv("TMPDIR");
    if (!base || base[0] != '/')
        base = "/tmp";
    static const char suffix[] = "/tlock-edit.XXXXXX";
    static const char name[] = "file";
    size_t base_len = strlen(base);
    if (base[base_len - 1] == '/')
        --base_len;
    size_t len = base_len + sizeof suffix - 1;
    char *path = malloc(len + sizeof name + 1);
    if (!path) {
        perror("tlock: allocating editor path");
        return false;
    }
    memcpy(path, base, base_len);
    memcpy(path + base_len, suffix, sizeof suffix);

    mode_t mask = umask(077);
    char *directory = mkdtemp(path);
    umask(mask);
    if (!directory) {
        perror("tlock: creating editor directory");
        free(path);
        return false;
    }

    bool ok = false;
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) {
        perror("tlock: opening editor directory");
    } else {
        int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            perror("tlock: creating editor file");
        } else {
            bool written = fchmod(fd, 0600) == 0 && write_all(fd, plain->data, plain->len);
            if (!written)
                perror("tlock: writing editor file");
            if (close(fd) < 0) {
                perror("tlock: closing editor file");
                written = false;
            }
            path[len] = '/';
            memcpy(path + len + 1, name, sizeof name);
            ok = written && run_editor(editor, path) && !interrupted &&
                 load_at(dir, name, edited, NULL);
            path[len] = '\0';
        }
        if (unlinkat(dir, name, 0) < 0 && errno != ENOENT) {
            perror("tlock: removing temporary plaintext");
            ok = false;
        }
        int entries = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        close(dir);
        if (entries < 0 || !clear_directory(entries)) {
            fprintf(stderr, "tlock: cannot clean editor directory %s\n", path);
            ok = false;
        }
    }
    if (rmdir(path) < 0) {
        perror(path);
        ok = false;
    }
    free(path);
    return ok && !interrupted;
}
