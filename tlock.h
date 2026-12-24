#ifndef TLOCK_H
#define TLOCK_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>

struct bytes {
    unsigned char *data;
    size_t len;
};

extern volatile sig_atomic_t interrupted;

bool load_at(int dir, const char *path, struct bytes *file, struct stat *snapshot);
bool write_all(int fd, const unsigned char *data, size_t len);
bool edit(const struct bytes *plain, struct bytes *edited);

#endif
