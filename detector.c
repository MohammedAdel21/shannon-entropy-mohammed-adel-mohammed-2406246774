#define _POSIX_C_SOURCE 200809L

#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <stdint.h>
#include <errno.h>

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}


int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd == -1)
        return -1;

    struct stat st;

    if (fstat(fd, &st) == -1)
    {
        close(fd);
        return -1;
    }

    if (!S_ISREG(st.st_mode))
    {
        close(fd);
        return -1;
    }

    size_t max_size = 1024 * 1024;

    uint8_t *buf = malloc(max_size);

    if (buf == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < max_size)
    {
        ssize_t n = read(fd, buf + total, max_size - total);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;

            free(buf);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0)
    {
        free(buf);
        return 0;
    }

    double entropy = shannon_entropy(buf, total);

    free(buf);

    return entropy >= threshold ? 1 : 0;
}


size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);

    struct dirent *entry;

    while ((entry = readdir(dp)) != NULL && count < max)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(entry->d_name);

        int needs_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

        if (dir_len > SIZE_MAX - name_len - 2)
            continue;

        size_t path_len = dir_len + name_len + needs_slash;

        char *full_path = malloc(path_len + 1);

        if (full_path == NULL)
            continue;

        memcpy(full_path, dir, dir_len);

        if (needs_slash)
            full_path[dir_len] = '/';

        memcpy(full_path + dir_len + needs_slash,
               entry->d_name, name_len + 1);

        struct stat st;

        if (lstat(full_path, &st) == 0 && S_ISREG(st.st_mode))
        {
            int result = looks_encrypted(full_path, threshold);

            if (result == 1)
            {
                flagged[count] = full_path;
                count++;
                continue;
            }
        }

        free(full_path);
    }

    closedir(dp);

    return count;
}