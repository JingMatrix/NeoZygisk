#include "files.hpp"

#include <sys/sysmacros.h>
#include <unistd.h>

#include <cstdlib>

#include "logging.hpp"

using namespace std::string_view_literals;

void file_readline(bool trim, FILE *fp, const std::function<bool(std::string_view)> &fn) {
    size_t len = 1024;
    char *buf = (char *) malloc(len);
    char *start;
    ssize_t read;
    while ((read = getline(&buf, &len, fp)) >= 0) {
        start = buf;
        if (trim) {
            while (read && "\n\r "sv.find(buf[read - 1]) != std::string::npos) --read;
            buf[read] = '\0';
            while (*start == ' ') ++start;
        }
        if (!fn(start)) break;
    }
    free(buf);
}

void file_readline(bool trim, const char *file, const std::function<bool(std::string_view)> &fn) {
    if (auto fp = open_file(file, "re")) file_readline(trim, fp.get(), fn);
}
void file_readline(const char *file, const std::function<bool(std::string_view)> &fn) {
    file_readline(false, file, fn);
}

bool copy_fd(int in, int out) {
    char buf[16384];
    ssize_t nread;
    while ((nread = TEMP_FAILURE_RETRY(read(in, buf, sizeof(buf)))) > 0) {
        for (ssize_t off = 0; off < nread;) {
            auto nwrite = TEMP_FAILURE_RETRY(write(out, buf + off, nread - off));
            if (nwrite < 0) {
                PLOGE("write fd %d", out);
                return false;
            }
            if (nwrite == 0) {
                LOGE("write fd %d returned 0", out);
                return false;
            }
            off += nwrite;
        }
    }
    if (nread < 0) {
        PLOGE("read fd %d", in);
        return false;
    }
    return true;
}

sDIR make_dir(DIR *dp) {
    return sDIR(dp, [](DIR *dp) { return dp ? closedir(dp) : 1; });
}

sFILE make_file(FILE *fp) {
    return sFILE(fp, [](FILE *fp) { return fp ? fclose(fp) : 1; });
}
