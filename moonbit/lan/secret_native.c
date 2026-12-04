#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/mman.h>
#include <sys/stat.h>
#endif

/* A Linux anonymous file disappears automatically when this process dies. */
int32_t oqs_secret_open(const uint8_t *bytes, int32_t length) {
#ifdef __linux__
  if (length <= 0 || length > 4096) return -1;
  int fd = memfd_create("openquickshare-secret", MFD_CLOEXEC);
  if (fd < 0) return -1;
  if (fchmod(fd, 0600) != 0) { close(fd); return -1; }
  int32_t offset = 0;
  while (offset < length) {
    ssize_t n = write(fd, bytes + offset, (size_t)(length - offset));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) { close(fd); return -1; }
    offset += (int32_t)n;
  }
  if (lseek(fd, 0, SEEK_SET) < 0) { close(fd); return -1; }
  return fd;
#else
  (void)bytes; (void)length;
  return -1;
#endif
}
int32_t oqs_secret_pid(void) { return (int32_t)getpid(); }
void oqs_secret_close(int32_t fd) { if (fd >= 0) close(fd); }
