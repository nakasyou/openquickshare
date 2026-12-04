#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

/* Only the local system bus is used. Higher-level D-Bus logic is in MoonBit. */
int oqs_system_bus_connect(void) {
  struct sockaddr_un addr;
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, "/run/dbus/system_bus_socket", sizeof("/run/dbus/system_bus_socket"));
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    int error = errno;
    close(fd);
    return -error;
  }
  return fd;
}
int oqs_system_uid(void) { return (int)getuid(); }

#include <stdlib.h>
/* The desktop session bus usually uses a filesystem Unix socket. */
int oqs_session_bus_connect(void) {
  const char *address = getenv("DBUS_SESSION_BUS_ADDRESS");
  const char *prefix = "unix:path=";
  struct sockaddr_un addr;
  if (!address || strncmp(address, prefix, strlen(prefix)) != 0) return -EINVAL;
  const char *path = address + strlen(prefix);
  size_t length = strcspn(path, ",;");
  if (length == 0 || length >= sizeof(addr.sun_path)) return -EINVAL;
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, path, length);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    int error = errno;
    close(fd);
    return -error;
  }
  return fd;
}
