#include <moonbit.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <pty.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <termios.h>

extern char **environ;
enum { SLOT_COUNT = 8 };
struct process_slot {
  pid_t pid;
  int fd;
  int status;
  int finished;
  int eof;
};

static struct process_slot slots[SLOT_COUNT];

static struct process_slot *active_slot(int32_t handle) {
  if (handle < 0 || handle >= SLOT_COUNT || slots[handle].pid == 0) return NULL;
  return &slots[handle];
}

static int spawn_command(pid_t *pid, char **argv, int master, int slave) {
  posix_spawn_file_actions_t actions;
  int status = posix_spawn_file_actions_init(&actions);
  if (status) return status;

  status = posix_spawn_file_actions_addclose(&actions, master);
  for (int fd = STDIN_FILENO; fd <= STDERR_FILENO && !status; fd++) {
    status = posix_spawn_file_actions_adddup2(&actions, slave, fd);
  }
  posix_spawnattr_t attr;
  if (!status) {
    status = posix_spawnattr_init(&attr);
    if (!status) {
      status = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
      if (!status) status = posix_spawnattr_setpgroup(&attr, 0);
      if (!status) status = posix_spawn(pid, argv[0], &actions, &attr, argv, environ);
      posix_spawnattr_destroy(&attr);
    }
  }
  posix_spawn_file_actions_destroy(&actions);
  return status;
}

int32_t oqs_start(const uint8_t *data, int32_t len) {
  if (len < 2 || len > 1048576 || data[len - 1] != 0) return -1;
  int32_t handle = 0;
  while (handle < SLOT_COUNT && slots[handle].pid != 0) handle++;
  if (handle == SLOT_COUNT) return -1;

  char *copy = malloc((size_t)len);
  if (!copy) return -1;
  memcpy(copy, data, (size_t)len);
  char *argv[260]; int argc = 0;
  for (int i = 0; i < len;) {
    if (argc >= 258) { free(copy); return -1; }
    argv[argc++] = copy + i;
    while (i < len && copy[i] != 0) i++;
    i++;
  }
  argv[argc] = NULL;
  if (argc < 1 || argv[0][0] == 0) { free(copy); return -1; }
  int master, slave;
  if (openpty(&master, &slave, NULL, NULL, NULL)) { free(copy); return -1; }
  struct termios terminal;
  if (fcntl(master, F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(slave, F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(master, F_SETFL, O_NONBLOCK) < 0 ||
      tcgetattr(slave, &terminal) < 0) {
    close(master);
    close(slave);
    free(copy);
    return -1;
  }
  terminal.c_lflag &= ~(ECHO | ECHONL);
  if (tcsetattr(slave, TCSANOW, &terminal) < 0) {
    close(master);
    close(slave);
    free(copy);
    return -1;
  }
  pid_t pid;
  int status = spawn_command(&pid, argv, master, slave);
  close(slave);
  free(copy);
  if (status) {
    close(master);
    return -1;
  }
  slots[handle] = (struct process_slot){ .pid = pid, .fd = master };
  return handle;
}

moonbit_bytes_t oqs_read(int32_t handle) {
  struct process_slot *slot = active_slot(handle);
  uint8_t buffer[8192];
  ssize_t n = slot ? read(slot->fd, buffer, sizeof buffer) : 0;
  if (slot && (n == 0 || (n < 0 && errno == EIO))) slot->eof = 1;
  if (n < 0) n = 0;
  moonbit_bytes_t result = moonbit_make_bytes((int32_t)n, 0);
  if (n > 0) memcpy(result, buffer, (size_t)n);
  return result;
}

int32_t oqs_poll(int32_t handle) {
  struct process_slot *slot = active_slot(handle);
  if (!slot) return -1;
  if (!slot->finished) {
    int status;
    pid_t result = waitpid(slot->pid, &status, WNOHANG);
    if (result == slot->pid) {
      slot->finished = 1;
      slot->status = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
    } else if (result < 0 && errno == ECHILD) {
      slot->finished = 1;
      slot->status = 128;
    }
  }
  return slot->finished && slot->eof ? slot->status + 1 : 0;
}

void oqs_finish(int32_t handle) {
  struct process_slot *slot = active_slot(handle);
  if (!slot || !slot->finished || !slot->eof) return;
  close(slot->fd);
  *slot = (struct process_slot){0};
}

int32_t oqs_input(int32_t handle, const uint8_t *bytes, int32_t len) {
  struct process_slot *slot = active_slot(handle);
  if (!slot || slot->finished || len <= 0) return -1;
  ssize_t n = write(slot->fd, bytes, (size_t)len);
  return n == len ? 0 : -1;
}

/* Leave the CLI's cleanup subprocesses alive while it handles SIGTERM. */
void oqs_stop(int32_t handle) {
  struct process_slot *slot = active_slot(handle);
  if (slot && !slot->finished) kill(slot->pid, SIGTERM);
}

__attribute__((destructor)) static void oqs_cleanup(void) {
  for (int32_t handle = 0; handle < SLOT_COUNT; handle++) {
    struct process_slot *slot = active_slot(handle);
    if (!slot) continue;
    oqs_stop(handle);
    close(slot->fd);
  }
}

void oqs_log_stdout(const uint8_t *data, int32_t len) {
  if (len > 0) fwrite(data, 1, (size_t)len, stdout);
  fputc('\n', stdout);
  fflush(stdout);
}
