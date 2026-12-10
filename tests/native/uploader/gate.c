#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int fail_tiocsexcl;
static int last_exclusive_fd = -1;
static int harness_ioctl(int fd, unsigned long request, ...);

#define main uploader_program_main
#define ioctl harness_ioctl
#include "main_posix.c"
#undef ioctl
#undef main

static int harness_ioctl(int fd, unsigned long request, ...)
{
    if (request == TIOCEXCL)
    {
        last_exclusive_fd = fd;
        if (fail_tiocsexcl)
        {
            errno = EIO;
            return -1;
        }
    }
    return ioctl(fd, request);
}

static void fail(const char *message)
{
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", message, errno, strerror(errno));
    exit(1);
}

static void check(int condition, const char *message)
{
    if (!condition)
        fail(message);
}

static void make_pty(char *path, size_t path_size, int *master)
{
    int slave;
    *master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    check(*master >= 0, "posix_openpt");
    check(grantpt(*master) == 0, "grantpt");
    check(unlockpt(*master) == 0, "unlockpt");
    check(ptsname_r(*master, path, path_size) == 0, "ptsname_r");
    slave = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    check(slave >= 0, "open PTY slave for setup");
    check(close(slave) == 0, "close PTY setup slave");
}

static void read_gate_line(int output_fd, char *line, size_t capacity)
{
    for (;;)
    {
        size_t used = 0;
        while (used + 1 < capacity)
        {
            char byte;
            ssize_t count = read(output_fd, &byte, 1);
            check(count == 1, "read uploader gate report");
            line[used++] = byte;
            if (byte == '\n')
            {
                line[used] = '\0';
                if (strncmp(line, "UPLOAD_GATE_DEVICE:", 19) == 0)
                    return;
                used = 0;
                break;
            }
        }
        check(used + 1 < capacity, "gate report line exceeded buffer");
    }
}

static void assert_no_serial_event(int master)
{
    char byte;
    struct pollfd ready = {.fd = master, .events = POLLIN};
    int result = poll(&ready, 1, 100);
    check(result >= 0, "poll PTY master");
    if (result > 0 && (ready.revents & POLLIN))
    {
        ssize_t count = read(master, &byte, 1);
        check(count <= 0, "unauthorized gate produced a serial event");
    }
}

static void run_gate_case(int input_kind)
{
    int input[2], output[2];
    char path[128];
    int master;
    int occupied;
    pid_t child;
    char report[128];
    struct stat target;
    unsigned reported_major, reported_minor;
    int status;

    make_pty(path, sizeof(path), &master);
    occupied = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    check(occupied >= 0, "hold an existing PTY slave descriptor");
    check(pipe(input) == 0, "create authorization pipe");
    check(pipe(output) == 0, "create capture pipe");
    child = fork();
    check(child >= 0, "fork uploader gate child");
    if (child == 0)
    {
        close(input[1]);
        close(output[0]);
        check(dup2(input[0], STDIN_FILENO) >= 0, "redirect child stdin");
        check(dup2(output[1], STDOUT_FILENO) >= 0, "capture child stdout");
        close(input[0]);
        close(output[1]);
        if (PL_Connect(path, PL_BAUDRATE_38400) != GCF_SUCCESS)
            _exit(20);
        /* PL_Connect returns only after the opened-tty gate accepts Y. */
        if (write(platform.fd, "P", 1) != 1)
            _exit(22);
        _exit(0);
    }

    close(input[0]);
    close(output[1]);
    read_gate_line(output[0], report, sizeof(report));
    check(sscanf(report, "UPLOAD_GATE_DEVICE:%u:%u", &reported_major, &reported_minor) == 2,
          "gate report has major/minor format");
    check(stat(path, &target) == 0 && S_ISCHR(target.st_mode), "stat synthetic tty character device");
    check(reported_major == major(target.st_rdev) && reported_minor == minor(target.st_rdev),
          "reported tty major/minor matches opened PTY");

    if (input_kind == 0)
    {
        struct pollfd child_output = {.fd = output[0], .events = POLLIN};
        check(waitpid(child, &status, WNOHANG) == 0, "no-ack child remains blocked");
        check(poll(&child_output, 1, 100) == 0, "no-ack child emits no second gate result");
        errno = 0;
        int second_open = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
        check(second_open < 0 && errno == EBUSY, "TIOCEXCL rejects a new tty open");
        assert_no_serial_event(master);
        check(write(input[1], "Y", 1) == 1, "send exact authorization byte");
    }
    else if (input_kind == 1)
    {
        check(write(input[1], "N", 1) == 1, "send incorrect authorization byte");
    }

    close(input[1]);
    check(waitpid(child, &status, 0) == child && WIFEXITED(status), "wait for gate child");
    if (input_kind == 0)
    {
        char event;
        check(WEXITSTATUS(status) == 0, "Y authorization permits the first write");
        check(read(master, &event, 1) == 1 && event == 'P', "authorized child emits first-write marker");
    }
    else
    {
        check(WEXITSTATUS(status) == 20, "wrong byte or EOF rejects authorization in PL_Connect");
        assert_no_serial_event(master);
    }
    close(output[0]);
    check(close(occupied) == 0, "close pre-existing PTY slave descriptor");
    /* TIOCEXCL persists on the PTY while its master stays open, so each
       independent authorization case gets a fresh pair and releases it here. */
    check(close(master) == 0, "close scenario PTY master");
}

int main(void)
{
    char path[128];
    int master;

    make_pty(path, sizeof(path), &master);
    fail_tiocsexcl = 1;
    check(PL_Connect(path, PL_BAUDRATE_38400) == GCF_FAILED,
          "PL_Connect reports TIOCEXCL failure");
    check(platform.fd == 0, "PL_Connect resets platform fd after TIOCEXCL failure");
    errno = 0;
    check(last_exclusive_fd >= 0 && fcntl(last_exclusive_fd, F_GETFD) < 0 && errno == EBADF,
          "PL_Connect closes fd after TIOCEXCL failure");
    fail_tiocsexcl = 0;
    check(close(master) == 0, "close TIOCEXCL failure PTY master");

    run_gate_case(0);
    run_gate_case(1);
    run_gate_case(2);
    puts("PASS native patched uploader gate, PTY identity, authorization, and exclusivity");
    return 0;
}
