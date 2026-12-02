#include "fdchild.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <unistd.h>

/* Same key as XorCipher.ets, so files stay compatible with the README decrypt snippet. */
static const char XOR_KEY[] = "OhosScanToEnc-2026";

static int WriteAll(int fd, const void* data, size_t len)
{
    const char* p = static_cast<const char*>(data);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += static_cast<size_t>(n);
    }
    return 0;
}

/* Receives file descriptors attached by the parent through SCM_RIGHTS. */
static int RecvFds(int controlFd, int* fds, int max, int* recvErrno)
{
    char data = 0;
    char control[CMSG_SPACE(sizeof(int) * 2)];
    struct iovec iov;
    iov.iov_base = &data;
    iov.iov_len = 1;

    struct msghdr msg;
    (void)memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    ssize_t n = recvmsg(controlFd, &msg, 0);
    if (n < 0) {
        *recvErrno = errno;
        return -1;
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) {
        *recvErrno = EMSGSIZE;
        return -1;
    }

    int count = 0;
    for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        int nfds = static_cast<int>((cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        int* received = reinterpret_cast<int*>(CMSG_DATA(cmsg));
        for (int i = 0; i < nfds; i++) {
            if (count < max) {
                fds[count++] = received[i];
            } else {
                close(received[i]);
            }
        }
    }
    return count;
}

/* Closes the fds inherited through fork; returns 1 if both are no longer valid. */
static int CloseInherited(int inheritedReadFd, int inheritedWriteFd)
{
    int closed = 1;
    if (inheritedReadFd >= 0) {
        if (close(inheritedReadFd) != 0 && errno != EBADF) {
            closed = 0;
        }
    }
    if (inheritedWriteFd >= 0 && inheritedWriteFd != inheritedReadFd) {
        if (close(inheritedWriteFd) != 0 && errno != EBADF) {
            closed = 0;
        }
    }
    if (inheritedReadFd >= 0 && fcntl(inheritedReadFd, F_GETFD) != -1) {
        closed = 0;
    }
    if (inheritedWriteFd >= 0 && inheritedWriteFd != inheritedReadFd &&
        fcntl(inheritedWriteFd, F_GETFD) != -1) {
        closed = 0;
    }
    return closed;
}

/*
 * Runs inside the forked child, loaded through dlopen("libfdchild.so").
 * The parent sends the file fds over a socketpair with SCM_RIGHTS. The child
 * receives them, closes the copies inherited via fork, and only then does I/O,
 * so the read/write below can only use the IPC-received descriptors.
 */
extern "C" int ChildMain(int controlFd, int64_t size, const char* path, int resultFd,
    int inheritedReadFd, int inheritedWriteFd)
{
    FdChildResult result;
    (void)memset(&result, 0, sizeof(result));
    result.stage = 3;

    int received[2] = {-1, -1};
    int recvErrno = 0;
    int count = RecvFds(controlFd, received, 2, &recvErrno);
    result.recvCount = count;
    result.recvErrno = recvErrno;
    if (count >= 2) {
        result.recvReadFd = received[0];
        result.recvWriteFd = received[1];
    }

    /* Drop the fork-inherited copies; the received fds must be used for I/O. */
    result.inheritedClosed = CloseInherited(inheritedReadFd, inheritedWriteFd);

    errno = 0;
    int pathFd = open(path, O_RDONLY);
    result.pathOpenErrno = (pathFd >= 0) ? 0 : errno;
    if (pathFd >= 0) {
        close(pathFd);
    }

    if (count < 2) {
        result.stage = 4;
        if (WriteAll(resultFd, &result, sizeof(result)) != 0) {
            _exit(4);
        }
        return 1;
    }

    result.stage = 4;
    int readFd = result.recvReadFd;
    int writeFd = result.recvWriteFd;

    struct stat st;
    if (fstat(readFd, &st) == 0) {
        result.fstatSize = static_cast<int64_t>(st.st_size);
    }

    static uint8_t buffer[256 * 1024];
    const int64_t keyLen = static_cast<int64_t>(sizeof(XOR_KEY) - 1);
    int64_t offset = 0;
    while (offset < size) {
        int64_t remaining = size - offset;
        size_t want = (remaining > static_cast<int64_t>(sizeof(buffer))) ?
            sizeof(buffer) : static_cast<size_t>(remaining);
        ssize_t readLen = pread(readFd, buffer, want, offset);
        if (readLen <= 0) {
            break;
        }
        if (offset == 0) {
            result.previewLen = (readLen > FDCHILD_MAX_PREVIEW) ?
                FDCHILD_MAX_PREVIEW : static_cast<int32_t>(readLen);
            for (int32_t i = 0; i < result.previewLen; i++) {
                result.before[i] = buffer[i];
            }
        }
        for (ssize_t i = 0; i < readLen; i++) {
            buffer[i] = static_cast<uint8_t>(buffer[i] ^
                static_cast<uint8_t>(XOR_KEY[(offset + i) % keyLen]));
        }
        if (offset == 0) {
            for (int32_t i = 0; i < result.previewLen; i++) {
                result.after[i] = buffer[i];
            }
        }
        ssize_t written = 0;
        while (written < readLen) {
            ssize_t n = pwrite(writeFd, buffer + written, static_cast<size_t>(readLen - written),
                offset + written);
            if (n <= 0) {
                break;
            }
            written += n;
        }
        result.readBytes += static_cast<int32_t>(readLen);
        result.writeBytes += static_cast<int32_t>(written);
        if (written != readLen) {
            break;
        }
        offset += readLen;
    }
    fsync(writeFd);

    result.stage = 5;
    if (WriteAll(resultFd, &result, sizeof(result)) != 0) {
        _exit(4);
    }
    close(readFd);
    close(writeFd);
    return 0;
}
