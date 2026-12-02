#include <napi/native_api.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <hilog/log.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fdchild.h"

#define LOG_DOMAIN 0xF001
#define LOG_TAG "fdchild"
#define CHILD_TIMEOUT_MS 30000

static char g_childLibPath[PATH_MAX] = {0};
static FdChildMainFn g_childMain = nullptr;

static void EnsureChildLib(void)
{
    if (g_childLibPath[0] != '\0') {
        return;
    }

    Dl_info info;
    if (dladdr(reinterpret_cast<void*>(&EnsureChildLib), &info) != 0 && info.dli_fname != nullptr) {
        (void)strncpy(g_childLibPath, info.dli_fname, sizeof(g_childLibPath) - 1);
        char* slash = strrchr(g_childLibPath, '/');
        if (slash != nullptr) {
            (void)strncpy(slash + 1, "libfdchild.so",
                sizeof(g_childLibPath) - static_cast<size_t>(slash + 1 - g_childLibPath) - 1);
        }
    }
    if (g_childLibPath[0] == '\0') {
        (void)strncpy(g_childLibPath, "libfdchild.so", sizeof(g_childLibPath) - 1);
    }

    void* handle = dlopen(g_childLibPath, RTLD_NOW | RTLD_GLOBAL);
    if (handle == nullptr) {
        OH_LOG_ERROR(LOG_APP, "fdchild preload %{public}s failed: %{public}s", g_childLibPath, dlerror());
        return;
    }
    g_childMain = reinterpret_cast<FdChildMainFn>(dlsym(handle, "ChildMain"));
    OH_LOG_INFO(LOG_APP, "fdchild preloaded %{public}s, ChildMain=%{public}s",
        g_childLibPath, g_childMain != nullptr ? "yes" : "no");
}

static void WriteResultOrExit(int fd, FdChildResult& result, int code)
{
    (void)write(fd, &result, sizeof(result));
    close(fd);
    _exit(code);
}

/* Sends the read/write fds to the child over the socketpair using SCM_RIGHTS. */
static int SendFds(int sockFd, int readFd, int writeFd)
{
    char data = 'F';
    struct iovec iov;
    iov.iov_base = &data;
    iov.iov_len = 1;

    char control[CMSG_SPACE(sizeof(int) * 2)];
    struct msghdr msg;
    (void)memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * 2);
    int* fds = reinterpret_cast<int*>(CMSG_DATA(cmsg));
    fds[0] = readFd;
    fds[1] = writeFd;

    ssize_t n = sendmsg(sockFd, &msg, 0);
    return n < 0 ? -1 : static_cast<int>(n);
}

static napi_value RunFdChildEncrypt(napi_env env, napi_callback_info info)
{
    size_t argc = 4;
    napi_value argv[4] = {nullptr};
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);

    int32_t readFd = -1;
    int32_t writeFd = -1;
    int64_t size = 0;
    char path[PATH_MAX] = {0};
    if (argc < 4 ||
        napi_get_value_int32(env, argv[0], &readFd) != napi_ok ||
        napi_get_value_int32(env, argv[1], &writeFd) != napi_ok ||
        napi_get_value_int64(env, argv[2], &size) != napi_ok ||
        napi_get_value_string_utf8(env, argv[3], path, sizeof(path), nullptr) != napi_ok) {
        napi_value msg = nullptr;
        napi_create_string_utf8(env, "invalid arguments", NAPI_AUTO_LENGTH, &msg);
        return msg;
    }

    EnsureChildLib();
    char out[1024] = {0};
    if (readFd < 0 || writeFd < 0) {
        (void)snprintf(out, sizeof(out), "invalid fds read=%d write=%d", readFd, writeFd);
        napi_value msg = nullptr;
        napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &msg);
        return msg;
    }

    int pipeFds[2] = {-1, -1};
    if (pipe(pipeFds) != 0) {
        (void)snprintf(out, sizeof(out), "pipe failed errno=%d", errno);
        napi_value msg = nullptr;
        napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &msg);
        return msg;
    }

    int sockFds[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockFds) != 0) {
        close(pipeFds[0]);
        close(pipeFds[1]);
        (void)snprintf(out, sizeof(out), "socketpair failed errno=%d", errno);
        napi_value msg = nullptr;
        napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &msg);
        return msg;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipeFds[0]);
        close(pipeFds[1]);
        close(sockFds[0]);
        close(sockFds[1]);
        (void)snprintf(out, sizeof(out), "fork failed errno=%d", errno);
        napi_value msg = nullptr;
        napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &msg);
        return msg;
    }

    if (pid == 0) {
        close(pipeFds[0]);
        close(sockFds[0]);
        FdChildResult result;
        (void)memset(&result, 0, sizeof(result));
        result.stage = 1;
        void* handle = dlopen(g_childLibPath, RTLD_NOW | RTLD_LOCAL);
        if (handle == nullptr) {
            result.dlopenErrno = errno;
            WriteResultOrExit(pipeFds[1], result, 1);
        }
        FdChildMainFn childMain = reinterpret_cast<FdChildMainFn>(dlsym(handle, "ChildMain"));
        if (childMain == nullptr) {
            result.stage = 2;
            result.dlopenErrno = errno;
            WriteResultOrExit(pipeFds[1], result, 2);
        }
        int ret = childMain(sockFds[1], size, path, pipeFds[1], readFd, writeFd);
        close(sockFds[1]);
        close(pipeFds[1]);
        _exit(ret);
    }

    close(pipeFds[1]);
    close(sockFds[1]);
    int sendRet = SendFds(sockFds[0], readFd, writeFd);
    int sendErrno = (sendRet < 0) ? errno : 0;
    if (sendRet < 0) {
        /* Let the child's recvmsg see EOF instead of waiting forever. */
        close(sockFds[0]);
        sockFds[0] = -1;
    }
    FdChildResult result;
    (void)memset(&result, 0, sizeof(result));
    struct pollfd pfd = {pipeFds[0], POLLIN, 0};
    int pollRet = poll(&pfd, 1, CHILD_TIMEOUT_MS);
    ssize_t got = 0;
    if (pollRet > 0) {
        char* dst = reinterpret_cast<char*>(&result);
        while (got < static_cast<ssize_t>(sizeof(result))) {
            ssize_t n = read(pipeFds[0], dst + got, sizeof(result) - static_cast<size_t>(got));
            if (n > 0) {
                got += n;
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }
    if (pollRet == 0) {
        kill(pid, SIGKILL);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    close(pipeFds[0]);
    if (sockFds[0] >= 0) {
        close(sockFds[0]);
    }

    int exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    int signalCode = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
    (void)snprintf(out, sizeof(out),
        "stage=%d dlopenErrno=%d pathOpenErrno=%d inheritedClosed=%d recvCount=%d "
        "recvReadFd=%d recvWriteFd=%d recvErrno=%d sendErrno=%d "
        "read=%d write=%d fstatSize=%lld "
        "before=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
        "after=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
        "resultBytes=%ld exit=%d signal=%d timeout=%d",
        result.stage, result.dlopenErrno, result.pathOpenErrno, result.inheritedClosed,
        result.recvCount, result.recvReadFd, result.recvWriteFd, result.recvErrno, sendErrno,
        result.readBytes, result.writeBytes,
        static_cast<long long>(result.fstatSize),
        result.before[0], result.before[1], result.before[2], result.before[3],
        result.before[4], result.before[5], result.before[6], result.before[7],
        result.before[8], result.before[9], result.before[10], result.before[11],
        result.before[12], result.before[13], result.before[14], result.before[15],
        result.after[0], result.after[1], result.after[2], result.after[3],
        result.after[4], result.after[5], result.after[6], result.after[7],
        result.after[8], result.after[9], result.after[10], result.after[11],
        result.after[12], result.after[13], result.after[14], result.after[15],
        static_cast<long>(got), exitCode, signalCode, pollRet == 0 ? 1 : 0);

    OH_LOG_INFO(LOG_APP, "fdchild parent: pid=%{public}d %{public}s", pid, out);
    napi_value msg = nullptr;
    napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &msg);
    return msg;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports)
{
    EnsureChildLib();
    napi_property_descriptor desc[] = {
        {"runFdChildEncrypt", nullptr, RunFdChildEncrypt, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module g_fdTestModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "fdtest",
    .nm_priv = nullptr,
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterFdTestModule(void)
{
    napi_module_register(&g_fdTestModule);
}
