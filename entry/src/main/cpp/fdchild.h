#ifndef SCAN_TO_ENC_FDCHILD_H
#define SCAN_TO_ENC_FDCHILD_H

#include <stdint.h>

#define FDCHILD_MAX_PREVIEW 16

/* Result written by the dlopen'ed child library back to the parent through a pipe. */
typedef struct FdChildResult {
    int32_t stage;          /* 1=dlopen failed, 2=dlsym failed, 3=entered, 4=recv, 5=I/O done */
    int32_t dlopenErrno;
    int32_t pathOpenErrno;  /* 0 means the child could open the path by itself */
    int32_t inheritedClosed;
    int32_t recvCount;
    int32_t recvReadFd;
    int32_t recvWriteFd;
    int32_t recvErrno;
    int32_t readBytes;
    int32_t writeBytes;
    int64_t fstatSize;
    uint8_t before[FDCHILD_MAX_PREVIEW];
    uint8_t after[FDCHILD_MAX_PREVIEW];
    int32_t previewLen;
    int32_t reserved;
} FdChildResult;

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*FdChildMainFn)(int controlFd, int64_t size, const char* path, int resultFd,
    int inheritedReadFd, int inheritedWriteFd);

#ifdef __cplusplus
}
#endif

#endif
