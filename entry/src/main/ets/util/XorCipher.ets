import { fileIo } from '@kit.CoreFileKit';

/** Fixed XOR key used by this demo. Must not be changed between encryption/decryption. */
export const XOR_KEY: string = 'OhosScanToEnc-2026';

const CHUNK_SIZE: number = 256 * 1024;

/**
 * XORs [0, size) of an open fd in place. The file length is never changed.
 * Returns the number of bytes processed.
 */
export function xorInPlaceFd(fd: number, size: number): number {
  if (size <= 0) {
    return 0;
  }
  const keyCodes: number[] = [];
  for (let i = 0; i < XOR_KEY.length; i++) {
    keyCodes.push(XOR_KEY.charCodeAt(i) & 0xFF);
  }
  const keyLen: number = keyCodes.length;
  const buffer: ArrayBuffer = new ArrayBuffer(CHUNK_SIZE);
  const view: Uint8Array = new Uint8Array(buffer);
  let offset: number = 0;
  while (offset < size) {
    const want: number = Math.min(CHUNK_SIZE, size - offset);
    const readLen: number = fileIo.readSync(fd, buffer, { offset: offset, length: want });
    if (readLen <= 0) {
      break;
    }
    for (let i = 0; i < readLen; i++) {
      view[i] = view[i] ^ keyCodes[(offset + i) % keyLen];
    }
    fileIo.writeSync(fd, buffer, { offset: offset, length: readLen });
    offset += readLen;
  }
  fileIo.fsyncSync(fd);
  return offset;
}

/** Opens the file read/write, XORs it in place, and returns its new mtime (seconds). */
export function xorFileInPlace(path: string, size: number): number {
  const file = fileIo.openSync(path, fileIo.OpenMode.READ_WRITE);
  try {
    xorInPlaceFd(file.fd, size);
  } finally {
    fileIo.closeSync(file.fd);
  }
  return fileIo.statSync(path).mtime;
}

/**
 * XORs a file through two independent fds: readFd (read-only) and writeFd (write-only).
 * Used when enterprise services grant access to user files that the app cannot open directly.
 */
export function xorBetweenFds(readFd: number, writeFd: number, size: number): number {
  if (size <= 0) {
    return 0;
  }
  const keyCodes: number[] = [];
  for (let i = 0; i < XOR_KEY.length; i++) {
    keyCodes.push(XOR_KEY.charCodeAt(i) & 0xFF);
  }
  const keyLen: number = keyCodes.length;
  const buffer: ArrayBuffer = new ArrayBuffer(CHUNK_SIZE);
  const view: Uint8Array = new Uint8Array(buffer);
  let offset: number = 0;
  while (offset < size) {
    const want: number = Math.min(CHUNK_SIZE, size - offset);
    const readLen: number = fileIo.readSync(readFd, buffer, { offset: offset, length: want });
    if (readLen <= 0) {
      break;
    }
    for (let i = 0; i < readLen; i++) {
      view[i] = view[i] ^ keyCodes[(offset + i) % keyLen];
    }
    fileIo.writeSync(writeFd, buffer, { offset: offset, length: readLen });
    offset += readLen;
  }
  fileIo.fsyncSync(writeFd);
  return offset;
}
