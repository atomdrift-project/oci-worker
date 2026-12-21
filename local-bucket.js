// Filesystem implementation of the registry's read-only R2 operations.
import { constants, realpathSync } from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { Readable } from 'node:stream';

/** @import { Bucket, ByteRange, ObjectMetadata, StoredObject } from './oci.js' */

/**
 * Open a filesystem-backed registry bucket.
 *
 * @param {string} directory Trusted local directory, or an empty string to disable the bucket.
 * @returns {Bucket|null} Read-only adapter for the directory.
 */
export function dirBucket(directory) {
  if (!directory) return null;
  const root = realpathSync(directory);

  /**
   * @overload
   * @param {string} key Object key relative to the bucket root.
   * @param {true} headOnly Read metadata only.
   * @returns {Promise<ObjectMetadata|null>} Metadata, if the key exists.
   */
  /**
   * @overload
   * @param {string} key Object key relative to the bucket root.
   * @param {false} headOnly Open the object body for reading.
   * @param {ByteRange} [range] Requested slice of the body.
   * @returns {Promise<StoredObject|null>} Metadata and stream, if the key exists.
   */
  /**
   * @param {string} key Object key relative to the bucket root.
   * @param {boolean} headOnly Whether to read metadata only.
   * @param {ByteRange} [range] Requested slice of the body.
   * @returns {Promise<ObjectMetadata|StoredObject|null>} Result of the requested read.
   */
  async function read(key, headOnly, range) {
    const file = resolve(root, key);
    if (!file.startsWith(root + sep)) return null;

    /** @type {import('node:fs/promises').FileHandle|null} */
    let fileHandle = null;
    try {
      // Reject symlinks anywhere below the configured root. Inspect and
      // stream the same open file even when a publisher replaces its name.
      if (await realpath(file) !== file) return null;
      fileHandle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = await fileHandle.stat();
      if (!stat.isFile()) return null;
      const { size } = stat;
      const version = `${stat.dev}:${stat.ino}:${stat.mtimeMs}`;
      if (headOnly) return { size, version };

      const start = range?.offset ?? 0;
      const end = range?.length === undefined ? size - 1 : start + range.length - 1;
      /** @type {ReadableStream<Uint8Array>} */
      let body;
      if (size === 0) {
        body = new ReadableStream({ start: (controller) => controller.close() });
      } else {
        const stream = fileHandle.createReadStream({ start, end });
        fileHandle = null; // The stream now owns and closes the file descriptor.
        body = Readable.toWeb(stream, { strategy: { highWaterMark: 1 } });
      }
      return {
        size,
        version,
        body,
        text: () => new Response(body).text(),
        arrayBuffer: () => new Response(body).arrayBuffer(),
      };
    } catch (error) {
      if (error instanceof Error && 'code' in error
        && ['ENOENT', 'ENOTDIR', 'ELOOP', 'EACCES'].some((code) => code === error.code)) {
        return null;
      }
      throw error;
    } finally {
      await fileHandle?.close();
    }
  }

  return {
    head: (key) => read(key, true),
    get: (key, options) => read(key, false, options?.range),
  };
}
