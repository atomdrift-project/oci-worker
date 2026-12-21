// Filesystem implementation of the registry's read-only R2 operations.
import { constants, realpathSync } from "node:fs";
import { open, realpath } from "node:fs/promises";
import path from "node:path";
import { Readable } from "node:stream";

export function dirBucket(dir) {
  if (!dir) return null;
  const root = realpathSync(dir);

  async function read(key, headOnly, range) {
    const file = path.resolve(root, key);
    if (!file.startsWith(root + path.sep)) return null;

    let handle;
    try {
      // Reject symlinks anywhere below the configured root. Inspect and
      // stream the same open file even when a publisher replaces its name.
      if (await realpath(file) !== file) return null;
      handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = await handle.stat();
      if (!stat.isFile()) return null;
      const { size } = stat;
      const version = `${stat.dev}:${stat.ino}:${stat.mtimeMs}`;
      if (headOnly) return { size, version };

      const start = range?.offset ?? 0;
      const end = range?.length === undefined ? size - 1 : start + range.length - 1;
      let body;
      if (size === 0) {
        body = new ReadableStream({ start: (controller) => controller.close() });
      } else {
        const stream = handle.createReadStream({ start, end });
        handle = null; // The stream now owns and closes the file descriptor.
        body = Readable.toWeb(stream, { strategy: { highWaterMark: 1 } });
      }
      return {
        size, version, body,
        text: () => new Response(body).text(),
        arrayBuffer: () => new Response(body).arrayBuffer(),
      };
    } catch (err) {
      if (["ENOENT", "ENOTDIR", "ELOOP", "EACCES"].includes(err.code)) return null;
      throw err;
    } finally {
      await handle?.close();
    }
  }

  return {
    head: (key) => read(key, true),
    get: (key, options) => read(key, false, options?.range),
  };
}
