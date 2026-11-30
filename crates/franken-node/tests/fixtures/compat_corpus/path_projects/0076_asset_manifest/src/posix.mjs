import path from "node:path";

export default function assetKey(root, filename) {
  return path.posix.relative(root, filename);
}
