const path = require("node:path");

module.exports = function assetKey(root, filename) {
  return path.win32.relative(root, filename).split(path.win32.sep).join("/");
};
