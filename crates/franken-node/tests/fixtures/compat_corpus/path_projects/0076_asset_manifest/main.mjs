import assetKey from "#asset-key";
import legacyKey from "./legacy.cjs";

const stylesheet = assetKey("/srv/site/public/css", "/srv/site/public/CSS/build/../main.css");
const icon = legacyKey("C:\\Site\\Public", "c:\\site\\public\\icons\\logo.svg");
const manifest = [stylesheet, icon].join("\n");
if (manifest !== "../CSS/main.css\nicons/logo.svg") {
  throw new Error("unexpected asset manifest: " + manifest);
}
console.log(manifest);
