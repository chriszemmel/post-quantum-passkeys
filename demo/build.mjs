// Bundle the demo: dist/page.html (page + browser half, inline) and dist/worker.js.
import { build } from "esbuild";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

mkdirSync("dist", { recursive: true });
const nodePaths = ["../node_modules"];
const app = await build({ entryPoints: ["app.js"], bundle: true, format: "esm", minify: true, write: false, target: "es2022", nodePaths });
const logo = "data:image/png;base64," + readFileSync("../assets/logo.png").toString("base64");
const js = app.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
writeFileSync("dist/page.html", readFileSync("page.html", "utf8").replace("LOGO", logo).replace("APP", () => js));
await build({ entryPoints: ["worker.js"], bundle: true, format: "esm", minify: true, outfile: "dist/worker.js", target: "es2022", platform: "neutral", conditions: ["workerd", "worker", "browser"], mainFields: ["browser", "module", "main"], loader: { ".html": "text" }, nodePaths });
