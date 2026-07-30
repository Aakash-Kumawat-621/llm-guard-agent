import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const modules = path.join(root, "node_modules");
const destination = path.join(root, "internal", "web", "static", "vendor");

const assets = [
  {
    source: "marked/lib/marked.umd.js",
    target: "marked.umd.js",
    packageName: "marked",
    version: "18.0.7",
    license: "MIT",
  },
  {
    source: "dompurify/dist/purify.min.js",
    target: "purify.min.js",
    packageName: "dompurify",
    version: "3.4.12",
    license: "Apache-2.0",
  },
  {
    source: "@highlightjs/cdn-assets/highlight.min.js",
    target: "highlight.min.js",
    packageName: "@highlightjs/cdn-assets",
    version: "11.11.1",
    license: "BSD-3-Clause",
  },
  {
    source: "@highlightjs/cdn-assets/styles/github.min.css",
    target: "highlight-github.min.css",
    packageName: "@highlightjs/cdn-assets",
    version: "11.11.1",
    license: "BSD-3-Clause",
  },
  {
    source: "echarts/dist/echarts.min.js",
    target: "echarts.min.js",
    packageName: "echarts",
    version: "6.1.0",
    license: "Apache-2.0",
  },
  {
    source: "@fontsource-variable/inter/files/inter-latin-wght-normal.woff2",
    target: "fonts/inter-latin-variable.woff2",
    packageName: "@fontsource-variable/inter",
    version: "5.3.0",
    license: "OFL-1.1",
  },
  ...[400, 500, 600].map((weight) => ({
    source: `@fontsource/jetbrains-mono/files/jetbrains-mono-latin-${weight}-normal.woff2`,
    target: `fonts/jetbrains-mono-latin-${weight}.woff2`,
    packageName: "@fontsource/jetbrains-mono",
    version: "5.3.0",
    license: "OFL-1.1",
  })),
];

const licenses = [
  ["marked/LICENSE", "marked-MIT.txt"],
  ["dompurify/LICENSE", "dompurify-Apache-2.0-or-MPL-2.0.txt"],
  ["@highlightjs/cdn-assets/LICENSE", "highlightjs-BSD-3-Clause.txt"],
  ["echarts/LICENSE", "echarts-Apache-2.0.txt"],
  ["@fontsource-variable/inter/LICENSE", "inter-OFL-1.1.txt"],
  ["@fontsource/jetbrains-mono/LICENSE", "jetbrains-mono-OFL-1.1.txt"],
];

await rm(destination, { recursive: true, force: true });
await mkdir(path.join(destination, "fonts"), { recursive: true });
await mkdir(path.join(destination, "licenses"), { recursive: true });

for (const asset of assets) {
  await cp(path.join(modules, asset.source), path.join(destination, asset.target));
}
for (const [source, target] of licenses) {
  await cp(path.join(modules, source), path.join(destination, "licenses", target));
}

const fontsCSS = `@font-face {
  font-family: "Inter";
  font-style: normal;
  font-display: swap;
  font-weight: 100 900;
  src: url("./fonts/inter-latin-variable.woff2") format("woff2-variations");
}

${[400, 500, 600]
  .map(
    (weight) => `@font-face {
  font-family: "JetBrains Mono";
  font-style: normal;
  font-display: swap;
  font-weight: ${weight};
  src: url("./fonts/jetbrains-mono-latin-${weight}.woff2") format("woff2");
}`,
  )
  .join("\n\n")}
`;
await writeFile(path.join(destination, "fonts.css"), fontsCSS, "utf8");

const manifest = [];
for (const asset of assets) {
  const content = await readFile(path.join(destination, asset.target));
  manifest.push({
    file: asset.target.replaceAll("\\", "/"),
    package: asset.packageName,
    version: asset.version,
    license: asset.license,
    sha256: createHash("sha256").update(content).digest("hex"),
  });
}
const fontsContent = await readFile(path.join(destination, "fonts.css"));
manifest.push({
  file: "fonts.css",
  package: "project-generated",
  version: "1",
  license: "MIT",
  sha256: createHash("sha256").update(fontsContent).digest("hex"),
});
await writeFile(
  path.join(destination, "vendor-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
  "utf8",
);

console.log(`Vendored ${manifest.length} frontend assets.`);
