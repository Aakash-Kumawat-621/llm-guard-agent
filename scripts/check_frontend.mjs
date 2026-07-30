import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const templateDirectory = path.join(root, "internal", "web", "templates");
const staticDirectory = path.join(root, "internal", "web", "static");

const templateFiles = ["chat.html", "index.html"];
for (const name of templateFiles) {
  const content = await readFile(path.join(templateDirectory, name), "utf8");
  if (/https?:\/\//i.test(content)) {
    throw new Error(`${name} contains an external URL`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(content)) {
    throw new Error(`${name} contains an inline script`);
  }
  if (/\son[a-z]+\s*=/i.test(content)) {
    throw new Error(`${name} contains an inline event handler`);
  }
}

const applicationFiles = ["js/security.js", "js/chat.js", "js/dashboard.js"];
for (const name of applicationFiles) {
  const content = await readFile(path.join(staticDirectory, name), "utf8");
  if (/https?:\/\//i.test(content)) {
    throw new Error(`${name} contains an external URL`);
  }
  if (/\son[a-z]+\s*=/i.test(content)) {
    throw new Error(`${name} generates an inline event handler`);
  }
}

const vendorDirectory = path.join(staticDirectory, "vendor");
const manifest = JSON.parse(
  await readFile(path.join(vendorDirectory, "vendor-manifest.json"), "utf8"),
);
for (const entry of manifest) {
  const content = await readFile(path.join(vendorDirectory, entry.file));
  const digest = createHash("sha256").update(content).digest("hex");
  if (digest !== entry.sha256) {
    throw new Error(`vendor digest mismatch for ${entry.file}`);
  }
}

console.log("Frontend templates and vendored assets passed security checks.");
