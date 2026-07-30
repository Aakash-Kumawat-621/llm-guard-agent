import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";
import { marked } from "marked";

const securitySource = await readFile(
  new URL("../../internal/web/static/js/security.js", import.meta.url),
  "utf8",
);

function createSecurityHarness() {
  const dom = new JSDOM("<main id=\"output\"></main>", {
    runScripts: "outside-only",
    url: "http://127.0.0.1:8888/",
  });
  dom.window.eval(securitySource);
  return {
    dom,
    purifier: createDOMPurify(dom.window),
    security: dom.window.LLMGuardSecurity,
  };
}

test("malicious Markdown is rendered without executable content", () => {
  const { dom, purifier, security } = createSecurityHarness();
  const payload = [
    "<script>window.pwned = true</script>",
    "<img src=x onerror=\"window.pwned = true\">",
    "<svg onload=\"window.pwned = true\"></svg>",
    "[unsafe](javascript:window.pwned=true)",
    "<a href=\"https://example.invalid\" onclick=\"window.pwned=true\">safe</a>",
    "<iframe srcdoc=\"<script>window.pwned=true</script>\"></iframe>",
  ].join("\n");

  const output = dom.window.document.getElementById("output");
  output.innerHTML = security.renderSafeMarkdown(marked, purifier, payload);

  assert.equal(output.querySelector("script,iframe,svg"), null);
  assert.equal(output.querySelector("[onerror],[onload],[onclick]"), null);
  const links = Array.from(output.querySelectorAll("a"));
  assert.equal(links.some((link) => /^javascript:/i.test(link.getAttribute("href") || "")), false);
  assert.equal(
    links.find((link) => link.textContent === "safe")?.getAttribute("href"),
    "https://example.invalid",
  );
  assert.equal(dom.window.pwned, undefined);
});

test("safe Markdown structure remains available", () => {
  const { dom, purifier, security } = createSecurityHarness();
  const output = dom.window.document.getElementById("output");
  output.innerHTML = security.renderSafeMarkdown(
    marked,
    purifier,
    "# Title\n\n`code`\n\n[documentation](/docs)",
  );

  assert.equal(output.querySelector("h1")?.textContent, "Title");
  assert.equal(output.querySelector("code")?.textContent, "code");
  assert.equal(output.querySelector("a")?.getAttribute("href"), "/docs");
});

test("templates and application scripts contain no inline event attributes", async () => {
  const files = [
    "../../internal/web/templates/chat.html",
    "../../internal/web/templates/index.html",
    "../../internal/web/static/js/chat.js",
    "../../internal/web/static/js/dashboard.js",
  ];
  for (const relativePath of files) {
    const source = await readFile(new URL(relativePath, import.meta.url), "utf8");
    assert.doesNotMatch(source, /\son[a-z]+\s*=/i, relativePath);
  }
});
