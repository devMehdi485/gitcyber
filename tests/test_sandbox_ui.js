// Run with node --test tests/test_sandbox_ui.js. No browser or remote scripts needed.
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const { test } = require("node:test");

function render(overrides) {
  const tab = {};
  const context = { window: {}, document: { addEventListener() {}, getElementById: () => tab } };
  vm.runInNewContext(fs.readFileSync(require.resolve("../frontend/app.js"), "utf8"), context);
  context.renderSandboxTab({
    sandbox_backend: "docker", sandbox_executed_files: ["setup.py"], stats: {}, sandbox_events: [],
    ...overrides,
  });
  return tab.innerHTML;
}

test("network excerpts, destination and variant are escaped", () => {
  const html = render({ sandbox_events: [{
    source: "sinkhole", event_type: "NET_CAPTURE", variant: "ci-build<", target: "host&port",
    excerpt: "</pre><script>text</script>", detail: "SNI <example>", blocked: true,
  }] });
  assert.match(html, /SINKHOLE/);
  assert.match(html, /ci-build&lt;/);
  assert.match(html, /host&amp;port/);
  assert.match(html, /&lt;script&gt;text/);
  assert.doesNotMatch(html, /<script>|<example>/);
});

test("a missing trace is visible even without events", () => {
  const html = render({ findings: [{
    layer: "canary_sandbox", indicators: ["sandbox-status"], title: "Kernel Trace Unavailable",
    description: "runsc <incomplete>",
  }] });
  assert.match(html, /Kernel Trace Unavailable/);
  assert.match(html, /runsc &lt;incomplete&gt;/);
  assert.doesNotMatch(html, /Zero malicious/);
});
