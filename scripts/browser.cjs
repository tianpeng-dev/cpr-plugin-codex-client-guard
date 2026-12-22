// Exercise the real page in Chrome using a deterministic CPR bridge.
const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const assert = require("node:assert/strict");
const manifest = require("../plugin.json");
const config = { dryRun: true };
for (const [key, option] of Object.entries(
  manifest.configurationSchema.properties,
)) {
  if ("default" in option) config[key] = option.default;
}
(async () => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    const page = await browser.newPage({
      viewport: { width: 980, height: 740 },
    });
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const data = {
      config,
      initialConfig: config,
      rules: { extraAllowedUaPrefixes: [], extraBlockedUaPrefixes: [] },
      rulesVersion: null,
      rulesLoadState: "ready",
      audit: {
        totalChecked: 12,
        totalAllowed: 3,
        totalBlocked: 0,
        totalDryRun: 9,
        recent: Array.from({ length: 9 }, () => ({
          userAgent: "<b>Client/6",
          action: "dry_run",
          reason: "unrecognized_client",
          timestampMs: 1700000000000,
        })),
      },
      health: {},
    };
    await page.exposeFunction("bridgeTest", ({ method, path, body }) => {
      let result = data,
        status = 200;
      if (path === "api/policy") {
        const update = JSON.parse(body);
        if (update.expectedVersion !== data.rulesVersion) {
          status = 409;
          result = { error: { message: "版本冲突" } };
        } else {
          assert.deepEqual(
            Object.keys(update.config).sort(),
            Object.keys(config).sort(),
          );
          Object.assign(data, update, { rulesVersion: 1 });
        }
      } else if (path === "api/policy/restore") {
        assert.equal(JSON.parse(body).expectedVersion, data.rulesVersion);
        Object.assign(data, {
          config,
          rulesVersion: null,
          rules: { extraAllowedUaPrefixes: [], extraBlockedUaPrefixes: [] },
        });
      } else if (path === "api/audit/clear") {
        data.audit = {
          totalChecked: 0,
          totalAllowed: 0,
          totalBlocked: 0,
          totalDryRun: 0,
          recent: [],
        };
      } else if (method !== "GET" || path !== "api/overview") throw Error(path);
      return { status, result };
    });
    await page.addInitScript(() => {
      window.codexProxyPlugin = {
        version: 2,
        theme: "light",
        request: async (req) => {
          const r = await window.bridgeTest(req);
          return {
            status: r.status,
            body: new TextEncoder().encode(JSON.stringify(r.result)),
          };
        },
      };
    });
    await page.goto(
      pathToFileURL(resolve(__dirname, "../web/index.html")).href,
    );
    const click = (s) => page.locator(s).click(),
      ready = async () => page.locator("#edit:enabled").waitFor();
    await ready();
    assert.equal(await page.locator(".event").count(), 8);
    await page.getByText("下一页").click();
    assert.equal(await page.locator(".event").count(), 1);
    assert.equal(await page.locator(".details b").count(), 0);
    await click("#edit");
    await click("#allowSdk");
    await click("[data-panel=lists]");
    await page.fill("#extraAllowedUaPrefixes", "Local/");
    await page.evaluate(() =>
      window.dispatchEvent(
        new CustomEvent("codex-proxy-themechange", {
          detail: { theme: "dark" },
        }),
      ),
    );
    assert.equal(await page.getAttribute("html", "data-theme"), "dark");
    await click("#save");
    await ready();
    assert.equal(data.config.allowSdk, true);
    assert.deepEqual(data.rules.extraAllowedUaPrefixes, ["Local/"]);
    await click("#edit");
    await click('[value="enforce"]');
    await click("#save");
    await click("#no");
    assert(data.config.dryRun);
    await page.setViewportSize({ width: 360, height: 740 });
    await click("[data-panel=advanced]");
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    data.rulesVersion = 2;
    await click("#save");
    await click("#yes");
    await page.getByText("版本冲突").waitFor();
    assert(await page.isChecked('[value="enforce"]'));
    await click("#cancel");
    await click("#yes");
    await ready();
    await click("#clear");
    await click("#yes");
    await page.getByText("暂无命中记录").waitFor();
    assert.deepEqual(data.rules.extraAllowedUaPrefixes, ["Local/"]);
    await click("#edit");
    await click("[data-panel=advanced]");
    await click("#restore");
    await click("#no");
    assert.equal(data.rulesVersion, 2);
    await click("#restore");
    await click("#yes");
    await ready();
    assert.equal(data.rulesVersion, null);
    assert.equal(data.config.allowSdk, config.allowSdk);
    assert.deepEqual(errors, []);
    console.log("Chrome checks passed");
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
