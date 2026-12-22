// Exercise the real page in Chrome using a deterministic CPR bridge.
const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const assert = require("node:assert/strict");
const manifest = require("../plugin.json");
const config = {
  keyScope: "all",
  clientKeyIds: [],
  dryRun: true,
  minCore: "",
  maxCore: "",
};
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
          category: "unknown",
          action: "dry_run",
          reason: "unrecognized_client",
          timestampMs: 1700000000000,
        })),
      },
      health: {},
    };
    const sample = {
      totalChecked: 12,
      totalAllowed: 3,
      totalDryRun: 9,
      totalBlocked: 0,
      review: 1,
      clients: { desktop: [3, 0, 0, 0], unknown: [0, 9, 0, 1] },
    };
    data.insights = {
      healthy: true,
      boot: 1,
      start: 1,
      last: 1700000000000,
      dayStart: 1,
      since: 1,
      session: sample,
      day: sample,
      history: sample,
    };
    const demoKey = "key_" + "a".repeat(32),
      otherKey = "key_" + "b".repeat(32),
      deletedKey = "key_" + "c".repeat(32);
    data.audit.recent.forEach((r, i) =>
      Object.assign(r, {
        clientKeyId: [demoKey, otherKey, deletedKey, null][i % 4],
        model: "gpt-test",
        endpoint: "/v1/responses",
        transport: "observation",
        originator: "box_chat",
        timestampMs: r.timestampMs - i,
      }),
    );
    data.auditDetails = data.audit.recent.map((_, i) =>
      i === 3
        ? null
        : {
            requestId: "request-" + i,
            outcome: "succeeded",
            attemptCount: 2,
            status: 200,
            method: "POST",
            observeOnly: true,
            dryRun: true,
            fingerprint: true,
            signals: { codex: true, thread: true },
          },
    );
    data.config = { ...config, allowSdk: false };
    data.reviewFlags = [true, ...Array(8).fill(false)];
    await page.exposeFunction("bridgeTest", ({ method, path, body }) => {
      let result = data,
        status = 200;
      if (path === "api/keys")
        return JSON.parse(body).cursor === "page2"
          ? {
              status,
              result: {
                keys: [{ id: otherKey, name: "Second", enabled: false }],
                nextCursor: null,
              },
            }
          : {
              status,
              result: {
                keys: [
                  {
                    id: "key_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    name: "Demo",
                    enabled: true,
                  },
                ],
                nextCursor: "page2",
              },
            };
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
      } else if (path === "api/rules/reload") {
        result = {};
      } else if (path === "api/simulate") {
        assert.equal(JSON.parse(body).draft.config.allowSdk, true);
        result = {
          scopeReason: "草稿已测试",
          result: { reason: "allowed_codex_client" },
        };
      } else if (path === "api/audit/clear") {
        Object.assign(sample, {
          totalChecked: 0,
          totalAllowed: 0,
          totalDryRun: 0,
          review: 0,
          clients: {},
        });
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
    assert.match(await page.locator(".caller").first().innerText(), /Demo/);
    assert.match(await page.locator(".caller").nth(1).innerText(), /Second/);
    assert.match(await page.locator(".caller").nth(2).innerText(), /cccccccc/);
    assert.match(await page.locator(".caller").nth(3).innerText(), /未记录/);
    await page.locator(".event summary").first().click();
    const details = await page.locator(".facts").first().innerText();
    for (const value of [
      demoKey,
      "request-0",
      "HTTP 200",
      "上游尝试次数",
      "指纹要求",
      "box_chat",
      "gpt-test",
    ])
      assert(details.includes(value), value);
    await page.getByText("只看此 Key", { exact: true }).first().click();
    assert.equal(await page.locator(".event").count(), 3);
    await page.selectOption("#auditKey", otherKey);
    assert.equal(await page.locator(".event").count(), 2);
    await page.selectOption("#auditKey", "");
    const opened = page.locator(".event[open] summary");
    if (await opened.count()) await opened.first().click();
    await page.getByText("下一页").click();
    assert.equal(await page.locator(".event").count(), 1);
    assert.equal(await page.locator(".details b").count(), 0);
    await click("#reviewAlert");
    assert.equal(await page.locator(".event").count(), 1);
    await click("#resetFilters");
    for (const [term, n] of [
      ["second", 2],
      ["request-2", 1],
      ["cccccccc", 2],
      ["box_chat", 8],
    ]) {
      await page.fill("#search", term);
      assert.equal(await page.locator(".event").count(), n);
    }
    await page.fill("#search", "missing");
    assert.equal(await page.locator(".event").count(), 0);
    await click("#resetFilters");
    await click("#distribution summary");
    await click('[aria-label="查看 Desktop 命中记录"]');
    assert.equal(await page.locator(".event").count(), 0);
    await click("#resetFilters");
    for (const width of [320, 360, 390, 640, 768, 980]) {
      await page.setViewportSize({ width, height: 740 });
      await page.locator(".event summary").first().click();
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      await page.locator(".event summary").first().click();
      assert(
        await page.evaluate(
          () =>
            document.documentElement.scrollWidth <= innerWidth &&
            document.querySelector("#edit").getBoundingClientRect().right <=
              innerWidth,
        ),
      );
    }
    await click("#edit");
    assert(await page.isHidden("#staticRules"));
    assert(await page.isChecked("#allowExec"));
    assert(await page.isChecked("#allowAppServer"));
    await click("#allowSdk");
    await click("[data-panel=keys]");
    await page.selectOption("#keyScope", "include");
    assert(await page.isDisabled("#save"));
    await page
      .locator("#choices")
      .getByText("Demo", { exact: false })
      .first()
      .waitFor();
    await page.locator("#choices input").first().click();
    assert.equal(
      await page.inputValue("#clientKeyIds"),
      "key_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    assert(await page.isEnabled("#save"));
    await page.fill("#searchKeys", "Other");
    assert.equal(await page.locator("#choices input").count(), 0);
    await click("[data-panel=verification]");
    await click("#customFp summary");
    await page.fill("#fingerprintRules", "fake: *");
    assert(await page.isDisabled("#save"));
    await page.fill("#fingerprintRules", "desktop,cli: x-demo-* | session-id");
    await page.fill("#minCore", "0.181.0");
    await page.fill("#maxCore", "0.179.0");
    assert(await page.isDisabled("#save"));
    await page.fill("#minCore", "0.177.0");
    await click("#requireSession");
    await click("[data-panel=lists]");
    await click("#paired summary");
    await page.fill("#allowPairs", "Example |");
    assert(await page.isDisabled("#save"));
    await page.fill("#allowPairs", "Example | Example/");
    await page.fill("#denyPairs", "Deny | Deny/");
    assert(await page.isEnabled("#save"));
    await click("#toolsSim summary");
    await click("#test");
    await page.getByText(/草稿已测试/).waitFor();
    assert.equal(data.config.allowSdk, false);
    await click("[data-panel=lists]");
    for (const invalid of [
      "ab",
      "Codex",
      "App1/\napp1/",
      "test\tbad",
      "超".repeat(44),
      "Client/\n".repeat(65),
    ]) {
      await page.fill("#extraAllowedUaPrefixes", invalid);
      assert(await page.isDisabled("#save"));
    }
    await page.fill("#extraAllowedUaPrefixes", "Local/");
    await page.fill("#extraBlockedUaPrefixes", "Loc");
    await page.getByText(/完全被覆盖/).waitFor();
    await page.fill("#extraBlockedUaPrefixes", "");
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
    assert.equal(data.config.minCore, "0.177.0");
    assert.equal(data.config.requireSession, true);
    assert.deepEqual(data.config.allowPairs, ["Example | Example/"]);
    assert.deepEqual(data.rules.extraAllowedUaPrefixes, ["Local/"]);
    await click("#edit");
    await click('[name=mode][value="enforce"]');
    await click("#save");
    assert.match(await page.innerText("#assessment"), /待复核 1/);
    await click("#no");
    assert(data.config.dryRun);
    await page.setViewportSize({ width: 360, height: 740 });
    await click("[data-panel=advanced]");
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    await click("[data-panel=lists]");
    await page.fill("#extraAllowedUaPrefixes", "Mine/");
    data.rules.extraAllowedUaPrefixes = ["Remote/"];
    data.rulesVersion = 2;
    data.config.allowRemote = false;
    await click("#save");
    await page.getByText(/版本冲突 · 草稿已保留/).waitFor();
    assert(await page.isDisabled("#save"));
    await click("#merge");
    await page.locator("#diff select").selectOption("draft");
    await page.getByText("合并到草稿", { exact: true }).click();
    assert.equal(await page.inputValue("#extraAllowedUaPrefixes"), "Mine/");
    assert(!(await page.isChecked("#allowRemote")));
    assert(await page.isChecked('[name=mode][value="enforce"]'));
    await click("#cancel");
    await click("#yes");
    await ready();
    await click("#diagnostics > summary");
    await click("#maintenance summary");
    await click("#clear");
    await click("#yes");
    await page.getByText("暂无命中记录").waitFor();
    assert.deepEqual(data.rules.extraAllowedUaPrefixes, ["Remote/"]);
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
    // Simulate the double-sized iframe seen in narrow Chromium viewports.
    await page.evaluate(() => {
      const frame = document.createElement("iframe");
      frame.width = 716;
      frame.height = 2400;
      frame.src = location.href;
      document.body.replaceChildren(frame);
    });
    const inside = page.frameLocator("iframe");
    await inside.locator("#edit:enabled").waitFor();
    await inside.locator("html").evaluate((el) => {
      el.style.setProperty("--plugin-viewport-height", "1200px");
      window.dispatchEvent(new Event("resize"));
    });
    await inside
      .locator("html[data-double-frame]")
      .waitFor({ state: "attached" });
    assert(
      await inside
        .locator("#edit")
        .evaluate((el) => el.getBoundingClientRect().right <= 358),
    );
    assert.deepEqual(errors, []);
    console.log("Chrome checks passed");
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
