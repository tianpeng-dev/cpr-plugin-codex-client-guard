(() => {
  const REASON_LABELS = {
    allowed_codex_client: "已识别官方 Codex 客户端",
    allowed_custom_ua: "命中自定义白名单",
    unrecognized_client: "未识别为官方 Codex 客户端",
    blocked_ua_prefix: "命中黑名单 UA 前缀",
    chat_completions_blocked: "禁止调用 /v1/chat/completions",
    desktop_client_disabled: "已禁用 Codex Desktop",
    cli_client_disabled: "已禁用 Codex CLI / TUI",
    ide_client_disabled: "已禁用 Codex IDE 插件",
    sdk_client_disabled: "已禁用 Codex SDK / Exec",
    remote_client_disabled: "已禁用远程客户端",
    strict_version_required: "严格模式：缺少合法 SemVer 版本号",
    header_too_long: "请求头长度超限",
  };

  const PRESETS = {
    cli: {
      ua: "codex_cli_rs/0.144.1 (Mac OS 15.3.0; arm64)",
      originator: "codex_cli_rs",
      version: "0.144.1",
      xclient: "",
      endpoint: "/v1/responses",
    },
    desktop: {
      ua: "Codex Desktop/1.8.2 (macOS)",
      originator: "Codex Desktop",
      version: "1.8.2",
      xclient: "",
      endpoint: "/v1/responses",
    },
    sdk: {
      ua: "codex_sdk_ts/0.2.1",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/responses",
    },
    spoof: {
      ua: "codex_cli_rs",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/responses",
    },
    curl: {
      ua: "curl/8.7.1",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/chat/completions",
    },
  };

  let currentRules = {
    extraAllowedUaPrefixes: [],
    extraBlockedUaPrefixes: [],
  };

  function getHost() {
    const host = window.codexProxyPlugin;
    if (!host || host.version !== 2) {
      throw new Error("请从 Codex Proxy RS 管理端的插件页面打开");
    }
    return host;
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme === "dark" ? "dark" : "light";
  }

  function showBanner(type, message) {
    const el = document.getElementById("banner");
    if (!message) {
      el.hidden = true;
      el.textContent = "";
      el.className = "banner";
      return;
    }
    el.hidden = false;
    el.textContent = message;
    el.className = "banner " + type;
  }

  async function apiRequest(method, path, data) {
    const host = getHost();
    const reply = await host.request({
      path,
      method,
      ...(data === undefined
        ? {}
        : { contentType: "application/json", body: JSON.stringify(data) }),
    });
    const text = new TextDecoder().decode(reply.body);
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      throw new Error("插件返回了无效的 JSON 响应");
    }
    if (reply.status < 200 || reply.status >= 300) {
      const msg =
        parsed && parsed.error && parsed.error.message
          ? parsed.error.message
          : "请求失败（HTTP " + reply.status + "）";
      throw new Error(msg);
    }
    return parsed;
  }

  function formatTime(ts) {
    if (!ts) return "—";
    try {
      return new Date(ts).toLocaleString();
    } catch {
      return String(ts);
    }
  }

  function makeTag(text) {
    const span = document.createElement("span");
    span.className = "tag";
    span.textContent = text;
    return span;
  }

  function renderOverview(data) {
    const cfg = data.config || {};
    const audit = data.audit || {};
    currentRules = data.rules || {
      extraAllowedUaPrefixes: [],
      extraBlockedUaPrefixes: [],
    };

    const statusBadge = document.getElementById("status-badge");
    if (!cfg.enabled) {
      statusBadge.className = "badge badge-neutral";
      statusBadge.textContent = "已暂停（全部放行）";
    } else if (cfg.dryRun) {
      statusBadge.className = "badge badge-warn";
      statusBadge.textContent = "影子模式（仅记录不拦截）";
    } else {
      statusBadge.className = "badge badge-ok";
      statusBadge.textContent = "强制拦截已启用";
    }

    document.getElementById("stat-checked").textContent = String(audit.totalChecked || 0);
    document.getElementById("stat-allowed").textContent = String(audit.totalAllowed || 0);
    document.getElementById("stat-blocked").textContent = String(audit.totalBlocked || 0);
    document.getElementById("stat-dryrun").textContent = String(audit.totalDryRun || 0);

    const policyTags = document.getElementById("policy-tags");
    policyTags.replaceChildren();
    const providers = (cfg.targetProviders || []).join(", ") || "全部";
    policyTags.appendChild(makeTag("受保护渠道: " + providers));
    policyTags.appendChild(makeTag(cfg.oauthOnly ? "仅限 OAuth 账号" : "全部账号类型"));
    policyTags.appendChild(makeTag("Desktop: " + (cfg.allowDesktop ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("CLI/TUI: " + (cfg.allowCli ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("IDE(VSCode): " + (cfg.allowIde ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("SDK/Exec: " + (cfg.allowSdk ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("Remote: " + (cfg.allowRemote ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("防伪造严格模式: " + (cfg.strictMode ? "开启" : "关闭")));
    policyTags.appendChild(
      makeTag("/v1/chat/completions: " + (cfg.blockChatCompletions ? "禁止" : "按客户端判断"))
    );
    policyTags.appendChild(makeTag("拒绝状态码: HTTP " + (cfg.rejectStatus || 403)));

    document.getElementById("rules-allow").value = (
      currentRules.extraAllowedUaPrefixes || []
    ).join("\n");
    document.getElementById("rules-block").value = (
      currentRules.extraBlockedUaPrefixes || []
    ).join("\n");

    renderAuditTable(audit.recent || []);
  }

  function renderAuditTable(items) {
    const tbody = document.getElementById("audit-tbody");
    tbody.replaceChildren();
    if (!items.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-cell";
      td.textContent = "暂无拦截或影子命中记录";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const item of items) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = formatTime(item.timestampMs);
      tr.appendChild(tdTime);

      const tdAction = document.createElement("td");
      const badge = document.createElement("span");
      badge.className =
        item.action === "dry_run" ? "badge badge-warn" : "badge badge-danger";
      badge.textContent = item.action === "dry_run" ? "影子命中" : "已拦截";
      tdAction.appendChild(badge);
      tr.appendChild(tdAction);

      const tdReason = document.createElement("td");
      tdReason.textContent = REASON_LABELS[item.reason] || item.reason || "—";
      tr.appendChild(tdReason);

      const tdKey = document.createElement("td");
      tdKey.className = "mono";
      tdKey.textContent = item.clientKeyId || "—";
      tr.appendChild(tdKey);

      const tdTarget = document.createElement("td");
      tdTarget.className = "mono";
      const parts = [];
      if (item.model) parts.push(item.model);
      if (item.endpoint) parts.push(item.endpoint);
      if (item.transport) parts.push("[" + item.transport + "]");
      tdTarget.textContent = parts.join(" · ") || "—";
      tr.appendChild(tdTarget);

      const tdUa = document.createElement("td");
      tdUa.className = "mono";
      tdUa.textContent = item.userAgent || "(空 User-Agent)";
      tr.appendChild(tdUa);

      const tdOp = document.createElement("td");
      const uaPrefix = suggestPrefix(item.userAgent);
      if (uaPrefix) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-inline";
        btn.textContent = "加白名单";
        btn.addEventListener("click", () => addAllowPrefix(uaPrefix));
        tdOp.appendChild(btn);
      } else {
        tdOp.textContent = "—";
      }
      tr.appendChild(tdOp);

      tbody.appendChild(tr);
    }
  }

  function suggestPrefix(ua) {
    if (!ua) return "";
    const trimmed = ua.trim();
    if (!trimmed) return "";
    const firstToken = trimmed.split(/\s+/)[0] || trimmed;
    const slash = firstToken.indexOf("/");
    return slash > 0 ? firstToken.slice(0, slash + 1) : firstToken.slice(0, 48);
  }

  function parseLines(text) {
    return text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }

  async function addAllowPrefix(prefix) {
    const existing = currentRules.extraAllowedUaPrefixes || [];
    if (existing.some((x) => x.toLowerCase() === prefix.toLowerCase())) {
      showBanner("success", "前缀已在白名单中：" + prefix);
      return;
    }
    try {
      const res = await apiRequest("POST", "api/rules", {
        extraAllowedUaPrefixes: [...existing, prefix],
        extraBlockedUaPrefixes: currentRules.extraBlockedUaPrefixes || [],
      });
      currentRules = res.rules;
      document.getElementById("rules-allow").value = (
        currentRules.extraAllowedUaPrefixes || []
      ).join("\n");
      showBanner("success", "已加入动态白名单并立即生效：" + prefix);
    } catch (err) {
      showBanner("error", err.message || String(err));
    }
  }

  async function loadOverview() {
    showBanner("", "");
    try {
      const data = await apiRequest("GET", "api/overview");
      renderOverview(data);
    } catch (err) {
      showBanner("error", err.message || String(err));
    }
  }

  function renderSimulation(data) {
    const box = document.getElementById("sim-result");
    box.hidden = false;
    box.replaceChildren();

    const action = data.effectiveAction;
    const r = data.result || {};

    const line1 = document.createElement("div");
    const badge = document.createElement("span");
    if (action === "allowed" || action === "bypassed_disabled") {
      badge.className = "badge badge-ok";
      badge.textContent = action === "bypassed_disabled" ? "护盾已关闭（放行）" : "判定：放行";
    } else if (action === "dry_run") {
      badge.className = "badge badge-warn";
      badge.textContent = "判定：影子命中（记录但放行）";
    } else {
      badge.className = "badge badge-danger";
      badge.textContent = "判定：拦截";
    }
    line1.appendChild(badge);
    box.appendChild(line1);

    const details = document.createElement("div");
    details.style.marginTop = "8px";
    const info = [
      "原因：" + (REASON_LABELS[r.reason] || r.reason || "—"),
      "识别类别：" + (r.category || "unknown"),
      "客户端：" + (r.clientName || "未识别"),
      "版本：" + (r.version || "无"),
    ];
    details.textContent = info.join(" ｜ ");
    box.appendChild(details);
  }

  function bindEvents() {
    document.getElementById("btn-refresh").addEventListener("click", loadOverview);

    document.querySelectorAll(".btn-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = PRESETS[btn.dataset.preset];
        if (!preset) return;
        document.getElementById("sim-ua").value = preset.ua;
        document.getElementById("sim-originator").value = preset.originator;
        document.getElementById("sim-version").value = preset.version;
        document.getElementById("sim-xclient").value = preset.xclient;
        document.getElementById("sim-endpoint").value = preset.endpoint;
      });
    });

    document.getElementById("sim-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiRequest("POST", "api/simulate", {
          userAgent: document.getElementById("sim-ua").value,
          originator: document.getElementById("sim-originator").value,
          version: document.getElementById("sim-version").value,
          xClientName: document.getElementById("sim-xclient").value,
          endpoint: document.getElementById("sim-endpoint").value,
        });
        renderSimulation(res);
      } catch (err) {
        showBanner("error", err.message || String(err));
      }
    });

    document.getElementById("rules-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-save-rules");
      const hint = document.getElementById("rules-hint");
      btn.disabled = true;
      hint.textContent = "保存中…";
      try {
        const res = await apiRequest("POST", "api/rules", {
          extraAllowedUaPrefixes: parseLines(document.getElementById("rules-allow").value),
          extraBlockedUaPrefixes: parseLines(document.getElementById("rules-block").value),
        });
        currentRules = res.rules;
        document.getElementById("rules-allow").value = (
          currentRules.extraAllowedUaPrefixes || []
        ).join("\n");
        document.getElementById("rules-block").value = (
          currentRules.extraBlockedUaPrefixes || []
        ).join("\n");
        hint.textContent = "已保存并生效";
        showBanner("success", "动态白黑名单已保存并实时生效");
      } catch (err) {
        hint.textContent = "";
        showBanner("error", err.message || String(err));
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("btn-clear-audit").addEventListener("click", async () => {
      try {
        await apiRequest("POST", "api/audit/clear", {});
        showBanner("success", "审计记录已清空");
        await loadOverview();
      } catch (err) {
        showBanner("error", err.message || String(err));
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    try {
      const host = getHost();
      applyTheme(host.theme);
      window.addEventListener("codex-proxy-themechange", (event) => {
        applyTheme(event && event.detail ? event.detail : host.theme);
      });
    } catch (err) {
      showBanner("error", err.message || String(err));
      return;
    }
    bindEvents();
    loadOverview();
  });
})();
