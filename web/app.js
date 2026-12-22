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
    conflicting_client_identity: "多个客户端身份头冲突",
    invalid_header_encoding: "请求头编码或控制字符非法",
    header_too_long: "请求头长度超限",
  };

  const BROAD_PREFIXES = new Set([
    "codex",
    "codex ",
    "mozilla",
    "mozilla/",
    "http",
    "curl",
    "python",
    "openai",
  ]);

  const PRESETS = {
    desktop_win: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (Codex Desktop; 26.1215.61830)",
      originator: "Codex Desktop",
      version: "26.1215.61830",
      xclient: "",
      endpoint: "/v1/responses",
    },
    cli: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "codex_cli_rs/0.179.0 (Mac OS 15.3.0; arm64)",
      originator: "codex_cli_rs",
      version: "0.179.0",
      xclient: "",
      endpoint: "/v1/responses",
    },
    tui_desktop: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "Codex Desktop/0.179.0 (Mac OS 15.3.0; arm64) iTerm.app (codex-tui; 0.179.0)",
      originator: "Codex Desktop",
      version: "0.179.0",
      xclient: "",
      endpoint: "/v1/responses",
    },
    remote: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (codex_chatgpt_ios_remote; 1.2.0)",
      originator: "Codex Desktop",
      version: "",
      xclient: "",
      endpoint: "/v1/responses",
    },
    sdk: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "codex_sdk_ts/0.2.1",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/responses",
    },
    spoof: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "codex_cli_rs",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/responses",
    },
    curl: {
      provider: "openai",
      accountKind: "oauth",
      operation: "generate",
      ua: "curl/8.7.1",
      originator: "",
      version: "",
      xclient: "",
      endpoint: "/v1/chat/completions",
    },
  };

  let serverRules = {
    extraAllowedUaPrefixes: [],
    extraBlockedUaPrefixes: [],
  };
  let rulesVersion = null;
  let rulesLoadState = "uninitialized";
  let rulesLoaded = false;
  let draftBaseVersion = null;
  let editRevision = 0;
  let saving = false;
  let rulesDirty = false;
  let overviewSeq = 0;

  function getHost() {
    const host = window.codexProxyPlugin;
    if (!host || host.version !== 2) {
      throw new Error("请从 Codex Proxy RS 管理端的插件页面打开");
    }
    return host;
  }

  function applyTheme(raw) {
    const value =
      raw && typeof raw === "object" && typeof raw.theme === "string"
        ? raw.theme
        : raw;
    document.documentElement.dataset.theme = value === "dark" ? "dark" : "light";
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
      const err = new Error(msg);
      err.status = reply.status;
      throw err;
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

  function makeTag(text, variant) {
    const span = document.createElement("span");
    span.className = variant ? "tag tag-" + variant : "tag";
    span.textContent = text;
    return span;
  }

  function updateRulesControls() {
    const saveBtn = document.getElementById("btn-save-rules");
    const discardBtn = document.getElementById("btn-discard-rules");
    const meta = document.getElementById("rules-meta");
    const hint = document.getElementById("rules-hint");

    const canSave = !saving && rulesLoaded && rulesLoadState === "ready" && rulesDirty;
    discardBtn.disabled = saving;
    document.getElementById("btn-reload-rules").disabled = saving;
    document.getElementById("btn-refresh").disabled = saving;
    saveBtn.disabled = !canSave;
    discardBtn.hidden = !rulesDirty;

    const verLabel = rulesVersion === null ? "未创建（首次保存创建）" : "v" + rulesVersion;
    const stateLabel =
      rulesLoadState === "ready"
        ? "正常"
        : rulesLoadState === "stale"
          ? "已过期（使用上次缓存）"
          : rulesLoadState === "failed"
            ? "加载失败"
            : "未加载";
    meta.textContent =
      "当前规则版本：" +
      verLabel +
      " ｜ 状态：" +
      stateLabel +
      (rulesDirty ? " ｜ 有未保存草稿" : "") +
      (rulesDirty && draftBaseVersion !== rulesVersion ? " ｜ 服务端已有更新，请先备份草稿，再恢复最新版本合并" : "");
    if (!rulesDirty && hint.textContent === "有未保存更改") {
      hint.textContent = "";
    }
  }

  function syncRulesEditorFromServer(force) {
    if (rulesDirty && !force) {
      updateRulesControls();
      return;
    }
    document.getElementById("rules-allow").value = (
      serverRules.extraAllowedUaPrefixes || []
    ).join("\n");
    document.getElementById("rules-block").value = (
      serverRules.extraBlockedUaPrefixes || []
    ).join("\n");
    draftBaseVersion = rulesVersion;
    rulesDirty = false;
    updateRulesControls();
  }

  function renderHealth(health) {
    const h = health || {};
    const healthBadge = document.getElementById("health-badge");
    const hasWarn =
      h.rulesLoadState === "failed" ||
      h.rulesLoadState === "stale" ||
      (h.accountLookupFail || 0) > 0 ||
      (h.missingContextCount || 0) > 0 ||
      (h.auditWriteFailures || 0) > 0;

    if (h.rulesLoadState === "failed") {
      healthBadge.className = "badge badge-danger";
      healthBadge.textContent = "健康告警：动态规则加载失败";
    } else if (hasWarn) {
      healthBadge.className = "badge badge-warn";
      healthBadge.textContent = "健康告警：存在异常计数";
    } else {
      healthBadge.className = "badge badge-ok";
      healthBadge.textContent = "运行健康正常";
    }

    const tags = document.getElementById("health-tags");
    tags.replaceChildren();
    tags.appendChild(
      makeTag(
        "动态规则状态: " + (h.rulesLoadState || "unknown"),
        h.rulesLoadState === "failed"
          ? "danger"
          : h.rulesLoadState === "stale"
            ? "warn"
            : ""
      )
    );
    tags.appendChild(
      makeTag(
        "账号查询成功/失败: " +
          (h.accountLookupOk || 0) +
          " / " +
          (h.accountLookupFail || 0),
        (h.accountLookupFail || 0) > 0 ? "warn" : ""
      )
    );
    tags.appendChild(
      makeTag(
        "未知账号次数: " + (h.unknownAccountCount || 0),
        (h.unknownAccountCount || 0) > 0 ? "warn" : ""
      )
    );
    tags.appendChild(
      makeTag(
        "原始头快照缺失: " + (h.missingContextCount || 0),
        (h.missingContextCount || 0) > 0 ? "warn" : ""
      )
    );
    tags.appendChild(
      makeTag(
        "审计写入失败/合并跳过: " +
          (h.auditWriteFailures || 0) +
          " / " +
          (h.auditDroppedPersists || 0),
        (h.auditWriteFailures || 0) > 0 ? "warn" : ""
      )
    );
    tags.appendChild(
      makeTag(
        "宿主日志丢弃: " + (h.logDroppedCount || 0),
        (h.logDroppedCount || 0) > 0 ? "warn" : ""
      )
    );
    tags.appendChild(
      makeTag("最近审计落盘: " + formatTime(h.lastAuditPersistMs), "")
    );
  }

  function renderAudit(audit) {
    const a = audit || {};
    document.getElementById("stat-checked").textContent = String(a.totalChecked || 0);
    document.getElementById("stat-allowed").textContent = String(a.totalAllowed || 0);
    document.getElementById("stat-blocked").textContent = String(a.totalBlocked || 0);
    document.getElementById("stat-dryrun").textContent = String(a.totalDryRun || 0);
    renderAuditTable(a.recent || []);
  }

  function acceptRules(data, force) {
    serverRules = data.rules || { extraAllowedUaPrefixes: [], extraBlockedUaPrefixes: [] };
    rulesVersion = data.rulesVersion ?? null;
    rulesLoadState = data.rulesLoadState || "ready";
    rulesLoaded = true;
    syncRulesEditorFromServer(force);
  }

  function renderOverview(data, options) {
    const opts = options || {};
    const cfg = data.config || {};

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

    const policyTags = document.getElementById("policy-tags");
    policyTags.replaceChildren();
    policyTags.appendChild(makeTag("受保护渠道: openai（固定）"));
    policyTags.appendChild(makeTag("仅限 OpenAI OAuth 账号"));
    policyTags.appendChild(makeTag("Desktop: " + (cfg.allowDesktop ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("CLI/TUI: " + (cfg.allowCli ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("IDE(VSCode): " + (cfg.allowIde ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("SDK/Exec: " + (cfg.allowSdk ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("Remote: " + (cfg.allowRemote ? "放行" : "禁止")));
    policyTags.appendChild(makeTag("严格版本校验: " + (cfg.strictMode ? "开启" : "关闭")));
    policyTags.appendChild(
      makeTag("/v1/chat/completions: " + (cfg.blockChatCompletions ? "禁止" : "按客户端判断"))
    );
    policyTags.appendChild(makeTag("未知账号：告警并放行"));
    policyTags.appendChild(makeTag("拒绝动作: 宿主原生 HTTP 403 policy_denied"));

    acceptRules(data, false);

    renderAudit(data.audit);
    renderHealth(data.health);

    if (data.rulesLastError && !opts.preserveBanner) {
      showBanner("warn", "动态规则状态异常：" + data.rulesLastError);
    }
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
      tdKey.textContent = item.accountId
        ? (item.clientKeyId || "—") + " / " + item.accountId
        : item.clientKeyId || "—";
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
      const suggested = suggestSafePrefix(item.userAgent);
      if (suggested) {
        for (const [field, label] of [["rules-allow", "白名单"], ["rules-block", "黑名单"]]) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn-inline";
          btn.textContent = "填入" + label;
          btn.addEventListener("click", () => stagePrefix(suggested, field, label));
          tdOp.appendChild(btn);
        }
      } else {
        tdOp.textContent = "—";
      }
      tr.appendChild(tdOp);

      tbody.appendChild(tr);
    }
  }

  /**
   * Extract a safe UA prefix (preserving product spaces before '/', e.g. "Codex Desktop/"),
   * and refusing overly broad tokens such as bare "Codex" or "Mozilla/".
   */
  function suggestSafePrefix(ua) {
    if (!ua) return "";
    const trimmed = ua.trim();
    if (!trimmed) return "";
    const slashIdx = trimmed.indexOf("/");
    let candidate = "";
    if (slashIdx > 0 && slashIdx <= 48) {
      candidate = trimmed.slice(0, slashIdx + 1);
    } else {
      const parenIdx = trimmed.indexOf("(");
      candidate = (parenIdx > 0 ? trimmed.slice(0, parenIdx) : trimmed)
        .trim()
        .slice(0, 48);
    }
    const lower = candidate.trim().toLowerCase();
    if (lower.length < 4 || BROAD_PREFIXES.has(lower)) {
      return "";
    }
    return candidate;
  }

  function parseLines(text) {
    return text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }

  function stagePrefix(prefix, field, label) {
    const textarea = document.getElementById(field);
    const lines = parseLines(textarea.value);
    if (lines.some((x) => x.toLowerCase() === prefix.toLowerCase())) {
      showBanner("success", "该前缀已在" + label + "草稿中：" + prefix);
      return;
    }
    lines.push(prefix);
    textarea.value = lines.join("\n");
    editRevision++;
    rulesDirty = true;
    updateRulesControls();
    document.getElementById("rules-hint").textContent = "有未保存更改";
    showBanner("warn", "已将「" + prefix + "」填入" + label + "草稿，请核对后点击「保存动态规则」生效");
    textarea.focus();
  }

  async function loadOverview(options) {
    const opts = options || {};
    const seq = ++overviewSeq;
    if (!opts.preserveBanner) {
      showBanner("", "");
    }
    try {
      const data = await apiRequest("GET", "api/overview");
      if (seq !== overviewSeq) return;
      renderOverview(data, opts);
    } catch (err) {
      if (seq !== overviewSeq) return;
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
    if (action === "allowed" || action.startsWith("bypassed_")) {
      badge.className = "badge badge-ok";
      badge.textContent = "判定：放行（" + (data.scopeReason || action) + "）";
    } else if (action === "dry_run") {
      badge.className = "badge badge-warn";
      badge.textContent = "判定：影子命中（记录但放行）";
    } else {
      badge.className = "badge badge-danger";
      badge.textContent = "判定：拦截（HTTP 403 policy_denied）";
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
    document.getElementById("btn-refresh").addEventListener("click", () => {
      loadOverview({ preserveBanner: false });
    });

    const markDirty = () => {
      editRevision++;
      rulesDirty = true;
      document.getElementById("rules-hint").textContent = "有未保存更改";
      updateRulesControls();
    };
    document.getElementById("rules-allow").addEventListener("input", markDirty);
    document.getElementById("rules-block").addEventListener("input", markDirty);

    document.getElementById("btn-discard-rules").addEventListener("click", () => {
      syncRulesEditorFromServer(true);
      document.getElementById("rules-hint").textContent = "已恢复为服务端版本";
    });

    document.getElementById("btn-reload-rules").addEventListener("click", async () => {
      try {
        const seq = ++overviewSeq;
        const res = await apiRequest("POST", "api/rules/reload", {});
        if (seq !== overviewSeq) return;
        acceptRules(res, false);
        if (res.rulesLastError) {
          showBanner("warn", "重载完成但状态异常：" + res.rulesLastError);
        } else {
          showBanner("success", "已重新加载最新服务端规则");
        }
      } catch (err) {
        showBanner("error", err.message || String(err));
      }
    });

    document.querySelectorAll(".btn-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = PRESETS[btn.dataset.preset];
        if (!preset) return;
        document.getElementById("sim-provider").value = preset.provider;
        document.getElementById("sim-account-kind").value = preset.accountKind;
        document.getElementById("sim-operation").value = preset.operation;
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
          provider: document.getElementById("sim-provider").value,
          accountKind: document.getElementById("sim-account-kind").value,
          operation: document.getElementById("sim-operation").value,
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
      if (saving || btn.disabled) return;
      saving = true;
      ++overviewSeq;
      const submittedRevision = editRevision;
      updateRulesControls();
      hint.textContent = "保存中…";
      try {
        const res = await apiRequest("POST", "api/rules", {
          expectedVersion: draftBaseVersion,
          extraAllowedUaPrefixes: parseLines(document.getElementById("rules-allow").value),
          extraBlockedUaPrefixes: parseLines(document.getElementById("rules-block").value),
        });
        const edited = submittedRevision !== editRevision;
        acceptRules(res, !edited);
        draftBaseVersion = rulesVersion;
        hint.textContent = edited ? "有未保存更改" : "已保存（v" + rulesVersion + "）";
        showBanner("success", edited ? "提交时的规则已保存，后续编辑仍在草稿中" : "动态白黑名单已保存并实时生效");
      } catch (err) {
        hint.textContent = err.status === 409 ? "版本冲突，草稿已保留" : "";
        showBanner("error", err.message || String(err));
      } finally {
        saving = false;
        updateRulesControls();
      }
    });

    document.getElementById("btn-clear-audit").addEventListener("click", async () => {
      try {
        const res = await apiRequest("POST", "api/audit/clear", {});
        renderAudit(res.audit);
        if (res.health) {
          renderHealth(res.health);
        }
        showBanner("success", "审计记录已清空");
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
        const nextTheme =
          event && event.detail && typeof event.detail === "object"
            ? event.detail.theme
            : event && event.detail
              ? event.detail
              : host.theme;
        applyTheme(nextTheme);
      });
    } catch (err) {
      showBanner("error", err.message || String(err));
      return;
    }
    bindEvents();
    loadOverview();
  });
})();
