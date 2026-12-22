(() => {
  const REASON_LABELS = {
    allowed_codex_client: "符合 Codex 客户端特征",
    missing_request_context: "缺少入口请求头",
    allowed_custom_ua: "命中自定义白名单",
    unrecognized_client: "未识别的客户端",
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
    document.documentElement.dataset.theme =
      value === "dark" ? "dark" : "light";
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
  const $ = (id) => document.getElementById(id);
  const all = (selector) => [...document.querySelectorAll(selector)];
  const node = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const clients = [
    ["allowDesktop", "Desktop", "Codex 桌面应用"],
    ["allowCli", "CLI / TUI", "终端、App Server 和 MCP Server"],
    ["allowIde", "IDE", "VS Code 扩展"],
    ["allowRemote", "Remote", "ChatGPT 远程控制"],
    ["allowSdk", "SDK / Exec", "SDK 与非交互式执行"],
  ];
  const advanced = [
    ["strictMode", "严格校验版本", "要求客户端提供有效的语义化版本号"],
    [
      "allowRemoteWithoutVersion",
      "允许远程客户端省略版本",
      "仅在严格校验且允许 Remote 时生效",
    ],
    [
      "blockChatCompletions",
      "禁止 Chat Completions",
      "适用于 /v1/chat/completions",
    ],
    ["logRejections", "记录到宿主日志", "仅发送命中原因和客户端类别"],
  ];
  const fields = [...clients, ...advanced];
  const modes = {
    off: ["已暂停", "暂停检查和记录，由 CPR 正常调度"],
    shadow: ["影子观察", "记录命中，所有请求照常转发"],
    enforce: ["正式拦截", "违规请求排除 OAuth 候选，仅剩受保护账号时拒绝请求"],
  };
  const mode = (c) => (!c.enabled ? "off" : c.dryRun ? "shadow" : "enforce");
  const lines = (id) =>
    $(id)
      .value.split(/\r?\n/)
      .map((x) => x.trim())
      .filter(Boolean);
  const format = (n) => Number(n).toLocaleString("zh-CN");
  const stamp = (n) =>
    n ? new Date(n).toLocaleString("zh-CN", { hour12: false }) : "—";
  const post = (name, data = {}) => apiRequest("POST", "api/" + name, data);
  let state,
    original,
    busy = false,
    page = 0;
  const pageSize = 8;
  function notify(text, error = false) {
    $("notice").textContent = text;
    $("notice").hidden = !text;
    $("notice").className = error ? "error" : "";
  }
  function lock(value) {
    busy = value;
    for (const el of all(
      "main button, main input, main textarea, main select",
    )) {
      if (value) {
        el.dataset.lock = String(el.disabled);
        el.disabled = true;
      } else if (el.dataset.lock != null) {
        el.disabled = el.dataset.lock === "true";
        delete el.dataset.lock;
      }
    }
  }
  async function action(work) {
    if (busy) return;
    notify("");
    lock(true);
    try {
      await work();
    } catch (err) {
      notify(err.message || "操作失败，请重试", true);
      if (err.status === 409) $("dirty").textContent = "存在新版本，草稿已保留";
    } finally {
      lock(false);
      if (state) {
        $("edit").disabled = state.rulesLoadState !== "ready";
        $("clear").disabled = !state.audit.totalChecked;
        if (!$("editor").hidden) dirty();
      }
    }
  }
  function confirmAction(title, impact, cta, fn) {
    $("question").textContent = title;
    $("impact").textContent = impact;
    $("yes").textContent = cta;
    $("yes").onclick = () => {
      $("confirm").close();
      fn();
    };
    $("no").onclick = () => $("confirm").close();
    $("confirm").showModal();
    $("no").focus();
  }
  function showPanel(id) {
    for (const b of all("[data-panel]")) {
      const selected = b.dataset.panel === id;
      b.setAttribute("aria-pressed", String(selected));
      $(b.dataset.panel).hidden = !selected;
    }
  }
  function addSwitch(parent, [id, name, hint]) {
    const row = node("label", null, "setting");
    const nameEl = node("span", name);
    nameEl.append(node("small", hint));
    const input = node("input");
    input.id = id;
    input.type = "checkbox";
    input.setAttribute("role", "switch");
    input.setAttribute("aria-label", name);
    row.append(nameEl, input);
    $(parent).append(row);
  }
  function draft() {
    const value = document.querySelector('input[name="mode"]:checked').value;
    const config = {
      enabled: value !== "off",
      dryRun: value !== "enforce",
      missingContextPolicy: $("missingContextPolicy").value,
      extraAllowedUaPrefixes: lines("staticAllow"),
      blockedUaPrefixes: lines("blockedUaPrefixes"),
    };
    for (const [key] of fields) config[key] = $(key).checked;
    const rules = {
      extraAllowedUaPrefixes: lines("extraAllowedUaPrefixes"),
      extraBlockedUaPrefixes: lines("extraBlockedUaPrefixes"),
    };
    return { expectedVersion: state.rulesVersion, config, rules };
  }
  function dirty() {
    const data = draft(),
      changed = JSON.stringify(data) !== original;
    $("save").disabled = busy || !changed || state.rulesLoadState !== "ready";
    $("modeHelp").textContent = modes[mode(data.config)][1];
    $("modeHelp").className = mode(data.config) === "enforce" ? "warn" : "";
    $("allowRemoteWithoutVersion").disabled =
      busy || !data.config.allowRemote || !data.config.strictMode;
    $("dirty").textContent = changed ? "有未保存的更改" : "";
  }
  function edit(prefix) {
    const c = state.config;
    notify("");
    $("editor").hidden = false;
    $("home").hidden = true;
    $("restore").hidden = state.rulesVersion == null || !state.initialConfig;
    $("revision").textContent =
      state.rulesVersion == null
        ? "沿用宿主初始配置，保存后以本页为准"
        : "策略版本 " + state.rulesVersion + " · 本页配置优先";
    for (const [key] of fields) $(key).checked = c[key];
    $("missingContextPolicy").value = c.missingContextPolicy;
    for (const key of ["extraAllowedUaPrefixes", "extraBlockedUaPrefixes"])
      $(key).value = state.rules[key].join("\n");
    $("staticAllow").value = c.extraAllowedUaPrefixes.join("\n");
    $("blockedUaPrefixes").value = c.blockedUaPrefixes.join("\n");
    $("staticRules").open = !!(
      c.extraAllowedUaPrefixes.length + c.blockedUaPrefixes.length
    );
    document.querySelector('[name="mode"][value="' + mode(c) + '"]').checked =
      true;
    original = JSON.stringify(draft());
    showPanel(prefix ? "lists" : "access");
    if (prefix) {
      const values = lines("extraAllowedUaPrefixes");
      if (!values.includes(prefix)) values.push(prefix);
      $("extraAllowedUaPrefixes").value = values.join("\n");
      $("extraAllowedUaPrefixes").focus();
    } else $("cancel").focus();
    dirty();
  }
  function back() {
    $("editor").hidden = true;
    $("home").hidden = false;
    $("edit").focus();
  }
  function save() {
    const data = draft();
    const submit = () =>
      action(async () => {
        const reply = await post("policy", data);
        Object.assign(state, reply);
        render();
        back();
        notify("策略已保存并生效");
      });
    if (mode(data.config) === "enforce") {
      confirmAction(
        "应用正式拦截策略？",
        "命中规则的请求将无法使用受保护的 OAuth 账号，可能收到 403",
        "确认拦截",
        submit,
      );
    } else submit();
  }
  function renderAudit() {
    const audit = state.audit,
      target = $("audit"),
      filter = $("filter").value;
    const rows = audit.recent.filter((row) => !filter || row.action === filter);
    target.replaceChildren();
    $("auditFoot").hidden = !rows.length;
    page = Math.max(0, Math.min(page, Math.ceil(rows.length / pageSize) - 1));
    const foot = $("auditFoot");
    foot.replaceChildren(
      node("span", "共 " + rows.length + " 条 · 保留最近 100 条命中"),
    );
    if (rows.length > pageSize) {
      const nav = node("div", null, "actions");
      for (const [step, label] of [
        [-1, "上一页"],
        [1, "下一页"],
      ]) {
        const b = node("button", label, "quiet");
        b.disabled =
          step < 0 ? page === 0 : (page + 1) * pageSize >= rows.length;
        b.onclick = () => {
          page += step;
          renderAudit();
        };
        if (step === 1) nav.append(node("span", String(page + 1)));
        nav.append(b);
      }
      foot.append(nav);
    }
    if (!rows.length) {
      const box = node("div", null, "empty");
      box.append(
        node("strong", filter ? "没有符合筛选条件的记录" : "暂无命中记录"),
        node(
          "p",
          filter
            ? "选择全部记录查看其他结果"
            : "仅显示影子命中和策略拒绝的请求",
        ),
      );
      target.append(box);
    }
    for (const r of rows.slice(page * pageSize, (page + 1) * pageSize)) {
      const wrap = node("details", null, "event"),
        head = node("summary");
      const blocked = r.action === "blocked";
      head.append(
        node(
          "span",
          blocked ? "策略拒绝" : "影子命中",
          blocked ? "danger" : "warn",
        ),
        node("span", REASON_LABELS[r.reason] || r.reason),
        node("span", r.model || "—", "model"),
        node("time", stamp(r.timestampMs)),
      );
      const more = node("div", null, "details");
      more.append(
        node("code", r.userAgent || "未提供 User-Agent"),
        node(
          "p",
          [r.endpoint, r.originator, r.clientKeyId, r.accountId]
            .filter(Boolean)
            .join(" · "),
        ),
      );
      const prefix = suggestSafePrefix(r.userAgent);
      if (
        prefix &&
        r.reason === "unrecognized_client" &&
        state.rulesLoadState === "ready"
      ) {
        const add = node("button", "添加到放行草稿", "quiet");
        add.onclick = () => edit(prefix);
        more.append(add);
      }
      wrap.append(head, more);
      target.append(wrap);
    }
  }
  function render() {
    const c = state.config,
      h = state.health,
      m = mode(c);
    $("result").textContent = "";
    $("mode").textContent = modes[m][0];
    $("scope").textContent = "OpenAI OAuth · " + modes[m][1];
    $("summary").replaceChildren(
      ...clients.map(([key, label]) => {
        const item = node("span", label, c[key] ? "allowed" : "muted");
        item.prepend(node("b", c[key] ? "✓" : "–"));
        item.setAttribute("aria-label", label + (c[key] ? " 允许" : " 禁用"));
        return item;
      }),
    );
    for (const key of Object.keys(state.audit))
      if ($(key)) $(key).textContent = format(state.audit[key]);
    const warning =
      state.rulesLoadState !== "ready" ||
      h.accountLookupFail ||
      h.missingContextCount ||
      h.auditWriteFailures ||
      h.logDroppedCount;
    $("health").textContent = warning ? "需要检查" : "正常";
    $("health").className = warning ? "warn" : "ok";
    const stats = [
      [
        "策略来源",
        state.rulesVersion == null
          ? "宿主初始配置"
          : "页面策略 v" + state.rulesVersion,
      ],
      ["账号查询成功 / 失败", h.accountLookupOk + " / " + h.accountLookupFail],
      ["未知账号", h.unknownAccountCount],
      ["缺少请求头", h.missingContextCount],
      ["混合池过滤次数", h.filteredSchedules],
      ["审计写入失败", h.auditWriteFailures],
      ["合并写入跳过", h.auditDroppedPersists],
      ["宿主日志丢弃", h.logDroppedCount],
      ["最近写入", stamp(h.lastAuditPersistMs)],
    ];
    $("stats").replaceChildren(
      ...stats.map(([label, value]) => {
        const d = node("div");
        d.append(node("dt", label), node("dd", value));
        return d;
      }),
    );
    $("healthNote").textContent =
      state.rulesLastError ||
      "诊断计数从本次启动开始，累计受检包含升级前的历史统计";
    if (state.rulesLoadState !== "ready") {
      $("diagnostics").open = true;
      notify("策略读取异常，当前委托 CPR 调度，请刷新后重试", true);
    }
    renderAudit();
  }
  async function refresh() {
    const next = await apiRequest("GET", "api/overview");
    page = 0;
    state = next;
    render();
  }
  function maybeDiscard(fn) {
    if (JSON.stringify(draft()) === original) fn();
    else
      confirmAction(
        "放弃未保存的更改？",
        "已保存的策略不受影响",
        "放弃更改",
        fn,
      );
  }
  function init() {
    applyTheme(getHost().theme);
    window.addEventListener("codex-proxy-themechange", (event) =>
      applyTheme(event.detail?.theme ?? getHost().theme),
    );
    clients.forEach((item) => addSwitch("access", item));
    advanced.forEach((item) => addSwitch("checks", item));
    for (const b of all("[data-panel]"))
      b.onclick = () => showPanel(b.dataset.panel);
    $("edit").onclick = () => edit();
    $("refresh").onclick = () => action(refresh);
    $("editor").oninput = dirty;
    $("save").onclick = save;
    $("restore").onclick = () => {
      const next = mode(state.initialConfig);
      confirmAction(
        "恢复宿主配置？",
        "将永久删除本页保存的策略并丢弃草稿，恢复宿主配置和原有前缀规则。恢复后为" +
          modes[next][0] +
          "，" +
          modes[next][1] +
          "。审计记录保留。",
        next === "enforce" ? "恢复并正式拦截" : "确认恢复",
        () =>
          action(async () => {
            const reply = await post("policy/restore", {
              expectedVersion: state.rulesVersion,
            });
            Object.assign(state, reply);
            render();
            back();
            notify("已恢复宿主配置");
          }),
      );
    };
    $("cancel").onclick = () =>
      maybeDiscard(() => {
        notify("");
        back();
      });
    $("reload").onclick = () =>
      maybeDiscard(() =>
        action(async () => {
          await post("rules/reload");
          await refresh();
          if (state.rulesLoadState === "ready") edit();
        }),
      );
    $("filter").onchange = () => {
      page = 0;
      if (state) renderAudit();
    };
    $("clear").onclick = () =>
      confirmAction(
        "清空审计记录？",
        "累计统计和最近命中将一并清空，策略不会改变",
        "清空审计",
        () =>
          action(async () => {
            Object.assign(state, await post("audit/clear"));
            render();
            notify("已清空审计");
          }),
      );
    const labels = ["Desktop", "CLI", "TUI", "Remote", "SDK", "裸 UA", "curl"];
    Object.values(PRESETS).forEach((example, index) => {
      const item = node("button", labels[index]);
      item.onclick = () => {
        for (const [key, value] of Object.entries(example))
          $(key).value = value;
        $("result").textContent = "";
      };
      $("presets").append(item);
    });
    $("toolsSim").oninput = () => {
      $("result").textContent = "";
    };
    $("test").onclick = () =>
      action(async () => {
        const body = {};
        for (const key of Object.keys(PRESETS.cli)) body[key] = $(key).value;
        body.userAgent = body.ua;
        body.xClientName = body.xclient;
        delete body.ua;
        delete body.xclient;
        const reply = await post("simulate", body);
        const r = reply.result;
        $("result").textContent = [
          reply.scopeReason,
          r.clientName,
          r.version,
          REASON_LABELS[r.reason],
        ]
          .filter(Boolean)
          .join(" · ");
      });
    $("presets").firstChild.click();
    action(refresh);
  }
  try {
    init();
  } catch (err) {
    notify(err.message, true);
  }
})();
