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
    sdk_client_disabled: "已禁用 Codex SDK",
    exec_client_disabled: "已禁用 Exec",
    app_server_client_disabled: "已禁用独立 App Server",
    mcp_client_disabled: "已禁用 MCP Server",
    core_too_old: "引擎版本过低",
    core_too_new: "引擎版本过高",
    core_version_missing: "未识别引擎版本",
    blocked_pair: "命中组合禁止规则",
    missing_fingerprint: "请求头指纹不完整",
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
    ["allowCli", "CLI / TUI", "交互式终端"],
    ["allowIde", "IDE", "VS Code 与 Copilot 集成"],
    ["allowRemote", "Remote", "ChatGPT 远程控制"],
    ["allowExec", "Exec", "非交互式命令与自动化"],
    ["allowSdk", "SDK", "TypeScript 与 Python"],
    ["allowAppServer", "App Server", "独立 App Server 与其 SDK"],
    ["allowMcp", "MCP Server", "Codex MCP 服务"],
  ];
  const signals = [
    ["requireCodexHeader", "Codex 标识", "x-codex- 前缀"],
    ["requireSession", "会话标识", "session-id 或 session_id"],
    ["requireThread", "线程标识", "thread-id 或 thread_id"],
  ];
  const pairKeys = ["allowPairs", "denyPairs"],
    listKeys = [...pairKeys, "clientKeyIds", "fingerprintRules"],
    scopeNames = {
      all: "全部 Key",
      include: "仅选中的 Key",
      exclude: "排除选中的 Key",
    },
    scalarKeys = ["keyScope", "fingerprintMode", "minCore", "maxCore"];
  const fpNames = { observe: "仅观察", enforce: "按策略处理", off: "关闭" };
  const advanced = [
    [
      "observeUnknown",
      "未识别客户端仅观察",
      "记录并放行，显式禁止和身份冲突仍按策略处理",
    ],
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
  const fields = [...clients, ...advanced, ...signals];
  const modes = {
    off: ["已暂停", "暂停检查和记录，由 CPR 正常调度"],
    shadow: ["影子观察", "只记录，不拦截"],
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
  const names = {
    desktop: "Desktop",
    cli: "CLI / TUI",
    ide: "IDE",
    remote: "Remote",
    sdk: "SDK",
    exec: "Exec",
    app_server: "App Server",
    mcp: "MCP Server",
    custom_allowlist: "自定义放行",
    unknown: "未识别",
  };
  const groups = [
    ["extraAllowedUaPrefixes", "放行前缀", 4],
    ["extraBlockedUaPrefixes", "禁止前缀", 2],
    ["staticAllow", "静态放行", 4],
    ["blockedUaPrefixes", "静态禁止", 2],
  ];
  const labels = {
    mode: "运行模式",
    keyScope: "生效范围",
    clientKeyIds: "指定 Key",
    fingerprintRules: "自定义指纹",
    fingerprintMode: "指纹校验",
    minCore: "最低引擎版本",
    maxCore: "最高引擎版本",
    allowPairs: "组合放行",
    denyPairs: "组合禁止",
    missingContextPolicy: "入口请求头为空",
    ...Object.fromEntries([...groups, ...fields].map(([k, n]) => [k, n])),
  };
  let range = "session",
    conflict = false,
    mergePlan,
    received = 0;
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const override = () =>
    state.rulesVersion == null
      ? state.legacy
        ? "继承旧版策略"
        : "宿主初始配置"
      : "页面策略 v" + state.rulesVersion;
  async function action(work) {
    if (busy) return;
    notify("");
    lock(true);
    try {
      await work();
    } catch (e) {
      notify(e.message || "操作失败，请重试", true);
      if (e.status === 409 && !$("editor").hidden) {
        conflict = true;
        mergePlan = null;
        $("diff").replaceChildren();
        $("conflict").hidden = false;
        $("merge").textContent = "对比并合并";
        $("conflict").scrollIntoView({ block: "nearest" });
      }
    } finally {
      lock(false);
      if (state) {
        $("edit").disabled = state.rulesLoadState !== "ready";
        $("clear").disabled = !state.audit.totalChecked;

        if (!$("editor").hidden) dirty();
      }
    }
  }
  function confirmAction(title, impact, cta, fn, level = "danger") {
    $("assessment").replaceChildren();
    $("yes").className = level === "warn" ? "caution" : "destructive";
    $("question").textContent = title;
    $("impact").textContent = impact;
    $("yes").textContent = cta;
    $("yes").onclick = () => {
      $("confirm").close();
      fn();
    };
    $("no").onclick = () => $("confirm").close();
    $("no").disabled = false;
    $("yes").disabled = false;
    $("confirm").showModal();
    $("no").focus();
  }
  function showPanel(id) {
    if (id === "keys" && $("keyScope").value !== "all" && !loaded) loadKeys();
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
    for (const k of listKeys) config[k] = lines(k);
    for (const k of scalarKeys) config[k] = $(k).value.trim();
    const rules = {
      extraAllowedUaPrefixes: lines("extraAllowedUaPrefixes"),
      extraBlockedUaPrefixes: lines("extraBlockedUaPrefixes"),
    };
    return { expectedVersion: state.rulesVersion, config, rules };
  }
  function values({ config: c, rules: r }) {
    const result = {
      mode: mode(c),
      missingContextPolicy: c.missingContextPolicy,
      ...r,
      staticAllow: c.extraAllowedUaPrefixes,
      blockedUaPrefixes: c.blockedUaPrefixes,
    };
    for (const [k] of fields) result[k] = c[k];
    for (const k of listKeys) result[k] = c[k] || [];
    for (const k of scalarKeys) result[k] = c[k] ?? "";
    return result;
  }
  function describe(k, v) {
    if (k === "keyScope") return scopeNames[v];
    if (k === "fingerprintMode") return fpNames[v];
    if (k === "minCore" || k === "maxCore") return v || "不限制";
    if (k === "mode") return modes[v][0];
    if (k === "missingContextPolicy")
      return v === "block" ? "按违规处理" : "放行并告警";
    if (k === "clientKeyIds")
      return v.map((id) => keyOptions.get(id)?.name || id).join("、") || "无";
    if (Array.isArray(v)) return v.join("、") || "无";
    return v ? "开启" : "关闭";
  }
  const changes = (from, to) =>
    Object.keys(labels).filter((k) => !equal(from[k], to[k]));
  const rangeName = () =>
    ({ session: "本次启动", day: "最近 24 小时", history: "历史累计" })[range];
  const keyOptions = new Map();
  let cursor = null,
    loaded = false,
    loading = false;
  function renderKeys() {
    const q = $("searchKeys").value.trim().toLowerCase(),
      selected = new Set(lines("clientKeyIds"));
    const list = $("choices");
    list.replaceChildren();
    const options = new Map(keyOptions);
    for (const id of selected) if (!options.has(id)) options.set(id, { id });
    for (const { id, name, enabled } of options.values()) {
      if (![id, name || ""].some((s) => s.toLowerCase().includes(q))) continue;
      const label = node("label"),
        box = node("input"),
        span = node(
          "span",
          (name || id) + (enabled === false ? " · 已停用" : ""),
        );
      box.type = "checkbox";
      box.value = id;
      box.checked = selected.has(id);
      box.oninput = () => {
        const ids = new Set(lines("clientKeyIds"));
        if (box.checked) ids.add(id);
        else ids.delete(id);
        $("clientKeyIds").value = [...ids].join("\n");
      };
      if (name) span.append(node("small", id));
      label.append(box, span);
      list.append(label);
    }
    if (!list.childElementCount && loaded)
      list.append(node("p", "没有匹配的客户端 Key"));
  }
  async function loadKeys() {
    if (loading) return;
    const button = $("loadKeys");
    loading = true;
    button.disabled = true;
    button.textContent = "正在加载…";
    try {
      const data = await post("keys", { cursor });
      for (const a of data.keys) {
        if (!keyOptions.has(a.id))
          $("simKey").add(
            new Option(
              (a.name || "未命名") +
                " · " +
                a.id.slice(-8) +
                (a.enabled ? "" : " · 已停用"),
              a.id,
            ),
          );
        keyOptions.set(a.id, a);
      }
      cursor = data.nextCursor;
      loaded = true;
      renderKeys();
      button.textContent = "加载更多";
      button.hidden = !cursor;
      $("simMore").hidden = !cursor;
      $("simMore").textContent = "加载更多 Key";
    } catch {
      button.textContent = "加载失败，点击重试";
      $("simMore").hidden = false;
      $("simMore").textContent = "重试加载 Key";
    } finally {
      loading = false;
      button.disabled = false;
    }
  }
  function validate() {
    let count = 0;
    const entries = [],
      errors = {},
      encoder = new TextEncoder();
    const issue = (row, message, warn = false) => {
      if (!warn) count++;
      errors[row.id].push({
        text: "第 " + row.line + " 行 · " + message,
        warn,
      });
    };
    for (const [id, , min] of groups) {
      errors[id] = [];
      let n = 0;
      $(id)
        .value.split(/\r?\n/)
        .forEach((raw, i) => {
          const v = raw.trim();
          if (!v) return;
          n++;
          const row = {
            id,
            line: i + 1,
            allow: min === 4,
            v: v.replace(/[A-Z]/g, (c) => c.toLowerCase()),
          };
          const size = encoder.encode(v).length;
          if (n > 64) issue(row, "超过 64 条上限");
          else if (/[\u0000-\u001f\u007f-\u009f]/.test(raw))
            issue(row, "含控制字符");
          else if (size < min || size > 128)
            issue(row, "需要 " + min + "–128 字节");
          else if (row.allow && BROAD_PREFIXES.has(row.v))
            issue(row, "范围过宽，请写明产品前缀");
          else {
            const dup = entries.find(
              (x) => x.v === row.v && x.allow === row.allow,
            );
            if (dup)
              issue(row, "与" + labels[dup.id] + "第 " + dup.line + " 行重复");
            else entries.push(row);
          }
        });
      $(id + "Count").textContent = n + " / 64 · 每条 " + min + "–128 字节";
    }
    for (const row of entries.filter((x) => x.allow)) {
      const match = entries.find(
        (b) => !b.allow && (row.v.startsWith(b.v) || b.v.startsWith(row.v)),
      );
      if (match)
        issue(
          row,
          (row.v.startsWith(match.v) ? "完全被覆盖" : "部分重叠") +
            "，" +
            labels[match.id] +
            "第 " +
            match.line +
            " 行优先",
          true,
        );
    }
    for (const [id] of groups) {
      $(id).setAttribute(
        "aria-invalid",
        String(errors[id].some((e) => !e.warn)),
      );
      $(id + "Error").replaceChildren(
        ...errors[id]
          .slice(0, 4)
          .map((e) => node("small", e.text, e.warn ? "warn" : "danger")),
      );
    }
    $("staticTitle").textContent =
      "静态前缀 · 放行 " +
      lines("staticAllow").length +
      " / 禁止 " +
      lines("blockedUaPrefixes").length;
    const extra = [];
    const [min, max] = ["minCore", "maxCore"].map((k) => $(k).value.trim());
    const valid = (v) =>
      !v ||
      (/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v) &&
        v.split(".").every((x) => BigInt(x) <= 18446744073709551615n));
    const cmp = (a, b) =>
      a
        .split(".")
        .map((x, i) => BigInt(x) - BigInt(b.split(".")[i]))
        .find((n) => n !== 0n);
    const ids = lines("clientKeyIds"),
      scoped = $("keyScope").value !== "all";
    $("selection").hidden = !scoped;
    $("missingContextPolicy").closest("label").hidden = scoped;
    $("allowRemoteWithoutVersion").closest("label").hidden =
      !$("strictMode").checked || !$("allowRemote").checked;
    $("selectedCount").textContent = "已选 " + new Set(ids).size + " 个";
    const scopeError =
      scoped && !ids.length
        ? "请选择至少一个客户端 Key"
        : ids.length > 256 || ids.some((id) => !/^key_[a-f0-9]{32}$/i.test(id))
          ? "请选择有效的客户端 Key，最多 256 个"
          : "";
    $("scopeError").textContent = scopeError;
    if (scopeError) extra.push(["keys", "searchKeys"]);
    const custom = lines("fingerprintRules");
    const broken = custom.findIndex((rule) => {
      const parts = rule.toLowerCase().split(":");
      return (
        rule.length > 256 ||
        /[^\x20-\x7e]/.test(rule) ||
        parts.length > 2 ||
        (parts.length === 2 &&
          parts[0].split(",").some((s) => !Object.hasOwn(names, s.trim()))) ||
        parts.at(-1).split("|").length > 8 ||
        parts
          .at(-1)
          .split("|")
          .some(
            (v) =>
              !/^(?:[a-z0-9_-]{1,128}|[a-z0-9_-]{3,128}\*)$/i.test(v.trim()),
          )
      );
    });
    $("fpCount").textContent = custom.length ? custom.length + " 条" : "";
    const off = $("fingerprintMode").value === "off";
    $("signals").hidden = off;
    $("signalHelp").textContent = off
      ? "关闭后不再统计新样本"
      : "只检查请求头是否存在，不保存标识值。选中项需全部满足。";
    $("customFp").hidden = off && broken < 0 && custom.length <= 32;
    const msg =
      custom.length > 32
        ? "指纹规则最多 32 行"
        : broken >= 0
          ? "指纹规则第 " + (broken + 1) + " 行格式错误"
          : ![min, max].every(valid)
            ? "请填写三段数字，例如 0.179.0"
            : min && max && cmp(min, max) > 0n
              ? "最低版本不能高于最高版本"
              : !off && !custom.length && !signals.some(([k]) => $(k).checked)
                ? "请至少选择一项指纹或关闭验证"
                : "";
    $("verifyError").textContent = msg;
    if (msg)
      extra.push([
        "verification",
        broken >= 0 || custom.length > 32
          ? "fingerprintRules"
          : "fingerprintMode",
      ]);
    $("pairCount").textContent =
      "放行 " +
      lines("allowPairs").length +
      " · 禁止 " +
      lines("denyPairs").length;
    $("pairError").textContent = "";
    for (const k of pairKeys) {
      const allow = k === "allowPairs";
      const bad = lines(k).findIndex((line, i) => {
        const [origin, ...parts] = line.split("|").map((v) => v.trim());
        return (
          i >= 64 ||
          encoder.encode(line).length > 256 ||
          /[\x00-\x1f\x7f]/.test(line) ||
          !parts.length ||
          parts.length > 4 ||
          (!origin && !parts.some(Boolean)) ||
          (allow && !origin) ||
          parts.some(
            (v) => (allow || v) && encoder.encode(v).length < (allow ? 4 : 2),
          )
        );
      });
      if (bad >= 0) {
        extra.push(["lists", k]);
        $("pairError").textContent +=
          labels[k] + "第 " + (bad + 1) + " 条格式或长度无效 ";
      }
    }
    const warnings = Object.values(errors).flat().length - count;
    count += extra.length;
    $("errors").hidden = !(count || warnings);
    $("errors").textContent = count
      ? count + " 处配置错误"
      : warnings + " 处规则重叠";
    $("errors").className = count ? "danger quiet" : "warn quiet";
    $("errors").onclick = () => {
      if (extra.length) {
        const [panel, key] = extra[0];
        showPanel(panel);
        if (panel === "lists") $("paired").open = true;

        if (key === "fingerprintRules") $("customFp").open = true;
        $(key).focus();
        return;
      }
      showPanel("lists");
      const id = groups.find(([k]) =>
        errors[k].some((e) => !count || !e.warn),
      )[0];
      if ($("staticRules").contains($(id))) $("staticRules").open = true;
      $(id).focus();
    };
    return count;
  }
  function dirty() {
    const data = draft(),
      c = data.config,
      n = changes(values(state), values(data)).length,
      bad = validate();
    $("save").disabled =
      busy || !n || bad > 0 || conflict || state.rulesLoadState !== "ready";
    $("test").disabled = busy || bad > 0;
    $("modeHelp").textContent = modes[mode(c)][1];
    $("modeHelp").className = mode(c) === "enforce" ? "warn" : "";
    $("save").className = mode(c) === "enforce" ? "caution" : "primary";
    $("allowRemoteWithoutVersion").disabled =
      busy || !c.allowRemote || !c.strictMode;
    $("dirty").textContent = conflict
      ? "版本冲突 · 草稿已保留"
      : n
        ? n + " 项更改待保存"
        : "暂无更改";
    for (const [k] of clients)
      $(k + "State").textContent = c[k] ? "允许" : "禁用";
  }
  function fill(v) {
    for (const [k] of fields) $(k).checked = v[k];
    $("missingContextPolicy").value = v.missingContextPolicy;
    for (const k of scalarKeys) $(k).value = v[k];
    $("paired").open = !!(v.allowPairs.length + v.denyPairs.length);
    for (const k of listKeys) $(k).value = v[k].join("\n");
    for (const [k] of groups) $(k).value = v[k].join("\n");
    $("searchKeys").value = "";
    renderKeys();
    $("staticRules").hidden =
      !v.staticAllow.length && !v.blockedUaPrefixes.length;
    $("staticRules").open = !!(
      v.staticAllow.length + v.blockedUaPrefixes.length
    );
    document.querySelector('[name="mode"][value="' + v.mode + '"]').checked =
      true;
  }
  function bindSimulator(editing) {
    $("toolsSim").open = false;
    $(editing ? "draftSim" : "tools").append($("toolsSim"));
    $("simulationScope").textContent =
      (editing ? "使用当前未保存草稿" : "使用已保存的策略") +
      "，不发送推理请求，不写入审计";
    $("result").textContent = "";
    $("test").disabled = false;
    delete $("test").dataset.lock;
  }
  function edit(prefix) {
    conflict = false;
    mergePlan = null;
    $("conflict").hidden = true;
    $("diff").replaceChildren();
    notify("");
    $("editor").hidden = false;
    $("home").hidden = true;
    $("restore").hidden = state.rulesVersion == null || !state.initialConfig;
    $("revision").textContent =
      override() +
      (state.rulesVersion == null
        ? " · 首次保存后以本页为准"
        : " · 本页配置优先");
    bindSimulator(true);
    fill(values(state));
    original = JSON.stringify(draft());
    showPanel(prefix ? "lists" : "access");
    if (prefix) {
      const list = lines("extraAllowedUaPrefixes");
      if (!list.includes(prefix)) list.push(prefix);
      $("extraAllowedUaPrefixes").value = list.join("\n");
      $("extraAllowedUaPrefixes").focus();
    } else document.querySelector("[name=mode]:checked").focus();
    dirty();
  }
  function back() {
    $("editor").hidden = true;
    $("home").hidden = false;
    bindSimulator(false);
    $("edit").focus();
  }
  function merge() {
    if (!mergePlan)
      return action(async () => {
        await post("rules/reload");
        const next = await apiRequest("GET", "api/overview");
        if (next.rulesLoadState !== "ready")
          throw Error("读取最新策略失败，请重试");
        const before = values(state),
          mine = values(draft()),
          theirs = values(next);
        const selections = {};
        $("diff").replaceChildren();
        for (const k of changes(before, theirs)) {
          const line = node("div", null, "mergeRow");
          const both = !equal(mine[k], before[k]) && !equal(mine[k], theirs[k]);
          line.append(
            node("strong", labels[k]),
            node("p", "最新 · " + describe(k, theirs[k])),
          );
          if (both) {
            line.append(node("p", "草稿 · " + describe(k, mine[k])));
            const pick = node("select");
            pick.setAttribute("aria-label", labels[k] + "冲突处理");
            pick.add(new Option("请选择要保留的值", ""));
            pick.add(new Option("保留草稿", "draft"));
            pick.add(new Option("使用最新", "latest"));
            selections[k] = pick;
            line.append(pick);
          }
          $("diff").append(line);
        }
        $("diff").append(
          node("p", "未冲突的更改将自动合并，合并后请核对并保存"),
        );
        mergePlan = { next, selections };
        $("merge").textContent = "合并到草稿";
      });
    const { next, selections } = mergePlan,
      base = values(state),
      mine = values(draft()),
      result = values(next);
    for (const k of changes(base, mine)) {
      if (selections[k] && !selections[k].value) {
        selections[k].focus();
        notify("请选择保留的值", true);
        return;
      }
      if (selections[k]?.value !== "latest") result[k] = mine[k];
    }
    state = next;
    received = Date.now();
    render();
    edit();
    fill(result);
    dirty();
    notify("已合并到草稿，核对后再保存");
  }
  function save() {
    if ($("save").disabled) return;
    const data = draft();
    const submit = () =>
      action(async () => {
        const reply = await post("policy", data);
        Object.assign(state, reply);
        render();
        back();
        notify("策略已保存并生效");
      });
    if (mode(data.config) !== "enforce") return submit();
    return action(async () => {
      const live = await apiRequest("GET", "api/overview");
      if (live.rulesLoadState !== "ready") throw Error("策略尚未就绪");
      if (live.rulesVersion !== data.expectedVersion)
        throw Object.assign(Error("策略已在其他页面更新"), { status: 409 });
      confirmAction(
        "应用正式拦截策略？",
        "违规请求会排除 OpenAI OAuth 候选，仅剩受保护账号时返回 403",
        "确认拦截",
        submit,
        "warn",
      );
      const c = data.config,
        p = $("assessment"),
        day = live.insights?.day;
      const list = (b) =>
        clients
          .filter(([k]) => c[k] === b)
          .map(([, n]) => n)
          .join("、") || "无";
      p.append(
        node("strong", "允许 · " + list(true)),
        node(
          "p",
          "禁用 · " +
            list(false) +
            (c.observeUnknown
              ? "，未识别客户端仅观察"
              : "，未识别且未放行的客户端也受限"),
        ),
      );
      const before = values(live),
        after = values(data);
      for (const k of changes(before, after))
        p.append(
          node(
            "p",
            labels[k] +
              " · " +
              describe(k, before[k]) +
              " → " +
              describe(k, after[k]),
          ),
        );
      p.append(node("strong", "最近 24 小时 · 历史判定"));
      p.append(
        node(
          "p",
          day && live.insights.healthy && !live.insights.paused
            ? "受检 " +
                day.totalChecked +
                " · 影子命中 " +
                day.totalDryRun +
                " · 待复核 " +
                day.review +
                "\n自 " +
                stamp(Math.max(live.insights.dayStart, live.insights.since)) +
                " 起，未按草稿重算"
            : "分类统计不可用，建议暂缓启用",
          "warn",
        ),
      );
      if (!day?.totalChecked) p.append(node("p", "暂无可供判断的样本", "warn"));
    });
  }
  const selected = () => state.insights?.[range] || {};
  // Join public IDs to the current CPR directory in the management UI only.
  // A missing or unavailable name must never hide the audit or change attribution.
  let auditNames = new Map();
  const auditId = (r) =>
    /^key_[0-9a-f]{32}$/i.test(r.clientKeyId || "") ? r.clientKeyId : "";
  const shortId = (id) => (id ? "…" + id.slice(-8) : "");
  const keyLabel = (id) =>
    id
      ? (auditNames.get(id)?.name || "Key") + " · " + shortId(id)
      : "未记录 Key";
  async function refreshNames(rows) {
    const wanted = new Set(rows.map(auditId).filter(Boolean)),
      next = new Map(),
      seen = new Set();
    let cursor = null;
    try {
      while (wanted.size && !seen.has(cursor) && seen.size < 20) {
        seen.add(cursor);
        const page = await post("keys", { cursor });
        for (const k of page.keys) if (wanted.delete(k.id)) next.set(k.id, k);
        cursor = page.nextCursor;
        if (!cursor) break;
      }
    } catch {
      /* IDs remain available during directory failures. */
    }
    auditNames = next;
  }
  function keyFilter(events) {
    const select = $("auditKey"),
      prior = select.value,
      counts = new Map();
    for (const r of events) {
      const id = auditId(r) || "missing";
      counts.set(id, (counts.get(id) || 0) + 1);
    }
    select.replaceChildren(new Option("全部 Key", ""));
    for (const [id, n] of [...counts].sort((a, b) => b[1] - a[1])) {
      select.add(
        new Option(keyLabel(id === "missing" ? "" : id) + "（" + n + "）", id),
      );
    }
    if (prior && !counts.has(prior))
      select.add(
        new Option(keyLabel(prior === "missing" ? "" : prior) + "（0）", prior),
      );
    select.value = prior;
    select.hidden = !counts.size && !prior;
  }
  function showDetails(r, more) {
    const d = r.evidence,
      id = auditId(r),
      label = auditNames.get(id);
    const info = node("dl", null, "facts");
    function field(title, value, wide = false) {
      if (value == null || value === "") return;
      const cell = node("div", null, wide ? "full" : "");
      cell.append(node("dt", title), node("dd", String(value)));
      info.append(cell);
    }
    field(
      "客户端 Key",
      label
        ? (label.name || "未命名") + (label.enabled ? "" : " · 已停用")
        : id
          ? "名称不可用"
          : "未记录",
    );
    field("Key ID", id);
    field("来源", r.originator || "未声明");
    field("客户端", names[r.category] || "未识别");
    field("模型", r.model);
    field("接口", [d?.method, r.endpoint].filter(Boolean).join(" "));
    field("上游渠道", r.provider);
    field("上游账号 ID", r.accountId);
    field(
      "判定阶段",
      r.transport === "scheduling"
        ? "调度阶段"
        : r.transport === "observation"
          ? "请求完成"
          : r.transport,
    );
    if (d) {
      const outcome = {
        succeeded: "成功",
        failed: "失败",
        rejected: "拒绝",
        cancelled: "取消",
        incomplete: "未完成",
      };
      field(
        "宿主结果",
        [outcome[d.outcome], d.status ? "HTTP " + d.status : ""]
          .filter(Boolean)
          .join(" · "),
      );
      field("上游尝试次数", d.attemptCount);
      field("调度轮次索引", d.attemptIndex);
      field("Core 版本", d.core);
      field(
        "命中时策略",
        (d.policyVersion == null ? "继承配置" : "页面 v" + d.policyVersion) +
          " · " +
          (d.dryRun ? "影子观察" : "正式拦截"),
      );
      if (d.fingerprint != null) {
        field("指纹要求", d.fingerprint ? "满足" : "未满足");
        field(
          "已见标识",
          ["codex", "session", "thread"]
            .filter((k) => d.signals?.[k])
            .map(
              (k) => ({ codex: "Codex", session: "会话", thread: "线程" })[k],
            )
            .join("、") || "无",
        );
      }
      field("请求 ID", d.requestId, true);
    }
    field("User-Agent", r.userAgent || "未提供", true);
    more.append(info);
    const actions = node("div", null, "actions");
    if (id) {
      const b = node("button", "只看此 Key", "quiet");
      b.onclick = () => {
        resetFilters();
        $("auditKey").value = id;
        renderAudit();
        $("recordHeading").focus();
      };
      actions.append(b);
    }
    more.append(actions);
    return actions;
  }
  const inRange = () => {
    const i = state.insights,
      cutoff =
        range === "history" || !i
          ? 0
          : range === "session"
            ? i.start
            : Math.max(i.since, i.dayStart);
    return state.audit.recent
      .map((r, n) => ({
        ...r,
        evidence: state.auditDetails?.[n],
        review: state.reviewFlags?.[n] ?? false,
      }))
      .filter((r) => r.timestampMs >= cutoff);
  };
  function filtersOpen(open) {
    $("filters").hidden = !open;
    $("toggleFilters").setAttribute("aria-expanded", String(open));
  }
  function resetFilters() {
    for (const k of ["auditKey", "filter", "category", "reason", "search"])
      $(k).value = "";
    $("onlyReview").checked = false;
    page = 0;
  }
  function drill(code, review = false) {
    resetFilters();
    filtersOpen(true);
    $("onlyReview").checked = review;
    $("category").value = code;
    renderAudit();
    $("recordHeading").focus();
    $("recordHeading").scrollIntoView({ block: "nearest" });
  }
  function renderAudit() {
    const target = $("audit"),
      filter = $("filter").value,
      category = $("category").value,
      q = $("search").value.trim().toLowerCase(),
      review = $("onlyReview").checked;
    const events = inRange();
    keyFilter(events);
    const key = $("auditKey").value;
    const matches = events.filter(
      (r) =>
        (!key || (auditId(r) || "missing") === key) &&
        (!filter || r.action === filter) &&
        (!category || r.category === category) &&
        (!review || r.review) &&
        (!q ||
          [
            r.userAgent,
            r.originator,
            r.model,
            r.endpoint,
            auditId(r),
            auditNames.get(auditId(r))?.name,
            r.evidence?.requestId,
          ].some((s) => s?.toLowerCase().includes(q))),
    );
    const counts = new Map();
    for (const row of matches)
      counts.set(row.reason, (counts.get(row.reason) || 0) + 1);
    const reason = $("reason").value,
      rows = matches.filter((r) => !reason || r.reason === reason);
    const filtering = key || filter || category || q || reason || review;
    $("toggleFilters").textContent = filtering ? "已筛选" : "筛选";
    $("reasons").replaceChildren();
    $("reasons").hidden = !matches.length;
    for (const [code, n] of [...counts]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)) {
      const b = node("button", (REASON_LABELS[code] || code) + " · " + n);
      b.setAttribute("aria-pressed", String(reason === code));
      b.onclick = () => {
        filtersOpen(true);
        $("reason").value = reason === code ? "" : code;
        page = 0;
        renderAudit();
      };
      $("reasons").append(b);
    }
    const expanded = new Set(all(".event[open]").map((e) => e.dataset.key));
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
        node("strong", filtering ? "没有符合筛选条件的记录" : "暂无命中记录"),
        node(
          "p",
          filtering
            ? "调整筛选条件，明细仅保留最近 100 条命中"
            : rangeName() + " · 仅记录影子命中和策略拒绝",
        ),
      );
      if (filtering) {
        const reset = node("button", "重置筛选", "quiet");
        reset.onclick = () => {
          resetFilters();
          renderAudit();
        };
        box.append(reset);
      }
      target.append(box);
      return;
    }
    for (const r of rows.slice(page * pageSize, (page + 1) * pageSize)) {
      const wrap = node("details", null, "event"),
        head = node("summary");
      wrap.dataset.key = [
        r.timestampMs,
        auditId(r),
        r.evidence?.requestId,
        r.reason,
        r.category,
        r.action,
      ].join("/");
      wrap.open = expanded.has(wrap.dataset.key);
      const id = auditId(r),
        caller = node("span", null, "caller"),
        reason = node("span", null, "why");
      const name = node(
        "strong",
        id ? auditNames.get(id)?.name || "Key" : "未记录 Key",
      );
      name.title = keyLabel(id);
      caller.append(name);
      if (id) caller.append(node("small", shortId(id)));
      const reasonText =
        (r.review ? "待复核 · " : "") + (REASON_LABELS[r.reason] || r.reason);
      const secondary = [
        r.originator || (r.category !== "unknown" && names[r.category]),
        r.model,
      ]
        .filter(Boolean)
        .join(" · ");
      reason.append(node("span", reasonText));
      if (secondary) reason.append(node("small", secondary));
      head.append(
        node(
          "span",
          r.action === "blocked"
            ? "策略拒绝"
            : r.evidence?.observeOnly
              ? "仅观察"
              : "影子命中",
          r.action === "blocked" ? "danger" : "warn",
        ),
        caller,
        reason,
        node("time", stamp(r.timestampMs)),
      );
      const more = node("div", null, "details");
      if (r.evidence?.observeOnly)
        more.append(
          node(
            "p",
            "命中时已开启“未识别客户端仅观察”，该规则在正式模式下也放行。",
          ),
        );
      const actions = showDetails(r, more);
      const prefix = suggestSafePrefix(r.userAgent);
      if (
        prefix &&
        r.reason === "unrecognized_client" &&
        state.rulesLoadState === "ready"
      ) {
        const add = node("button", "添加到放行草稿", "quiet");
        add.onclick = () => edit(prefix);
        actions.append(add);
      }
      wrap.append(head, more);
      target.append(wrap);
    }
  }
  function renderRange() {
    const i = state.insights,
      s = selected(),
      totals = range === "history" || !i ? state.audit : s;
    for (const b of all("[data-range]"))
      b.setAttribute("aria-pressed", String(b.dataset.range === range));
    for (const k of [
      "totalChecked",
      "totalAllowed",
      "totalDryRun",
      "totalBlocked",
    ])
      $(k).textContent = format(totals[k]);
    $("period").textContent =
      range === "history"
        ? "历史累计 · 含升级前数据"
        : rangeName() +
          " · 自 " +
          stamp(range === "day" ? Math.max(i.since, i.dayStart) : i.start) +
          " 起";
    $("fresh").textContent =
      "最近受检 " +
      stamp(i?.last) +
      " · 刷新于 " +
      new Date(received).toLocaleTimeString("zh-CN", { hour12: false });
    $("reviewAlert").hidden = !s.review;
    $("reviewAlert").textContent =
      s.review + " 次命中带有常用客户端特征，建议复核 →";
    $("reviewAlert").onclick = () => drill("", true);
    const missing = Math.max(0, totals.totalChecked - (s.totalChecked || 0));
    $("coverage").textContent = !i?.healthy
      ? "分类统计读写异常，数据可能不完整"
      : i.paused
        ? "已准备回退，分类统计暂停持久化，重启后恢复"
        : range === "history" && missing
          ? format(missing) + " 次受检没有分类数据，未计入分布与复核"
          : "";
    $("coverage").hidden = !$("coverage").textContent;
    $("distributionNote").textContent = s.totalChecked
      ? "已分类 " + format(s.totalChecked) + " 次"
      : "暂无样本";
    const fp = s.fingerprints;
    const percent = (v) => ((100 * v) / fp.samples).toFixed(1) + "%";
    $("fpStats").textContent =
      "请求头指纹 · " +
      fpNames[state.config.fingerprintMode] +
      " · " +
      rangeName() +
      " · " +
      (fp?.samples
        ? format(fp.samples) +
          " 次完成事件 · 满足当时规则 " +
          percent(fp.matched) +
          " · Codex " +
          percent(fp.codex) +
          " · 会话 " +
          percent(fp.session) +
          " · 线程 " +
          percent(fp.thread)
        : "暂无样本");
    const rows = $("breakdown");
    rows.replaceChildren();
    const table = node("table"),
      th = node("tr"),
      thead = node("thead"),
      tbody = node("tbody");
    for (const col of [
      "客户端",
      "受检",
      "影子命中",
      "拒绝",
      "命中率",
      "待复核",
      "指纹满足",
      "仅缺指纹",
    ])
      th.append(node("th", col));
    thead.append(th);
    table.append(thead, tbody);
    rows.append(table);
    for (const [code, name] of Object.entries(names)) {
      const [a, d, b, r] = s.clients?.[code] || [0, 0, 0, 0],
        n = a + d + b;
      const tr = node("tr"),
        td = node("td"),
        button = node("button", name, "link");
      button.onclick = () => drill(code);
      button.disabled = !n;
      button.setAttribute("aria-label", "查看 " + name + " 命中记录");
      td.append(button);
      tr.append(td);
      const [samples, matched, extra] = fp?.byClient?.[code] || [0, 0, 0];
      for (const [k, v] of [
        n,
        d,
        b,
        n ? (((d + b) * 100) / n).toFixed(1) + "%" : "—",
        r,
        samples ? format(matched) + " / " + format(samples) : "—",
        samples ? extra : "—",
      ].entries()) {
        const cell = node(
          "td",
          v,
          (k === 4 && r) || (k === 6 && extra) ? "warn" : "",
        );
        cell.dataset.label = th.children[k + 1].textContent;
        tr.append(cell);
      }
      tbody.append(tr);
    }
    $("legend").textContent =
      "待复核为带官方特征的命中，不能证明误伤。指纹满足显示通过数 / 适用样本。仅缺指纹为观察时其他检查通过、改为要求指纹后会新增命中的请求。按当时策略统计。" +
      (range === "day" ? " · 按分钟汇总" : "");
    renderAudit();
  }
  function render() {
    const c = state.config,
      h = state.health,
      i = state.insights,
      m = mode(c);
    $("mode").textContent = modes[m][0];
    $("mode").className = m === "enforce" ? "warn" : "";
    $("scope").textContent =
      "OpenAI OAuth · " +
      scopeNames[c.keyScope] +
      (c.keyScope === "all" ? "" : "（" + c.clientKeyIds.length + " 个）") +
      " · " +
      modes[m][1];
    $("summary").replaceChildren();
    for (const [allowed, label] of [
      [true, "允许"],
      [false, "禁用"],
    ]) {
      const list = clients
        .filter(([key]) => c[key] === allowed)
        .map(([, text]) => text);
      if (!list.length) continue;
      const line = node("span", null, allowed ? "allowed" : "muted");
      line.append(node("b", label), node("span", list.join(" · ")));
      $("summary").append(line);
    }
    renderRange();
    const unavailable = state.rulesLoadState !== "ready";
    const warning =
      h.accountLookupFail ||
      h.missingContextCount ||
      h.auditWriteFailures ||
      h.logDroppedCount ||
      h.unresolvedKeyCount ||
      h.unknownAccountCount ||
      !i?.healthy ||
      i?.paused;
    const waiting = !i?.session.totalChecked;
    $("health").textContent = unavailable
      ? "策略异常"
      : warning
        ? "需要检查"
        : m === "off"
          ? "已暂停"
          : waiting
            ? "等待流量"
            : "运行正常";
    $("health").className = unavailable
      ? "danger"
      : warning
        ? "warn"
        : waiting || m === "off"
          ? "muted"
          : "ok";
    const stats = [
      ["策略来源", override()],
      ["插件启动", stamp(i?.boot)],
      ["最近受检", stamp(i?.last)],
      [
        "账号查询成功 / 失败",
        (h.accountLookupOk || 0) + " / " + (h.accountLookupFail || 0),
      ],
      ["无法确认客户端 Key", h.unresolvedKeyCount || 0],
      ["未知上游账号", h.unknownAccountCount],
      ["缺少请求头", h.missingContextCount],
      ["混合池过滤", h.filteredSchedules],
      ["审计写入失败", h.auditWriteFailures],
      ["合并写入跳过", h.auditDroppedPersists],
      ["宿主日志丢弃", h.logDroppedCount],
      ["最近审计写入", stamp(h.lastAuditPersistMs)],
    ];
    $("stats").replaceChildren(
      ...stats.map(([label, value]) => {
        const d = node("div");
        d.append(node("dt", label), node("dd", value ?? 0));
        return d;
      }),
    );
    $("healthNote").textContent =
      state.rulesLastError ||
      "诊断计数从本次启动开始 · 查询次数与受检次数独立统计";
    if (unavailable) {
      $("diagnostics").open = true;
      notify("策略读取异常，当前委托 CPR 调度，请刷新后重试", true);
    }
  }
  async function refresh() {
    const next = await apiRequest("GET", "api/overview");
    if (!next.insights) range = "history";
    await refreshNames(next.audit.recent);
    if (state?.rulesVersion !== next.rulesVersion) $("result").textContent = "";
    state = next;
    received = Date.now();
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
  // CPR sizes its iframe to max(available height, measured body). Some embedded
  // Chromium surfaces expose physical rather than CSS pixels inside the frame.
  // Only compensate a stable doubled frame; never inspect the parent document.
  function adaptFrame() {
    if (window === window.top) return;
    let timer;
    const measure = () => {
      const root = document.documentElement;
      const hostHeight = parseFloat(
        getComputedStyle(root).getPropertyValue("--plugin-viewport-height"),
      );
      if (!hostHeight) return;
      const expected = Math.max(
        hostHeight,
        Math.ceil(document.body.getBoundingClientRect().height),
      );
      const ratio = innerHeight / expected;
      if (Math.abs(ratio - 2) < 0.01)
        root.setAttribute("data-double-frame", "");
      else if (Math.abs(ratio - 1) < 0.01)
        root.removeAttribute("data-double-frame");
    };
    const later = () => {
      clearTimeout(timer);
      timer = setTimeout(measure, 140);
    };
    new ResizeObserver(later).observe(document.body);
    window.addEventListener("resize", later);
    later();
  }
  function init() {
    adaptFrame();
    applyTheme(getHost().theme);
    window.addEventListener("codex-proxy-themechange", (event) =>
      applyTheme(event.detail?.theme ?? getHost().theme),
    );
    clients.forEach((item) => addSwitch("access", item));
    signals.forEach((item) => addSwitch("signals", item));
    advanced.forEach((item) => addSwitch("checks", item));
    for (const b of all("[data-panel]"))
      b.onclick = () => showPanel(b.dataset.panel);
    $("simMore").onclick = $("loadKeys").onclick = loadKeys;
    $("toolsSim").ontoggle = () => {
      if ($("toolsSim").open && !loaded) loadKeys();
    };
    $("searchKeys").oninput = renderKeys;
    $("keyScope").oninput = () => {
      if ($("keyScope").value !== "all" && !loaded) loadKeys();
    };

    $("edit").onclick = () => edit();
    for (const [k] of clients) {
      const tag = node("small", null, "switchState");
      tag.id = k + "State";
      $(k).before(tag);
    }
    for (const [k] of groups) {
      const count = node("small"),
        message = node("span");
      count.id = k + "Count";
      message.id = k + "Error";
      message.setAttribute("aria-live", "polite");
      $(k).after(count, message);
      $(k).setAttribute("aria-describedby", count.id + " " + message.id);
    }
    for (const [code, name] of Object.entries(names))
      $("category").add(new Option(name, code));
    for (const [code, name] of Object.entries(REASON_LABELS))
      if (!code.startsWith("allowed_")) $("reason").add(new Option(name, code));
    for (const b of all("[data-range]"))
      b.onclick = () => {
        if (state) {
          range = b.dataset.range;
          page = 0;
          renderRange();
        }
      };
    $("toggleFilters").onclick = () => filtersOpen($("filters").hidden);
    for (const key of [
      "auditKey",
      "filter",
      "category",
      "reason",
      "search",
      "onlyReview",
    ])
      $(key).oninput = () => {
        if (state) {
          page = 0;
          renderAudit();
        }
      };
    $("resetFilters").onclick = () => {
      resetFilters();
      renderAudit();
    };
    $("merge").onclick = merge;
    $("editor").oninput = (e) => {
      if (
        e.target.id === "searchKeys" ||
        $("draftSim").contains(e.target) ||
        $("conflict").contains(e.target)
      )
        return;
      $("result").textContent = "";
      if (mergePlan) {
        mergePlan = null;
        $("diff").replaceChildren();
        $("merge").textContent = "对比并合并";
      }
      dirty();
    };
    setInterval(() => {
      if (
        $("auto").checked &&
        $("editor").hidden &&
        !document.hidden &&
        !$("confirm").open &&
        !busy &&
        !$("toolsSim").open &&
        !$("filters").contains(document.activeElement) &&
        !document.querySelector(".event[open]")
      )
        action(refresh);
    }, 30000);
    $("refresh").onclick = () => action(refresh);
    $("save").onclick = save;
    $("restore").onclick = () => {
      const next = mode(state.initialConfig);
      confirmAction(
        "恢复继承策略？",
        "将永久删除本页保存的策略并丢弃草稿，恢复继承策略和原有前缀规则。恢复后为" +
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
            notify("已恢复继承策略");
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
    $("clear").onclick = () =>
      confirmAction(
        "重置统计与命中记录？",
        "将清除全部 " +
          format(state.audit.totalChecked) +
          " 次受检统计和 " +
          state.audit.recent.length +
          " 条命中明细，包括其他时间范围与分类统计，无法撤销。策略与诊断计数保留",
        "确认重置",
        () =>
          action(async () => {
            await post("audit/clear");
            resetFilters();
            await refresh();
            notify("统计与命中记录已重置");
          }),
      );
    PRESETS.exec = {
      ...PRESETS.cli,
      ua: "codex_exec/0.179.0",
      originator: "codex_exec",
    };
    const labels = [
      "Desktop",
      "CLI",
      "TUI",
      "Remote",
      "SDK",
      "裸 UA",
      "curl",
      "Exec",
    ];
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
        for (const k of ["codexHeader", "sessionHeader", "threadHeader"])
          body[k] = $(k).checked;
        body.clientKeyId = $("simKey").value.trim();
        body.customHeaders = $("simHeaders")
          .value.split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        body.userAgent = body.ua;
        body.xClientName = body.xclient;
        delete body.ua;
        delete body.xclient;
        if (!$("editor").hidden) body.draft = draft();
        const reply = await post("simulate", body);
        const r = reply.result;
        $("result").textContent = [
          reply.scopeReason,
          r.clientName,
          r.version,
          reply.core && "Core " + reply.core,
          reply.fingerprint == null
            ? ""
            : reply.fingerprint
              ? "指纹完整"
              : "指纹不完整",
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
