// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";

const $ = id => document.getElementById(id);
const all = selector => document.querySelectorAll(selector);
const set = (id, text) => { $(id).textContent = text ?? "—"; };
const clock = date => date.toLocaleTimeString("zh-CN", { hour12: false });
const DIAL = ["connect", "disconnect", "switch"];
const ACTIONS = {
  add: ["新增账号", "在所选服务器上加密保存个人凭据。保存后不会自动拨号。"],
  edit: ["修改账号", "用新账号和密码覆盖这台服务器上的个人凭据。原有启停状态保持不变，不会自动拨号。"],
  enable: ["启用账号", "允许使用本人的凭据申请共享拨号。启用后不会自动连接。"],
  disable: ["停用账号", "保留加密凭据，暂停使用这个账号拨号。之后可重新启用。"],
  delete: ["删除账号", "永久删除这台服务器上的个人凭据，无法撤销。其他用户的账号不受影响。"],
  connect: ["连接", "仅在共享出口空闲时申请拨号。验证通过后，整机将持续使用你的网络额度，退出 SSH 和重启后仍优先使用此账号。"],
  disconnect: ["断开", "退出本人提供的共享连接，尝试恢复原有拨号账号。整机外网可能中断，恢复失败时也会退出共享。"],
  switch: ["故障切换", "要求持续故障至少 5 分钟并通过服务器复核。切换将重拨，可能中断整机外网。验证通过后，整机将持续使用你的网络额度，退出 SSH 和重启后仍优先使用此账号。"],
};

// Only the short-lived panel token survives a reload, within this tab.
let token = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);
try {
  if (token) sessionStorage.setItem("zjunet-session", token);
  else token = sessionStorage.getItem("zjunet-session");
} catch { /* Storage may be disabled. Keep the launch token in memory. */ }

let hosts = [], current, page = "network", auto = true;
let lastInput = Date.now();
const modal = $("confirm");

async function request(body) {
  if (!token) throw new Error("缺少本机会话，请从启动器重新打开控制台。");
  const headers = { "X-Session-Token": token };
  const options = { headers, mode: "same-origin", redirect: "error", cache: "no-store",
    referrerPolicy: "same-origin", signal: AbortSignal.timeout(145000) };
  if (body) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = body;
  }
  let response, json;
  try {
    response = await fetch(body ? "/api/action" : "/api/hosts", options);
    json = await response.json();
  } catch {
    throw new Error("本机控制台无响应。请检查启动器是否仍在运行，或重新打开控制台。");
  }
  if (response.status === 403) throw new Error("会话验证失败，请从启动器重新打开控制台。");
  if (!response.ok || json.ok === false) throw new Error(json.message || "请求未完成，请稍后重试。");
  return json;
}

function placeholder(title, hint) {
  $("placeholder").hidden = false;
  set("placeholder-title", title);
  set("placeholder-hint", hint);
  for (const section of all("main > section")) section.hidden = true;
}

function notify(message, state) {
  $("feedback").hidden = !message;
  $("feedback").dataset.state = state;
  set("result", message);
}

function hostStatus(host, state, text) {
  host.button.querySelector("i").dataset.state = state;
  host.button.title = host.name + " · " + text;
}

function controlState() {
  const busy = Boolean(current?.loading);
  const writing = Boolean(current?.writing);
  $("reload").setAttribute("aria-busy", String(busy));
  for (const id of ["reload", "list", "probe", "doctor"]) $(id).disabled = busy;
  for (const button of all("#hosts button, #host-select")) button.disabled = writing || modal.open;
  for (const button of all("[data-page]")) button.disabled = !current?.info || writing;
  if (current?.info) renderAccount();
}

function showPage(target) {
  page = target;
  for (const button of all("[data-page]")) {
    const active = button.dataset.page === page;
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
    $(button.dataset.page).hidden = !active || !current?.info;
  }
}

async function init() {
  $("reload").disabled = true;
  try {
    hosts = (await request()).hosts;
    set("count", hosts.length);
    $("hosts").replaceChildren();
    $("host-select").replaceChildren();
    if (!hosts.length) {
      placeholder("还没有服务器", "请在启动控制台时指定 SSH 服务器。");
      return;
    }
    for (const host of hosts) {
      const button = document.createElement("button");
      const icon = document.querySelector("#placeholder svg").cloneNode(true);
      const text = document.createElement("span");
      const dot = document.createElement("i");
      dot.className = "dot";
      text.textContent = host.name;
      button.append(icon, text, dot);
      button.addEventListener("click", () => selectHost(host));
      host.button = button;
      $("hosts").append(button);
      $("host-select").add(new Option(host.name, host.id));
    }
    selectHost(hosts[0]);
  } catch (error) {
    set("hosts", "无法读取列表");
    placeholder("无法打开控制台", error.message);
  } finally { controlState(); }
}

function selectHost(host) {
  if (!host || current?.writing || modal.open || current?.host === host) return;
  // Changing hosts discards history and invalidates all older read responses.
  current = { host, samples: [], info: null, account: null, probe: null };
  for (const item of hosts) {
    item.button.setAttribute("aria-current", String(host === item));
    hostStatus(item, "", host === item ? "正在检查" : "未检查");
  }
  $("host-select").value = host.id;
  $("warning").hidden = true;
  notify("");
  set("hostname", host.name);
  set("updated", "");
  set("version", "");
  showPage("network");
  placeholder("正在读取网络状态", "正在通过 SSH 核对路由并探测外网…");
  refresh("doctor");
}

// Only one task per selected host. Automatic refresh never retries writes.
async function refresh(action = "status", body = null) {
  const state = current;
  if (!state || state.loading || modal.open) return;
  state.loading = true;
  state.writing = Boolean(body);
  controlState();
  const read = op => request(JSON.stringify({ id: state.host.id, action: op }));
  try {
    if (body) {
      notify("正在提交“" + ACTIONS[action][0] + "”，请稍候…", "warn");
      try {
        const reply = await request(body);
        notify(reply.message, "ok");
      } catch (error) {
        notify(error.message + " 请先核对当前状态，再决定是否重试。", "bad");
      }
      state.account = null;
      state.listError = "";
      action = DIAL.includes(action) ? "status" : "list";
    }
    if (action !== "list") {
      const { data } = await read(action);
      if (current !== state) return;
      state.info = data;
      state.updated = new Date();
      state.failed = false;
      $("warning").hidden = true;
      $("placeholder").hidden = true;
      sample(state);
      if (action === "doctor") state.probe = { at: state.updated, codes: data.https };
      renderStatus();
      showPage(page);
      controlState();
    }
    if (action === "list" || (page === "account" && !state.account && !state.listError)) {
      try {
        const { data } = await read("list");
        state.account = data;
        state.listError = "";
      } catch (error) {
        state.account = null;
        state.listError = error.message;
      }
    }
  } catch (error) {
    if (current !== state) return;
    state.failed = true;
    hostStatus(state.host, "bad", "状态读取失败");
    if (!state.info) placeholder("未能读取服务器状态", error.message);
    else {
      $("warning").hidden = false;
      set("warning", error.message + " 当前显示上次成功读取的数据，已暂停个人操作。");
    }
  } finally {
    state.loading = state.writing = false;
    state.attempt = Date.now();
    if (state === current) controlState();
  }
}

function sample(state) {
  const d = state.info;
  const identity = JSON.stringify([d.interface, d.ipv4, d.pppd, d.default]);
  const rx = d.rx_bytes, tx = d.tx_bytes;
  const t = performance.now();
  const before = state.previous;
  const reset = !before || identity !== before.identity || rx < before.rx || tx < before.tx;
  if (reset) state.probe = null;
  state.previous = { rx, tx, t, identity };
  if (reset || t - before.t > 45000 || rx == null || tx == null || before.rx == null || before.tx == null) {
    state.samples = [];
    return;
  }
  const seconds = (t - before.t) / 1000;
  if (seconds <= 0) return;
  state.samples = state.samples.filter(s => t - s.t < 300000);
  state.samples.push({ t, start: before.t, rx: (rx - before.rx) / seconds, tx: (tx - before.tx) / seconds });
}

function units(n) {
  if (n == null) return ["—", ""];
  const names = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = 0;
  while (n >= 1024 && i < names.length - 1) { n /= 1024; i++; }
  return [n.toFixed(i && n < 100 ? 1 : 0), names[i]];
}

function renderTraffic() {
  const { samples, info } = current;
  const latest = samples.at(-1);
  const peak = Math.max(1, ...samples.map(s => Math.max(s.rx, s.tx)));
  const scale = 2 ** Math.ceil(Math.log2(peak));
  set("interface", info.interface + " · 近 5 分钟");
  set("scale-hi", latest ? units(scale).join(" ") + "/s" : "");
  set("scale-mid", latest ? units(scale / 2).join(" ") + "/s" : "");
  for (const key of ["rx", "tx"]) {
    const [value, unit] = units(latest?.[key]);
    set(key, value);
    set(key + "-unit", unit && unit + "/s");
    set(key + "-total", units(info[key + "_bytes"]).join(" "));
  }
  $("plot-hint").hidden = Boolean(latest);
  set("plot-hint", info.rx_bytes == null || info.tx_bytes == null ? "暂无接口计数" :
    auto ? "等待下一次采样" : "再次刷新后计算速率");
  // Each time span represents the mean rate between two real counter readings.
  function path(key) {
    if (!latest) return "";
    const x = time => Math.max(0, 600 - (latest.t - time) / 500);
    return "M" + x(samples[0].start) + " " + (120 - samples[0][key] * 118 / scale) +
      samples.map(s => " L" + x(s.t) + " " + (120 - s[key] * 118 / scale)).join("");
  }
  const down = path("rx");
  $("down").setAttribute("d", down);
  $("up").setAttribute("d", path("tx"));
  $("area").setAttribute("d", latest ? down + " L600 120 L" + Math.max(0, 600 - (latest.t - samples[0].start) / 500) + " 120Z" : "");
}

function fields(id, rows) {
  const list = $(id);
  list.replaceChildren();
  for (const [label, value] of rows) {
    const dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = value ?? "—";
    list.append(dt, dd);
  }
}

function probeExpired() {
  return current?.probe && Date.now() - current.probe.at >= 120000;
}

function renderStatus() {
  const { info: d, updated, probe } = current;
  const ppp = d.ipv4.length > 0;
  const campus = d.lan && d.lan !== d.interface;
  const codes = probe?.codes || [];
  const passed = code => code >= 200 && code < 400;
  const reachable = codes.some(passed);
  const expired = probeExpired();
  if (probe) probe.expired = expired;
  const health = !ppp ? ["PPP 未连接", "bad"] :
    d.default !== d.interface ? ["出口异常", "warn"] :
    expired ? ["探测已过期", "warn"] :
    !codes.length ? ["外网待测", ""] :
    reachable ? ["外网可达", "ok"] : ["探测未通过", "warn"];
  if (!current.failed) hostStatus(current.host, health[1], health[0]);
  set("health", health[0]);
  $("health-dot").dataset.state = document.querySelector(".topology").dataset.state = health[1];
  set("address", ppp ? d.ipv4.join(" · ") : "未分配 PPP 地址");
  function node(id, state, text) {
    $(id).dataset.state = state;
    $(id).querySelector("small").textContent = text;
  }
  node("ssh-node", "ok", "SSH 可达");
  node("lan-node", campus ? "ok" : d.lan ? "warn" : "", d.lan || "路径未知");
  node("ppp-node", ppp ? "ok" : "bad", ppp ? d.interface : "未连接");
  node("web-node", !codes.length || expired ? "" : reachable ? "ok" : "warn",
    !codes.length || expired ? "待探测" : codes.filter(passed).length + " / 2 可达");
  const stamp = probe ? clock(probe.at) : "未探测";
  set("probe-time", stamp + (expired ? " · 已过期" : ""));
  function badge(id, label, state) {
    set(id, label);
    $(id).dataset.state = state;
  }
  ["debian", "baidu"].forEach((id, i) => {
    const code = codes[i];
    badge(id, code == null ? "未探测" : code ? "HTTP " + code : "无响应",
      code == null || expired ? "" : passed(code) ? "ok" : "warn");
  });
  set("probe-summary", stamp + " · Debian " + $("debian").textContent + " · 百度 " + $("baidu").textContent +
    (expired ? " · 已过期，请重新探测" : ""));
  badge("guard", d.lns_guard == null ? "未知" : d.lns_guard ? "已核对" : "未通过",
    d.lns_guard == null ? "" : d.lns_guard ? "ok" : "warn");
  set("default", d.default || "无");
  set("sharing", d.session);
  set("session", d.session);
  const yes = value => value == null ? "未知" : value ? "是" : "否";
  fields("service-info", [
    ["原生服务", d.service], ["开机启动", d.boot], ["巡检定时器", d.timer],
    ["PPP 接口", d.interface], ["PPP 地址", d.ipv4.join("、") || "无"],
    ["xl2tpd / pppd 进程数", (d.daemon?.length ?? "—") + " / " + (d.pppd?.length ?? "—")],
    ["凭据路径匹配", yes(d.credential_path)], ["启用加密凭据指令", yes(d.override)],
  ]);
  fields("route-info", [
    ["默认出口", d.default], ["默认路由接口", d.defaults.join("、") || "无"],
    ["策略标记 1", d.mark1], ["SSH 回程", d.ssh], ["LNS 出口", d.lan],
    ["LNS 主机路由", $("guard").textContent], ["有线网关路由数", d.routes],
    ["旧版软件包在机", yes(d.legacy)],
  ]);
  set("version", "zjunet-ng " + d.version);
  set("updated", "状态更新于 " + clock(updated));
  renderTraffic();
}

function renderAccount() {
  const { account, info, listError, failed, loading } = current;
  const session = info.session || "";
  const mine = /^本人(会话|共享账号)/.test(session);
  const busy = session.includes("正在验证");
  const exists = account?.exists;
  const enabled = account?.enabled;
  const idle = session.startsWith("空闲") || (
    session.startsWith("原有拨号账号 · 故障证据") && info.service === "inactive" &&
    !info.daemon?.length && !info.pppd?.length && !info.ipv4?.length
  );
  const ready = session.includes("持续故障，可申请换号");
  set("who", listError ? "无法读取账号" : !account ? "正在读取…" : exists ? account.account : "尚未添加个人账号");
  set("identity-status", listError || (!exists ? "" : (enabled ? "已启用" : "已停用") +
    " · " + (mine ? "本人会话" : "仅本人可管理")));
  set("eligibility", busy ? "正在验证或回退，请稍后刷新。" :
    mine ? "退出本人共享后，才能修改、停用或删除账号。" :
    !account ? "" : !exists ? "请先添加个人账号。" : !enabled ? "请先启用账号。" :
    idle ? "共享出口空闲，可申请连接。" : ready ? "已达到故障门槛，可申请切换。" : "当前未开放连接或故障切换。");
  for (const button of all("[data-op]")) {
    const op = button.dataset.op;
    const dial = DIAL.includes(op);
    button.hidden = !dial && (!account || (op === "add" ? exists : !exists) ||
      (op === "enable" && enabled) || (op === "disable" && !enabled));
    const permitted = {
      connect: enabled && idle,
      disconnect: mine,
      switch: enabled && ready && !mine,
    };
    button.disabled = loading || failed || busy || (dial ? !permitted[op] : mine);
  }
}

function confirmAction(op) {
  if (current.loading || current.failed || modal.open) return;
  const [title, impact] = ACTIONS[op];
  const credentials = op === "add" || op === "edit";
  $("operation").reset();
  $("operation").dataset.op = op;
  set("confirm-title", title);
  set("target", current.host.name + (current.account?.account ? " · " + current.account.account : ""));
  $("invalid").hidden = true;
  $("credentials").hidden = !credentials;
  set("impact", impact);
  $("impact").dataset.state = DIAL.includes(op) || op === "delete" ? "warn" : "";
  $("apply").classList.toggle("danger", op === "delete" || op === "disconnect");
  set("apply", "确认" + title);
  modal.showModal();
  controlState();
  $(credentials ? "username" : "cancel").focus();
}

function clearForm() {
  $("operation").reset();
  $("operation").dataset.op = "";
}

$("operation").addEventListener("submit", event => {
  event.preventDefault();
  const action = $("operation").dataset.op;
  if (!action || current.loading || !modal.open) return;
  function invalid(field, message) {
    set("invalid", message);
    $("invalid").hidden = false;
    $(field).focus();
  }
  const payload = { id: current.host.id, action };
  if (action === "add" || action === "edit") {
    payload.username = $("username").value;
    payload.password = $("password").value;
    if (!/^[a-zA-Z0-9_.@-]{1,100}$/.test(payload.username)) {
      return invalid("username", "账号需为 1 至 100 个英文字母、数字或 _ . @ -");
    }
    if (!/^[!-~]{1,128}$/.test(payload.password) || /['"\\#]/.test(payload.password)) {
      return invalid("password", "密码需为 1 至 128 个可见 ASCII 字符，不能含空格、引号、反斜杠或 #。");
    }
    if (payload.password !== $("repeat").value) return invalid("repeat", "两次输入的密码不一致。");
  }
  clearForm();
  modal.close();
  refresh(action, JSON.stringify(payload));
});

for (const id of ["cancel", "cancel-x"]) $(id).onclick = () => { clearForm(); modal.close(); };
modal.addEventListener("cancel", clearForm);
modal.addEventListener("close", controlState);
window.addEventListener("pagehide", () => {
  clearForm();
  if (modal.open) modal.close();
});
for (const button of all("[data-op]")) button.onclick = () => confirmAction(button.dataset.op);
for (const button of all("[data-page], [data-go]")) {
  button.onclick = () => {
    showPage(button.dataset.page || button.dataset.go);
    if (page === "account") refresh("list");
    if (button.dataset.go) window.scrollTo(0, 0);
  };
}
$("host-select").onchange = event => selectHost(hosts.find(h => h.id === event.target.value));
$("reload").onclick = () => current ? refresh("doctor") : init();
$("probe").onclick = $("doctor").onclick = () => refresh("doctor");
$("list").onclick = () => refresh("list");
$("dismiss").onclick = () => notify("");

function poll() {
  const now = Date.now();
  // Probe freshness is independent of SSH polling and the auto-update toggle.
  if (probeExpired() && !current.probe.expired) renderStatus();
  if (!current || !auto || current.loading || modal.open || document.hidden ||
    now - lastInput >= 300000 || now - current.attempt < 15000) return;
  refresh(current.info ? "status" : "doctor");
}
$("auto").onclick = () => {
  auto = !auto;
  $("auto").setAttribute("aria-pressed", String(auto));
  $("auto").querySelector("span").textContent = auto ? "自动更新 · 15 秒" : "自动更新已暂停";
  if (current?.info) renderTraffic();
  poll();
};
for (const name of ["pointerdown", "keydown", "scroll", "visibilitychange"]) {
  document.addEventListener(name, () => { if (!document.hidden) lastInput = Date.now(); }, { passive: true });
}
setInterval(poll, 1000);
controlState();
init();
