const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const NAMES = { all: "Все", threat: "Угрозы", crack: "Кряки", clean: "Чисто", notfound: "Не найдено в VT", suspicious: "Подозрительно", unchecked: "Не проверено" };
const SIGN = { valid: "Подпись валидна", none: "Без подписи", bad: "Подпись повреждена или недоверенная", unknown: "Подпись не проверена" };
let api, ai = {}, noticed = "";
const blank = () => ({ rows: [], since: 0, filter: "all" });
const views = { s: blank(), l: blank() }; // s: сканер, l: Live-аудит
const IDS = { s: ["filters", "list"], l: ["live-filters", "live-list"] };
const fmt = s => s.replace(/`([^`\n]+)`|\*\*([^\n]+?)\*\*/g, (m, code, bold) => code !== undefined ? `<code>${code}</code>` : `<strong>${fmt(bold)}</strong>`);
const md = s => fmt(esc(s)); // сначала экранирование

function toast(text) {
  if (!text) return;
  $("toast").textContent = text;
  $("toast").classList.add("on");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => $("toast").classList.remove("on"), 4000);
}

const sel = {}, t0 = {};
const svg = (cls, d) => `<svg class="${cls}" viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>`;
const COPY_ICONS = svg("i-copy", "M5.5 5.5h8v8h-8zM10.500 5.500v-3h-8v8h3") + svg("i-check", "M3 8.500l3.500 3.500L13 4.500");
const AI_ICON = svg("i-ai", "M7 2l1.500 4.500L13 8l-4.500 1.500L7 14l-1.500-4.500L1 8l4.500-1.500zM13 1v4M11 3h4");
const copy = (label, v) => v ? `<div class="card"><small>${label}</small><code>${esc(v)}</code><button class="mini" data-copy="${esc(v)}" title="Копировать" aria-label="Копировать: ${label}">${COPY_ICONS}</button></div>` : "";
const entropy = r => (/(?:энтропи|entropy)\D*([0-8](?:[.,]\d+)?)/i.exec(r.xray || "") || [])[1]?.replace(",", ".");

function render(v = "s") {
  const { rows, filter } = views[v], [filtersId, listId] = IDS[v];
  const all = rows.filter(Boolean), q = $(v === "s" ? "search" : "live-search").value.trim().toLowerCase();
  const count = k => k === "all" ? all.length : all.filter(r => r.verdict === k).length;
  $(filtersId).innerHTML = ["all", "threat", "crack", "suspicious"].map(k => `<button data-f="${k}" data-v="${v}" class="${k === filter ? "on" : ""}">${NAMES[k]} <code>${count(k)}</code></button>`).join("");
  if (v === "s") {
    $("summary").textContent = Object.entries(NAMES).map(([k, n]) => `${n}: ${count(k)}`).join(", ");
    $("scan").classList.toggle("empty", !all.length && !$("start").dataset.busy);
  }
  const shown = all.filter(r => (filter === "all" || r.verdict === filter) && r.path.toLowerCase().includes(q));
  $(listId).innerHTML = shown.slice(0, 400).map(r => `<div class="row ${r.verdict} ${sel[v] === r.id ? "sel" : ""}" data-row="${r.id}" data-v="${v}" tabindex="0" title="${esc(r.path)}">
    <code>${esc((r.name.split(".").pop() || "").slice(0, 4))}</code><b>${esc(r.name)}</b><small>${esc(r.source || r.publisher || SIGN[r.sign])}</small>
    <code>${entropy(r) || ""}</code><span>${NAMES[r.verdict]} ${r.ratio}</span></div>`).join("")
    + (shown.length > 400 ? `<p>Показаны первые 400 из ${shown.length}. Уточните поиск.</p>` : "");
  inspector(v);
}

function inspector(v) {
  const box = $(v === "s" ? "detail" : "live-detail"), r = views[v].rows[sel[v]];
  if (!r) return void (box.innerHTML = "<p>Выберите файл в списке, чтобы увидеть детали</p>");
  const e = entropy(r), a = ai[v + r.id], btn = (act, text) => `<button data-a="${act}" data-v="${v}" data-id="${r.id}">${text}</button>`;
  const html = `<div class="insp-body"><b>${esc(r.name)}</b><div class="verdict ${r.verdict}">${NAMES[r.verdict]} <code>${r.ratio}</code></div>
    ${copy("Путь", r.path)}${copy("SHA-256", r.sha)}
    <p>${SIGN[r.sign]}${r.publisher ? ": " + esc(r.publisher) : ""}. ${esc(r.note)}</p>
    ${r.source ? `<p>${esc(r.source)}</p>` : ""}
    ${e ? `<small>Энтропия <code>${e}</code> из 8.0</small><div class="scale"><div style="width:${e * 12.5}%"></div></div>` : ""}
    ${r.xray ? `<code>${esc(r.xray)}</code>` : ""}
    ${r.inner ? "" : `<button class="ai-btn" data-ai="${r.id}" data-v="${v}" ${a?.busy ? "disabled" : ""}>${AI_ICON}${a?.busy ? "Анализирую…" : "Запустить ИИ-анализ"}</button>`}
    ${a ? `<div class="ai-out">${md(a.text)}</div>` : ""}
    </div><div class="bar insp-actions">${r.inner ? btn("vt", "Отчёт VT") : btn("explorer", "Открыть в папке") + btn("vt", "Отчёт VT") + btn("force", "Перепроверить") + btn("quarantine", "В карантин")}</div>`;
  const key = v + r.id, top = box.dataset.key === key ? box.querySelector(".insp-body")?.scrollTop || 0 : 0;
  if (box.dataset.html === html && box.firstElementChild?.tagName === "DIV") return; // не перерисовываем зря
  box.innerHTML = box.dataset.html = html;
  box.dataset.key = key;
  box.querySelector(".insp-body").scrollTop = top; // прокрутка сохраняется только для того же файла
}

function eta(v, busy, done, total) {
  const out = $(v === "l" ? "live-eta" : "eta");
  $(v === "l" ? "live" : "scan").classList.toggle("busy", busy);
  if (busy && v === "s") $("scan").classList.remove("empty");
  if (!busy || !total) { delete t0[v]; return void (out.textContent = ""); }
  t0[v] ||= { time: Date.now(), done };
  const n = done - t0[v].done, left = n ? Math.round((Date.now() - t0[v].time) / n * (total - done) / 1000) : null;
  out.textContent = `${Math.floor(done / total * 100)}%` + (left === null ? "" : `  ETA ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`);
}

async function telemetry() {
  const s = await api.get_settings(), t = await api.telemetry();
  $("pool").textContent = `VT POOL: ${s.keys.length} KEYS ${s.keys.length ? "READY" : ""}`;
  $("telemetry").textContent = `7-ZIP     ${t.sevenzip ? "OK" : "MISSING"}\nVT KEYS   ${s.keys.length}`;
  $("qcount").textContent = (await api.quarantined()).length;
}

window.dropped = async path => {
  document.body.classList.remove("drag");
  if (!path) return toast("Не удалось получить путь к файлу");
  document.querySelector('[data-tab="scan"]').click(); // результат виден на вкладке сканера
  if (await api.drop(path)) fresh(path); else toast("Дождитесь конца текущей проверки");
};
["dragover", "dragleave", "drop"].forEach(n => document.addEventListener(n, e => {
  e.preventDefault();
  document.body.classList.toggle("drag", n === "dragover");
}));

async function poll() {
  for (const v of ["s", "l"]) {
    const view = views[v], live = v === "l", pre = live ? "live-" : "";
    const s = await (live ? api.live_state(view.since) : api.state(view.since));
    view.since = s.next;
    s.rows.forEach(r => view.rows[r.id] = r);
    const { phase, done, total, message } = s.status;
    if (phase !== "idle") $(pre + "status").textContent = `${phase}: ${done} из ${total}. ${message}`;
    else if (message) $(pre + "status").textContent = message;
    $(pre + "fill").style.width = total ? `${done / total * 100}%` : "0";
    const btn = $(live ? "live-start" : "start");
    btn.textContent = s.busy ? "Остановить" : live ? "Запустить аудит системы" : "Сканировать";
    btn.dataset.busy = s.busy ? "1" : "";
    if (live) $("live-count").textContent = `Всего объектов: ${s.total}, отсеяно по подписям: ${s.signed}, отправлено в VT: ${s.sent}`;
    eta(v, s.busy, done, total);
    if (s.rows.length) render(v);
    if (!live && s.status.notice && s.status.notice !== noticed) toast(noticed = s.status.notice);
  }
  setTimeout(poll, 700);
}

// новое сканирование: очищаем список
function fresh(path) {
  $("folder").value = path;
  views.s = blank();
  delete sel.s;
  noticed = "";
  clearAi("s");
  render();
}

async function contextMenu() {
  const state = await api.context_menu_state();
  $("ctx-state").textContent = { on: "Статус: включено", off: "Статус: выключено", stale: "Статус: прописан старый путь, добавьте заново" }[state];
  $("ctx").textContent = state === "on" ? "Удалить из контекстного меню" : "Добавить в контекстное меню Windows";
}

async function inspect(v, id) {
  const key = v + id, req = ai[key] = { busy: true, text: "ИИ анализирует файл…" };
  render(v);
  try { req.text = (await api.ai(id, v === "l")).text; }
  catch { req.text = "Не удалось выполнить ИИ-разбор"; }
  req.busy = false;
  if (ai[key] === req) render(v); // ответ от прошлого сканирования отбрасывается
}

const clearAi = v => Object.keys(ai).forEach(k => k[0] === v && delete ai[k]);

async function quarantine() {
  const list = await api.quarantined();
  $("qcount").textContent = list.length;
  $("quar").innerHTML = list.map(p => `<div class="row"><div><b>${esc(p)}</b></div><button data-restore="${esc(p)}">Восстановить</button></div>`).join("") || "<p>Карантин пуст</p>";
}

function modal(html) {
  $("body").innerHTML = html;
  $("modal").showModal();
}

const lines = id => $(id).value.split("\n").map(x => x.trim()).filter(Boolean);

document.addEventListener("click", async e => {
  const row = e.target.closest("[data-row]");
  if (row && api) { sel[row.dataset.v] = +row.dataset.row; return render(row.dataset.v); }
  const b = e.target.closest("button");
  if (!b || !api) return;
  const d = b.dataset;
  if (d.win) api.window_control(d.win);
  else if (d.click) $(d.click).click();
  else if (d.tab) {
    document.querySelectorAll("[data-tab], section").forEach(x => x.classList.toggle("on", (x.dataset.tab || x.id) === d.tab));
    if (d.tab === "report") quarantine();
  } else if (d.f) { views[d.v].filter = d.f; render(d.v); }
  else if (d.ai) inspect(d.v, +d.ai);
  else if (d.a) { toast(await api.action(d.a, +d.id, d.v === "l")); telemetry(); }
  else if (d.restore) { toast(await api.restore(d.restore)); quarantine(); }
  else if (b.id === "pick") $("folder").value = await api.pick_folder() || $("folder").value;
  else if (b.id === "start") {
    if (d.busy) return api.stop();
    if (await api.start($("folder").value)) fresh($("folder").value);
    else toast("Укажите существующую папку и дождитесь конца Live-аудита");
  } else if (b.id === "installer") {
    const path = await api.pick_installer();
    if (!path) return;
    if (await api.start_installer(path)) fresh(path);
    else toast("Дождитесь конца текущей проверки");
  } else if (b.id === "ctx") {
    toast(await api.context_menu_toggle());
    contextMenu();
  } else if (b.id === "live-start") {
    if (d.busy) return api.live_stop();
    if (await api.live_start()) { delete sel.l; views.l = blank(); clearAi("l"); render("l"); }
    else toast("Дождитесь конца сканирования");
  } else if (b.id === "export") toast(await api.export());
  else if (b.id === "save") toast(await api.save_settings({ keys: lines("keys"), whitelist: lines("whitelist"), delay: Math.max(15, +$("delay").value || 15.5), api_base: $("api_base").value.trim(), groq_key: $("groq_key").value.trim(), groq_model: $("groq_model").value.trim() })), telemetry();
  else if (b.id === "update") {
    const u = await api.check_update();
    modal(`<p>${esc(u.message)}</p>${u.tag ? `<button class="accent" data-dl="${esc(u.tag)}">Скачать .exe</button>` : ""}`);
  } else if (d.dl) { b.textContent = "Скачивание…"; b.disabled = true; b.textContent = await api.download_update(d.dl); }
  else if (b.id === "donate") {
    const x = await api.donate();
    modal(`<img src="${x.qr}" alt="QR-код"><p>${esc(x.url)}</p><button data-copy="${esc(x.url)}">Копировать ссылку</button><button class="accent" id="donate-open">Открыть в браузере</button>`);
  } else if (b.id === "donate-open") await api.open_donate();
  else if (d.copy) {
    const t = document.createElement("textarea");
    t.value = d.copy; ($("modal").open ? $("modal") : document.body).append(t); t.select(); document.execCommand("copy"); t.remove();
    if (!b.classList.contains("mini")) return void (b.textContent = "Скопировано");
    b.classList.add("done");
    setTimeout(() => b.classList.remove("done"), 1400);
  }
});
$("search").addEventListener("input", () => render("s"));
$("live-search").addEventListener("input", () => render("l"));

window.addEventListener("pywebviewready", async () => {
  api = window.pywebview.api;
  const s = await api.get_settings();
  $("keys").value = s.keys.join("\n");
  $("whitelist").value = s.whitelist.join("\n");
  $("delay").value = s.delay;
  $("api_base").value = s.api_base;
  $("groq_key").value = s.groq_key;
  $("groq_model").value = s.groq_model;
  render();
  render("l");
  contextMenu();
  const target = await api.autostart();
  if (target) fresh(target);
  poll();
  telemetry();
  $("updot").hidden = !(await api.check_update()).tag;
});
document.addEventListener("keydown", e => e.key === "Enter" && e.target.dataset.row && e.target.click());
