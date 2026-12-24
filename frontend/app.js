const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const I18N = {
  ru: {scanner:'◎ Сканер',live:'∿ Live-аудит',quarNav:'▤ Карантин',settingsNav:'⚙ Настройки',update:'↻ Обновление',donate:'♡ Поддержать',folder:'Папки или файлы с играми и софтом',multi:'Несколько папок',selected:'Выбрано объектов: {n}',allFolders:'Все папки',rootFolder:'Корневая папка',pick:'Выбрать',installer:'Инсталлятор',scan:'Сканировать',stop:'Остановить',status:'Выберите папку и запустите сканирование',search:'Поиск по имени или пути',drop:'Перетащите папку или файл сюда',pickFolder:'Выбрать папку',checkInstaller:'Проверить инсталлятор',engines:'WinTrust, PE-Xray, эвристика скриптов, VirusTotal',audit:'Запустить аудит системы',liveStatus:'Проверяются процессы, автозагрузка и задачи Планировщика',report:'Отчёт',csv:'Сохранить CSV',quar:'Карантин',settings:'Настройки',keys:'API-ключи VirusTotal, по одному в строке',delay:'Пауза между запросами одного ключа, сек (не меньше 15)',publishers:'Доверенные издатели (точное имя CN)',aiLegend:'ИИ-инспектор (OpenAI-совместимый API)',keyA:'API-ключ',keyLink:'получить в Groq',keyB:', для localhost не обязателен',model:'Модель',privacy:'ИИ-анализ отправляет на указанный адрес ключ, имя и путь файла, сведения о нём и до 4 КБ содержимого.',ctxLegend:'Контекстное меню Проводника',ctxAdd:'Добавить в контекстное меню Windows',ctxRemove:'Удалить из контекстного меню',ctx_on:'Статус: включено',ctx_off:'Статус: выключено',ctx_stale:'Статус: прописан старый путь, добавьте заново',save:'Сохранить',close:'Закрыть',all:'Все',threat:'Угрозы',crack:'Кряки',clean:'Чисто',notfound:'Не найдено в VT',notfoundBtn:'Не найдено',suspicious:'Подозрительно',unchecked:'Не проверено',valid:'Подпись валидна',none:'Без подписи',bad:'Подпись повреждена или недоверенная',unknown:'Подпись не проверена',first400:'Показаны первые 400 из {n}. Уточните поиск.',select:'Выберите файл в списке, чтобы увидеть детали',path:'Путь',copy:'Копировать',entropy:'Энтропия {n} из 8.0',analyzing:'Анализирую…',runAi:'Запустить ИИ-анализ',vt:'Отчёт VT',explorer:'Открыть в папке',force:'Перепроверить',toQuar:'В карантин',aiBusy:'ИИ анализирует файл…',aiFail:'Не удалось выполнить ИИ-разбор',restore:'Восстановить',quarEmpty:'Карантин пуст',noPath:'Не удалось получить путь к файлу',wait:'Дождитесь конца текущей проверки',badFolder:'Укажите существующие папки или файлы и дождитесь конца Live-аудита',waitScan:'Дождитесь конца сканирования',counts:'Всего объектов: {t}, отсеяно по подписям: {s}, отправлено в VT: {v}',of:'из',download:'Скачать .exe',downloading:'Скачивание…',copyLink:'Копировать ссылку',open:'Открыть в браузере',copied:'Скопировано',qr:'QR-код'},
  en: {scanner:'◎ Scanner',live:'∿ Live audit',quarNav:'▤ Quarantine',settingsNav:'⚙ Settings',update:'↻ Update',donate:'♡ Donate',folder:'Folders or files with games and software',multi:'Multiple folders',selected:'Objects selected: {n}',allFolders:'All folders',rootFolder:'Root folder',pick:'Browse',installer:'Installer',scan:'Scan',stop:'Stop',status:'Choose a folder and start a scan',search:'Search by name or path',drop:'Drop a folder or file here',pickFolder:'Choose folder',checkInstaller:'Check an installer',engines:'WinTrust, PE-Xray, script heuristics, VirusTotal',audit:'Run system audit',liveStatus:'Checks processes, autorun and Task Scheduler jobs',report:'Report',csv:'Save CSV',quar:'Quarantine',settings:'Settings',keys:'VirusTotal API keys, one per line',delay:'Delay between requests per key, sec (at least 15)',publishers:'Trusted publishers (exact CN)',aiLegend:'AI inspector (OpenAI-compatible API)',keyA:'API key',keyLink:'get one at Groq',keyB:', optional for localhost',model:'Model',privacy:'AI analysis sends your key, the file name and path, file details and up to 4 KB of content to this address.',ctxLegend:'Explorer context menu',ctxAdd:'Add to Windows context menu',ctxRemove:'Remove from context menu',ctx_on:'Status: enabled',ctx_off:'Status: disabled',ctx_stale:'Status: old path registered, add it again',save:'Save',close:'Close',all:'All',threat:'Threats',crack:'Cracks',clean:'Clean',notfound:'Not found on VT',notfoundBtn:'Not found',suspicious:'Suspicious',unchecked:'Unchecked',valid:'Valid signature',none:'Unsigned',bad:'Broken or untrusted signature',unknown:'Signature not checked',first400:'Showing the first 400 of {n}. Narrow your search.',select:'Select a file to see details',path:'Path',copy:'Copy',entropy:'Entropy {n} of 8.0',analyzing:'Analyzing…',runAi:'Run AI analysis',vt:'VT report',explorer:'Show in folder',force:'Recheck',toQuar:'Quarantine',aiBusy:'AI is analyzing the file…',aiFail:'AI analysis failed',restore:'Restore',quarEmpty:'Quarantine is empty',noPath:'Could not get the file path',wait:'Wait for the current check to finish',badFolder:'Choose existing folders or files and wait for the Live audit to finish',waitScan:'Wait for the scan to finish',counts:'Total objects: {t}, skipped by signature: {s}, sent to VT: {v}',of:'of',download:'Download .exe',downloading:'Downloading…',copyLink:'Copy link',open:'Open in browser',copied:'Copied',qr:'QR code'}
};
const BACKEND_EN = [['Нечего восстанавливать или файл уже существует', 'Nothing to restore or the file already exists'], ['Файл изменился, запустите сканирование заново', 'File changed, scan again'], ['Не удалось удалить временную папку', 'Could not delete the temp folder'], ['Закодированная команда PowerShell', 'Encoded PowerShell command'], ['Файл изменился после сканирования', 'File changed after the scan'], ['Не удалось разобрать инсталлятор', 'Could not unpack the installer'], ['Не проверены источники: ', 'Sources not checked: '], ['Нет рабочего API-ключа', 'No working API key'], ['[Внутри инсталлятора]', '[Inside installer]'], ['Копия уже в карантине', 'A copy is already in quarantine'], ['Не удалось прочитать', 'Could not read'], ['Ожидает VirusTotal', 'Waiting for VirusTotal'], ['Проверка завершена', 'Check complete'], ['Чисто (Подпись)', 'Clean (signature)'], ['Файл недоступен', 'File unavailable'], ['Хэши и подписи', 'Hashes and signatures'], ['Не прочитано: ', 'Unreadable: '], ['Поиск файлов', 'Searching files'], ['Остановлено', 'Stopped'], ['Распаковка', 'Unpacking'], ['Локально: ', 'Local: '], ['Файлов: ', 'Files: '], ['Готово', 'Done']];
BACKEND_EN.push(...[['Пункт удалён из контекстного меню', 'Removed from the context menu'], ['Ошибка: записи в реестре не сохранились', 'Error: registry entries were not saved'], ['Пункт добавлен в контекстное меню. В Windows 11 пункт отображается в меню «Показать дополнительные параметры» (или Shift + ПКМ)', 'Added to the context menu. In Windows 11 it is under “Show more options” (or Shift + right-click)'], ['Не удалось изменить реестр', 'Could not change the registry'], ['Временный файл из инсталлятора: доступен только отчёт VT', 'Temporary installer file: only the VT report is available'], ['Дождитесь конца сканирования', 'Wait for the scan to finish'], ['Перемещено в карантин', 'Moved to quarantine'], ['Восстановлено', 'Restored'], ['Отчёт сохранён: ', 'Report saved: '], ['Настройки сохранены', 'Settings saved'], ['Ошибка: ', 'Error: '], ['Скачано: ', 'Downloaded: ']]);
BACKEND_EN.push(['Высокая энтропия (возможно, упакован криптором/протектором)', 'High entropy (possibly packed by a crypter/protector)'], ['Рентген: Энтропия ', 'X-ray: Entropy '], ['Импорты: не найдены', 'Imports: none found'], ['Импорты: ', 'Imports: '], ['Маркёры: ', 'Markers: ']);
BACKEND_EN.sort((a, b) => b[0].length - a[0].length); // длинные фразы первыми
let lang;
try { lang = localStorage.getItem("lang"); } catch {}
if (!I18N[lang]) lang = /^ru\b/i.test(navigator.language) ? "ru" : "en";
const currentLang = () => lang;
const t = (k, p = {}) => I18N[lang][k].replace(/\{(\w)\}/g, (m, n) => p[n]);
// перевод сообщений бэкенда; неизвестный текст остаётся как есть
const tr = s => lang === "ru" ? String(s ?? "") : BACKEND_EN.reduce((x, [ru, en]) => x.replaceAll(ru, en), String(s ?? ""));
const VERDICTS = ["all", "threat", "crack", "clean", "notfound", "suspicious", "unchecked"];
let api, ai = {}, noticed = "", picked = [];
const blank = () => ({ rows: [], since: 0, filter: "all", root: "" });
const views = { s: blank(), l: blank() }; // s: сканер, l: Live-аудит
const IDS = { s: ["verdicts", "list"], l: ["live-filters", "live-list"] };
const fmt = s => s.replace(/`([^`\n]+)`|\*\*([^\n]+?)\*\*/g, (m, code, bold) => code !== undefined ? `<code>${code}</code>` : `<strong>${fmt(bold)}</strong>`);
const md = s => fmt(esc(s)); // сначала экранирование

function toast(text) {
  if (!text) return;
  $("toast").textContent = tr(text);
  $("toast").classList.add("on");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => $("toast").classList.remove("on"), 4000);
}

const sel = {}, t0 = {};
const svg = (cls, d) => `<svg class="${cls}" viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>`;
const COPY_ICONS = svg("i-copy", "M5.5 5.5h8v8h-8zM10.500 5.500v-3h-8v8h3") + svg("i-check", "M3 8.500l3.500 3.500L13 4.500");
const AI_ICON = svg("i-ai", "M7 2l1.500 4.500L13 8l-4.500 1.500L7 14l-1.500-4.500L1 8l4.500-1.500zM13 1v4M11 3h4");
const copy = (label, v) => v ? `<div class="card"><small>${label}</small><code>${esc(v)}</code><button class="mini" data-copy="${esc(v)}" title="${t("copy")}" aria-label="${t("copy")}: ${label}">${COPY_ICONS}</button></div>` : "";
const entropy = r => (/(?:энтропи|entropy)\D*([0-8](?:[.,]\d+)?)/i.exec(r.xray || "") || [])[1]?.replace(",", ".");

const rootsOf = rows => [...new Set(rows.map(r => r.root).filter(Boolean))];

// список корневых папок; опции обновляются на месте, чтобы не закрывать открытый список во время скана
function rootFilter(all) {
  const view = views.s, box = $("root-filter"), roots = rootsOf(all);
  if (roots.length < 2 || !roots.includes(view.root)) view.root = "";
  box.hidden = roots.length < 2;
  const items = [["", `${t("allFolders")} (${all.length})`], ...roots.map(root => {
    const own = all.filter(r => r.root === root);
    const bad = ["threat", "suspicious"].map(k => [k, own.filter(r => r.verdict === k).length])
      .filter(([, n]) => n).map(([k, n]) => `, ${t(k)}: ${n}`).join("");
    return [root, `${root} (${own.length}${bad})`];
  })];
  items.forEach(([value, text], i) => {
    const o = box.options[i] || box.appendChild(new Option());
    if (o.value !== value) o.value = value;
    if (o.textContent !== text) o.textContent = text;
  });
  box.length = items.length;
  if (box.value !== view.root) box.value = view.root;
  box.title = view.root;
}

function render(v = "s") {
  const { rows, filter } = views[v], [filtersId, listId] = IDS[v];
  const all = rows.filter(Boolean), q = $(v === "s" ? "search" : "live-search").value.trim().toLowerCase();
  if (v === "s") rootFilter(all);
  const { root } = views[v], multi = rootsOf(all).length > 1;
  const scoped = root ? all.filter(r => r.root === root) : all;
  const count = (k, list = scoped) => k === "all" ? list.length : list.filter(r => r.verdict === k).length;
  $(filtersId).innerHTML = ["all", "threat", "crack", "suspicious", "notfound"].map(k => `<button data-f="${k}" data-v="${v}" class="${k === filter ? "on" : ""}">${t(k === "notfound" ? "notfoundBtn" : k)} <code>${count(k)}</code></button>`).join("");
  if (v === "s") {
    $("summary").textContent = VERDICTS.map(k => `${t(k)}: ${count(k, all)}`).join(", ");
    $("scan").classList.toggle("empty", !all.length && !$("start").dataset.busy);
  }
  const shown = scoped.filter(r => (filter === "all" || r.verdict === filter) && r.path.toLowerCase().includes(q));
  $(listId).innerHTML = shown.slice(0, 400).map(r => `<div class="row ${r.verdict} ${sel[v] === r.id ? "sel" : ""}" data-row="${r.id}" data-v="${v}" tabindex="0" title="${esc(r.path)}">
    <code>${esc((r.name.split(".").pop() || "").slice(0, 4))}</code><b>${esc(r.name)}</b><small>${esc([multi && r.root, tr(r.source) || r.publisher || t(r.sign)].filter(Boolean).join(" · "))}</small>
    <code>${entropy(r) || ""}</code><span>${t(r.verdict)} ${r.ratio}</span></div>`).join("")
    + (shown.length > 400 ? `<p>${t("first400", { n: shown.length })}</p>` : "");
  inspector(v);
}

function inspector(v) {
  const box = $(v === "s" ? "detail" : "live-detail"), r = views[v].rows[sel[v]];
  if (!r) return void (box.innerHTML = `<p>${t("select")}</p>`);
  const multi = rootsOf(views[v].rows.filter(Boolean)).length > 1;
  const e = entropy(r), a = ai[`${v}${r.id}:${lang}`], btn = (act, text) => `<button data-a="${act}" data-v="${v}" data-id="${r.id}">${text}</button>`;
  const html = `<div class="insp-body"><b>${esc(r.name)}</b><div class="verdict ${r.verdict}">${t(r.verdict)} <code>${r.ratio}</code></div>
    ${multi && r.root ? `<div class="card"><small>${t("rootFolder")}</small><code>${esc(r.root)}</code></div>` : ""}
    ${copy(t("path"), r.path)}${copy("SHA-256", r.sha)}
    <p>${t(r.sign)}${r.publisher ? ": " + esc(r.publisher) : ""}. ${esc(tr(r.note))}</p>
    ${r.source ? `<p>${esc(tr(r.source))}</p>` : ""}
    ${e ? `<small>${t("entropy", { n: e })}</small><div class="scale"><div style="width:${e * 12.5}%"></div></div>` : ""}
    ${r.xray ? `<code>${esc(tr(r.xray))}</code>` : ""}
    ${!r.inner || ["threat", "suspicious", "crack", "notfound"].includes(r.verdict) ? `<button class="ai-btn" data-ai="${r.id}" data-v="${v}" ${a?.busy ? "disabled" : ""}>${AI_ICON}${t(a?.busy ? "analyzing" : "runAi")}</button>` : ""}
    ${a ? `<div class="ai-out">${md(a.text)}</div>` : ""}
    </div><div class="bar insp-actions">${r.inner ? btn("vt", t("vt")) : btn("explorer", t("explorer")) + btn("vt", t("vt")) + btn("force", t("force")) + btn("quarantine", t("toQuar"))}</div>`;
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

window.dropped = async paths => {
  document.body.classList.remove("drag");
  if (!paths?.length) return toast(t("noPath"));
  document.querySelector('[data-tab="scan"]').click(); // результат виден на вкладке сканера
  if (await api.drop(paths)) fresh(paths); else toast(t("wait"));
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
    const text = phase !== "idle" ? `${tr(phase)}: ${done} ${t("of")} ${total}. ${tr(message)}` : tr(message);
    if (text) { $(pre + "status").removeAttribute("data-i18n"); $(pre + "status").textContent = text; }
    $(pre + "fill").style.width = total ? `${done / total * 100}%` : "0";
    const btn = $(live ? "live-start" : "start");
    btn.textContent = t(s.busy ? "stop" : live ? "audit" : "scan");
    btn.dataset.busy = s.busy ? "1" : "";
    if (live) $("live-count").textContent = t("counts", { t: s.total, s: s.signed, v: s.sent });
    eta(v, s.busy, done, total);
    if (s.rows.length) render(v);
    if (!live && s.status.notice && s.status.notice !== noticed) toast(noticed = s.status.notice); // toast сам переводит
  }
  setTimeout(poll, 700);
}

// выбор в поле ввода: один путь показываем как есть, несколько сводим в счётчик со списком в подсказке
function showPicked() {
  const many = picked.length > 1;
  $("folder").value = many ? t("selected", { n: picked.length }) : picked[0] || "";
  $("folder").title = many ? picked.join("\n") : "";
}
function select(paths) {
  picked = [].concat(paths);
  showPicked();
}
const target = () => picked.length > 1 ? picked : $("folder").value;

// новое сканирование: очищаем список
function fresh(paths) {
  select(paths);
  views.s = blank();
  delete sel.s;
  noticed = "";
  clearAi("s");
  render();
}

async function contextMenu() {
  const state = await api.context_menu_state();
  $("ctx-state").textContent = t("ctx_" + state);
  $("ctx").textContent = t(state === "on" ? "ctxRemove" : "ctxAdd");
}

async function inspect(v, id) {
  const asked = currentLang(), key = `${v}${id}:${asked}`, req = ai[key] = { busy: true, text: t("aiBusy") };
  render(v);
    try { req.text = (await api.ai(id, v === "l", asked)).text; }
  catch { req.text = t("aiFail"); }
  req.busy = false;
  if (ai[key] === req) render(v); // ответ от прошлого сканирования отбрасывается
}

const clearAi = v => Object.keys(ai).forEach(k => k[0] === v && delete ai[k]);

async function quarantine() {
  const list = await api.quarantined();
  $("qcount").textContent = list.length;
  $("quar").innerHTML = list.map(p => `<div class="row"><div><b>${esc(p)}</b></div><button data-restore="${esc(p)}">${t("restore")}</button></div>`).join("") || `<p>${t("quarEmpty")}</p>`;
}

function modal(html) {
  $("body").innerHTML = html;
  $("modal").showModal();
}

function applyLang(next) {
  lang = next;
  try { localStorage.setItem("lang", lang); } catch {}
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach(e => e.textContent = t(e.dataset.i18n));
  document.querySelectorAll("[data-i18n-ph]").forEach(e => e.placeholder = t(e.dataset.i18nPh));
  document.querySelectorAll("[data-lang]").forEach(b => { b.classList.toggle("on", b.dataset.lang === lang); b.setAttribute("aria-pressed", b.dataset.lang === lang); });
  if (picked.length > 1) showPicked();
  render(); render("l");
  if (api) { contextMenu(); quarantine(); }
}

const lines = id => $(id).value.split("\n").map(x => x.trim()).filter(Boolean);

document.addEventListener("click", async e => {
  const row = e.target.closest("[data-row]");
  if (row && api) { sel[row.dataset.v] = +row.dataset.row; return render(row.dataset.v); }
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (d.lang) return applyLang(d.lang);
  if (!api) return;
  if (d.win) api.window_control(d.win);
  else if (d.click) $(d.click).click();
  else if (d.tab) {
    document.querySelectorAll("[data-tab], section").forEach(x => x.classList.toggle("on", (x.dataset.tab || x.id) === d.tab));
    if (d.tab === "report") quarantine();
  } else if (d.f) { views[d.v].filter = d.f; render(d.v); }
  else if (d.ai) inspect(d.v, +d.ai);
  else if (d.a) { toast(await api.action(d.a, +d.id, d.v === "l")); telemetry(); }
  else if (d.restore) { toast(await api.restore(d.restore)); quarantine(); }
  else if (b.id === "pick") {
    const path = await api.pick_folder();
    if (path) select(path);
  } else if (b.id === "pick-multi") {
    const paths = await api.pick_folders();
    if (paths.length) select(paths);
  }
  else if (b.id === "start") {
    if (d.busy) return api.stop();
    const chosen = target();
    if (await api.start(chosen)) fresh(chosen);
    else toast(t("badFolder"));
  } else if (b.id === "installer") {
    const paths = await api.pick_installer();
    if (!paths.length) return;
    if (await api.start_installer(paths)) fresh(paths);
    else toast(t("wait"));
  } else if (b.id === "ctx") {
    toast(await api.context_menu_toggle());
    contextMenu();
  } else if (b.id === "live-start") {
    if (d.busy) return api.live_stop();
    if (await api.live_start()) { delete sel.l; views.l = blank(); clearAi("l"); render("l"); }
    else toast(t("waitScan"));
  } else if (b.id === "export") toast(await api.export());
  else if (b.id === "save") toast(await api.save_settings({ keys: lines("keys"), whitelist: lines("whitelist"), delay: Math.max(15, +$("delay").value || 15.5), api_base: $("api_base").value.trim(), groq_key: $("groq_key").value.trim(), groq_model: $("groq_model").value.trim() })), telemetry();
  else if (b.id === "update") {
    const u = await api.check_update();
    modal(`<p>${esc(tr(u.message))}</p>${u.tag ? `<button class="accent" data-dl="${esc(u.tag)}">${t("download")}</button>` : ""}`);
  } else if (d.dl) { b.textContent = t("downloading"); b.disabled = true; b.textContent = tr(await api.download_update(d.dl)); }
  else if (b.id === "donate") {
    const x = await api.donate();
    modal(`<img src="${x.qr}" alt="${t("qr")}"><p>${esc(x.url)}</p><button data-copy="${esc(x.url)}">${t("copyLink")}</button><button class="accent" id="donate-open">${t("open")}</button>`);
  } else if (b.id === "donate-open") await api.open_donate();
  else if (d.copy) {
    const t = document.createElement("textarea");
    t.value = d.copy; ($("modal").open ? $("modal") : document.body).append(t); t.select(); document.execCommand("copy"); t.remove();
    if (!b.classList.contains("mini")) return void (b.textContent = t("copied"));
    b.classList.add("done");
    setTimeout(() => b.classList.remove("done"), 1400);
  }
});
$("folder").addEventListener("input", () => { picked = []; $("folder").title = ""; }); // ручной ввод сбрасывает выбор
$("root-filter").addEventListener("change", e => { views.s.root = e.target.value; render("s"); });
$("search").addEventListener("input", () => render("s"));
$("live-search").addEventListener("input", () => render("l"));

applyLang(lang);

document.querySelector(".titlebar").addEventListener("mousedown", e => {
  if (e.button !== 0 || !api || e.target.closest("button, .lang-switch, [data-no-drag]")) return;
  e.preventDefault();
  e.stopImmediatePropagation(); // иначе параллельно сработает JS-перетаскивание pywebview
  api.start_drag();
});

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
  quarantine();
  const target = await api.autostart();
  if (target) fresh(target);
  poll();
  telemetry();
  $("updot").hidden = !(await api.check_update()).tag;
});
document.addEventListener("keydown", e => e.key === "Enter" && e.target.dataset.row && e.target.click());
