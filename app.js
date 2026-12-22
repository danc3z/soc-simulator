(function () {
  "use strict";

  const SHIFT_SIZE = 15;
  const MODES = { train: 0, std: 180, hard: 60 }; // seconds per incident, 0 = no SLA
  const PTS_VERDICT = 100, PTS_ACTION = 50, PTS_SPEED_MAX = 50;

  /* ================= i18n ================= */

  const T = {
    ru: {
      score: "Очки", alert: "Алерт", collectors: "Коллекторы", notifications: "Уведомления", profile: "Профиль",
      search_ph: "Поиск событий: user=e.ivanova eid=4625 или любой текст",
      footer: "© 2026 danc3z. Все права защищены. Учебный тренажёр, все хосты, пользователи и IP вымышлены.",
      nav_dash: "Дашборд", nav_inc: "Инциденты", nav_events: "Поиск событий", nav_assets: "Активы и учётки", nav_rules: "Правила корреляции", nav_reports: "Отчёт смены", nav_settings: "Настройки",
      intro_title: "Ночная смена начинается",
      intro_text: "Ты дежурный аналитик. Сейчас 03:00, в очередь начнут падать инциденты. Изучи события, граф, контекст и обогащение, реши, что это, и закрой инцидент. После каждого ответа будет разбор.",
      v_attack: "Атака", v_attack_d: "True Positive. Реальная вредоносная активность.",
      v_benign: "Шум", v_benign_d: "Активность реальная, но разрешённая или ожидаемая.",
      v_fp: "Ложное", v_fp_d: "False Positive. Правило сработало, а угрозы нет.",
      rules: "Очки: верная резолюция +100, верная мера реагирования +50, скорость до +50 в режимах с SLA.",
      start: "Начать смену", mode_title: "Режим",
      m_train: "Обучение", m_train_d: "Без таймера. Разбирайся спокойно.",
      m_std: "Стандарт", m_std_d: "3 минуты на инцидент.",
      m_hard: "Эксперт", m_hard_d: "60 секунд, как в час пик.",
      no_sla: "без SLA",
      w_open: "Открытые инциденты", w_eps: "Поток событий", w_src: "Инциденты по источникам", w_shift: "Смена",
      total: "всего", closed: "Закрыто", accuracy_s: "Точность", mttr: "MTTR", eps_unit: "соб/с",
      sev: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
      queue: "Очередь инцидентов", q_all: "Все", q_open: "Открытые", q_closed: "Закрытые",
      st_new: "новый", st_work: "в работе", st_done: "закрыт",
      f_assignee: "Исполнитель", f_created: "Создан", f_sla: "SLA", f_risk: "Риск", f_source: "Источник", f_events: "Событий",
      you: "ты (L1)",
      tab_events: "События", tab_graph: "Граф", tab_tree: "Дерево процессов", tab_timeline: "Таймлайн", tab_raw: "Сырые события", tab_rule: "Правило",
      hist_title: "Распределение событий", correlation: "Запрос правила корреляции", rule_info: "Описание правила",
      r_type: "Тип", r_corr: "корреляция", r_window: "Окно", r_author: "Автор", r_author_v: "SOC content team",
      c_time: "Время", c_eid: "ID события", c_host: "Хост / цель", c_user: "Пользователь", c_src: "Источник", c_info: "Детали", c_inc: "Инцидент",
      raw: "Сырое событие",
      fields: "Поля", distinct: "уник.", filter: "Фильтр", pivot_hint: "Клик по значению фильтрует события",
      g_ip: "IP", g_host: "Хост / цель", g_user: "Учётка", g_hint: "Узлы можно перетаскивать",
      tree_hint: "Красным отмечены процессы, на которые сработала детекция",
      tools: "Инструменты аналитика", tool_eid: "Справочник ID событий", tool_dec: "Декодер Base64 / URL",
      dec_ph: "Вставь строку: base64 или %XX", dec_b64: "Base64", dec_url: "URL", dec_err: "Не удалось декодировать",
      journal: "Журнал инцидента", j_created: "Создан правилом", j_assigned: "Назначен", j_sla: "SLA запущен",
      j_res: "Резолюция", j_act: "Мера реагирования", j_comment: "Комментарий", j_closed: "Инцидент закрыт", j_breach: "SLA нарушен",
      decision: "Закрытие инцидента", step_verdict: "Резолюция", step_action: "Мера реагирования", step_comment: "Комментарий аналитика",
      comment_ph: "Необязательно: что увидел и почему так решил",
      submit: "Закрыть инцидент", next: "Следующий открытый инцидент", finish: "Завершить смену",
      time_left: "SLA", sec: "с", timeout: "SLA нарушен: время вышло",
      a_close: "Закрыть", a_escalate: "Эскалировать", a_isolate: "Изолировать хост", a_block_ip: "Заблокировать IP", a_block_account: "Заблокировать учётку",
      your_verdict: "Резолюция", your_action: "Мера", correct_is: "правильно", best: "лучше всего", acceptable: "также допустимо", none: "нет ответа",
      end_title: "Смена окончена", rank: "Рейтинг", accuracy: "Точность резолюций", best_score: "Твой рекорд",
      by_topic: "По темам", topic: "Тема", correct: "Верно", mistakes: "Разобрать ещё раз", no_mistakes: "Ни одной ошибки. Сильно.", again: "Новая смена",
      topics: { ad: "Windows и AD", edr: "EDR", web: "Веб и WAF", net: "Сеть", mail: "Почта и DLP" },
      ranks: ["Стажёр", "Junior", "L2-аналитик", "L3-аналитик"],
      no_shift: "Смена ещё не начата. Данные ниже показаны по всей базе сценариев.",
      no_shift_short: "Смена ещё не начата.",
      go_shift: "К смене",
      ev_title: "Поиск событий", ev_hint: "Синтаксис: поле=значение (user, host, src, eid) и любой текст. Пробел = И.", ev_found: "найдено", ev_limit: "показаны первые 300",
      as_title: "Активы и учётки", as_filter: "Фильтр по имени или значению",
      ru_title: "Правила корреляции", ru_hits: "Срабатываний в смене", ru_sev: "Критичность",
      rep_title: "Отчёт смены", rep_csv: "Скачать CSV", rep_end: "Завершить смену досрочно", rep_your: "Твоя резолюция", rep_right: "Правильно", rep_pts: "Очки", rep_time: "Время",
      dash_title: "Дашборд SOC", dash_topics: "Инциденты по темам", dash_hosts: "Топ хостов в событиях", dash_users: "Топ учёток в событиях", dash_sev: "Инциденты по критичности",
      set_title: "Настройки", set_lang: "Язык интерфейса", set_mode: "Режим следующей смены", set_splash: "Заставка при запуске", on: "вкл", off: "выкл",
      set_reset: "Сбросить рекорд", set_reset_confirm: "Нажми ещё раз для сброса", set_reset_done: "Рекорд сброшен", set_new: "Начать новую смену",
      mode_saved: "Режим сохранён, он применится к следующей смене",
      pop_coll: "Источники событий", pop_coll_ok: "в норме", pop_last: "последнее событие",
      pop_bell: "Открытые инциденты", pop_bell_empty: "Открытых инцидентов нет",
      pop_prof: "Аналитик L1, ночная смена", pop_prof_best: "Рекорд", pop_prof_mode: "Режим",
      csv_name: "soc-simulator-shift.csv"
    },
    en: {
      score: "Score", alert: "Alert", collectors: "Collectors", notifications: "Notifications", profile: "Profile",
      search_ph: "Search events: user=e.ivanova eid=4625 or any text",
      footer: "© 2026 danc3z. All rights reserved. Training game, all hosts, users and IPs are fictional.",
      nav_dash: "Dashboard", nav_inc: "Incidents", nav_events: "Event search", nav_assets: "Assets and accounts", nav_rules: "Correlation rules", nav_reports: "Shift report", nav_settings: "Settings",
      intro_title: "The night shift begins",
      intro_text: "You are the analyst on duty. It is 03:00 and incidents are about to hit the queue. Study the events, graph, context and enrichment, decide what it is and close the incident. Every answer comes with a breakdown.",
      v_attack: "Attack", v_attack_d: "True Positive. Real malicious activity.",
      v_benign: "Benign", v_benign_d: "Real activity, but authorized or expected.",
      v_fp: "False positive", v_fp_d: "The rule fired, but there is no threat.",
      rules: "Points: correct resolution +100, correct response +50, speed up to +50 in SLA modes.",
      start: "Start shift", mode_title: "Mode",
      m_train: "Training", m_train_d: "No timer. Take your time.",
      m_std: "Standard", m_std_d: "3 minutes per incident.",
      m_hard: "Expert", m_hard_d: "60 seconds, rush hour.",
      no_sla: "no SLA",
      w_open: "Open incidents", w_eps: "Event flow", w_src: "Incidents by source", w_shift: "Shift",
      total: "total", closed: "Closed", accuracy_s: "Accuracy", mttr: "MTTR", eps_unit: "ev/s",
      sev: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
      queue: "Incident queue", q_all: "All", q_open: "Open", q_closed: "Closed",
      st_new: "new", st_work: "in progress", st_done: "closed",
      f_assignee: "Assignee", f_created: "Created", f_sla: "SLA", f_risk: "Risk", f_source: "Source", f_events: "Events",
      you: "you (L1)",
      tab_events: "Events", tab_graph: "Graph", tab_tree: "Process tree", tab_timeline: "Timeline", tab_raw: "Raw events", tab_rule: "Rule",
      hist_title: "Event distribution", correlation: "Correlation rule query", rule_info: "Rule details",
      r_type: "Type", r_corr: "correlation", r_window: "Window", r_author: "Author", r_author_v: "SOC content team",
      c_time: "Time", c_eid: "Event ID", c_host: "Host / target", c_user: "User", c_src: "Source", c_info: "Details", c_inc: "Incident",
      raw: "Raw event",
      fields: "Fields", distinct: "distinct", filter: "Filter", pivot_hint: "Click a value to filter events",
      g_ip: "IP", g_host: "Host / target", g_user: "Account", g_hint: "Drag the nodes around",
      tree_hint: "Red marks processes the detection fired on",
      tools: "Analyst toolkit", tool_eid: "Event ID reference", tool_dec: "Base64 / URL decoder",
      dec_ph: "Paste a string: base64 or %XX", dec_b64: "Base64", dec_url: "URL", dec_err: "Could not decode",
      journal: "Incident log", j_created: "Created by rule", j_assigned: "Assigned to", j_sla: "SLA started",
      j_res: "Resolution", j_act: "Response", j_comment: "Comment", j_closed: "Incident closed", j_breach: "SLA breached",
      decision: "Close incident", step_verdict: "Resolution", step_action: "Response", step_comment: "Analyst comment",
      comment_ph: "Optional: what you saw and why you decided so",
      submit: "Close incident", next: "Next open incident", finish: "End shift",
      time_left: "SLA", sec: "s", timeout: "SLA breached: time is up",
      a_close: "Close", a_escalate: "Escalate", a_isolate: "Isolate host", a_block_ip: "Block IP", a_block_account: "Disable account",
      your_verdict: "Resolution", your_action: "Response", correct_is: "correct", best: "best", acceptable: "also acceptable", none: "no answer",
      end_title: "Shift over", rank: "Rank", accuracy: "Resolution accuracy", best_score: "Your best",
      by_topic: "By topic", topic: "Topic", correct: "Correct", mistakes: "Review again", no_mistakes: "Not a single mistake. Impressive.", again: "New shift",
      topics: { ad: "Windows & AD", edr: "EDR", web: "Web & WAF", net: "Network", mail: "Mail & DLP" },
      ranks: ["Trainee", "Junior", "L2 analyst", "L3 analyst"],
      no_shift: "The shift has not started. Data below covers the whole scenario base.",
      no_shift_short: "The shift has not started.",
      go_shift: "To the shift",
      ev_title: "Event search", ev_hint: "Syntax: field=value (user, host, src, eid) and any text. Space = AND.", ev_found: "found", ev_limit: "showing first 300",
      as_title: "Assets and accounts", as_filter: "Filter by name or value",
      ru_title: "Correlation rules", ru_hits: "Hits this shift", ru_sev: "Severity",
      rep_title: "Shift report", rep_csv: "Download CSV", rep_end: "End shift early", rep_your: "Your resolution", rep_right: "Correct", rep_pts: "Points", rep_time: "Time",
      dash_title: "SOC dashboard", dash_topics: "Incidents by topic", dash_hosts: "Top hosts in events", dash_users: "Top accounts in events", dash_sev: "Incidents by severity",
      set_title: "Settings", set_lang: "Interface language", set_mode: "Mode for the next shift", set_splash: "Splash screen on start", on: "on", off: "off",
      set_reset: "Reset best score", set_reset_confirm: "Click again to reset", set_reset_done: "Best score reset", set_new: "Start a new shift",
      mode_saved: "Mode saved, it applies to the next shift",
      pop_coll: "Event sources", pop_coll_ok: "healthy", pop_last: "last event",
      pop_bell: "Open incidents", pop_bell_empty: "No open incidents",
      pop_prof: "L1 analyst, night shift", pop_prof_best: "Best score", pop_prof_mode: "Mode",
      csv_name: "soc-simulator-shift.csv"
    }
  };

  // Event ID reference: neutral descriptions, no verdicts.
  const EID = {
    1: { ru: "Sysmon 1: создание процесса", en: "Sysmon 1: process creation" },
    3: { ru: "Sysmon 3: сетевое соединение", en: "Sysmon 3: network connection" },
    10: { ru: "Sysmon 10: доступ к процессу. GrantedAccess 0x1010 позволяет читать память", en: "Sysmon 10: process access. GrantedAccess 0x1010 allows reading memory" },
    11: { ru: "Sysmon 11: создание файла", en: "Sysmon 11: file created" },
    13: { ru: "Sysmon 13: запись значения реестра", en: "Sysmon 13: registry value set" },
    1102: { ru: "Журнал аудита безопасности очищен", en: "The security audit log was cleared" },
    4624: { ru: "Успешный вход. LogonType: 2 интерактивный, 3 сетевой, 10 RDP", en: "Successful logon. LogonType: 2 interactive, 3 network, 10 RDP" },
    4625: { ru: "Неудачный вход. Status 0xC000006A неверный пароль, 0xC0000064 нет учётки, 0xC000015B тип входа не разрешён", en: "Failed logon. Status 0xC000006A wrong password, 0xC0000064 no such user, 0xC000015B logon type not granted" },
    4672: { ru: "Вход с назначением специальных привилегий", en: "Special privileges assigned to new logon" },
    4688: { ru: "Создан новый процесс", en: "A new process has been created" },
    4723: { ru: "Попытка смены пароля пользователем", en: "An attempt was made to change an account's password" },
    4728: { ru: "Участник добавлен в глобальную группу безопасности", en: "A member was added to a security-enabled global group" },
    4729: { ru: "Участник удалён из глобальной группы безопасности", en: "A member was removed from a security-enabled global group" },
    4740: { ru: "Учётная запись заблокирована", en: "A user account was locked out" },
    4768: { ru: "Запрошен билет Kerberos TGT", en: "A Kerberos TGT was requested" },
    4769: { ru: "Запрошен билет на службу Kerberos (TGS). Шифрование: 0x12 AES256, 0x17 RC4", en: "A Kerberos service ticket (TGS) was requested. Encryption: 0x12 AES256, 0x17 RC4" },
    7045: { ru: "В системе установлена служба", en: "A service was installed in the system" },
    913100: { ru: "OWASP CRS 913100: User-Agent сканера безопасности", en: "OWASP CRS 913100: security scanner User-Agent" },
    930110: { ru: "OWASP CRS 930110: обход каталогов (../)", en: "OWASP CRS 930110: path traversal (../)" },
    941100: { ru: "OWASP CRS 941100: XSS (libinjection)", en: "OWASP CRS 941100: XSS (libinjection)" },
    941110: { ru: "OWASP CRS 941110: XSS, теги и обработчики событий", en: "OWASP CRS 941110: XSS, tags and event handlers" },
    941160: { ru: "OWASP CRS 941160: XSS, инъекция HTML", en: "OWASP CRS 941160: XSS, HTML injection" },
    942100: { ru: "OWASP CRS 942100: SQL-инъекция (libinjection)", en: "OWASP CRS 942100: SQL injection (libinjection)" },
    942190: { ru: "OWASP CRS 942190: SQL-инъекция, UNION и выполнение кода", en: "OWASP CRS 942190: SQL injection, UNION and code execution" },
    TRAFFIC: { ru: "Журнал сессий межсетевого экрана", en: "Firewall session log" },
    DNS: { ru: "Журнал запросов DNS-сервера", en: "DNS server query log" },
    MSG: { ru: "Журнал почтового шлюза", en: "Mail gateway log" },
    PROXY: { ru: "Журнал прокси-сервера", en: "Proxy log" },
    DLP: { ru: "Событие DLP-системы", en: "DLP event" },
    ACCESS: { ru: "Журнал доступа веб-сервера", en: "Web server access log" },
    RATE: { ru: "Ограничение частоты запросов WAF", en: "WAF rate limiting" },
    SANDBOX: { ru: "Вердикт песочницы", en: "Sandbox verdict" },
    OWA: { ru: "Вход в веб-почту Outlook", en: "Outlook Web Access logon" }
  };

  const VERDICTS = ["attack", "benign", "fp"];
  const ACTIONS = ["close", "escalate", "isolate", "block_ip", "block_account"];
  const SEVS = ["critical", "high", "medium", "low"];
  const SEV_COLOR = { critical: "#ff5c5c", high: "#ff8a3d", medium: "#f5b942", low: "#5aa9ff" };
  const SOURCES = ["WinSecurity", "Sysmon", "NGFW", "IDS", "DNS", "WAF", "WebApp", "Mail", "DLP", "Proxy", "Sandbox"];

  /* ================= state ================= */

  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ } },
    del(k) { try { localStorage.removeItem(k); } catch (e) { /* ignore */ } }
  };

  let lang = store.get("tp_lang", (navigator.language || "ru").toLowerCase().startsWith("ru") ? "ru" : "en");
  let mode = store.get("tp_mode", "std"); if (!(mode in MODES)) mode = "std";
  let view = "inc";
  let tab = "events";
  let qFilter = "all";
  let state = null;
  let timerId = null;
  let graphSim = null;
  let evQuery = "";
  let asQuery = "";
  let resetArmed = false;
  const eps = { value: 2140, series: Array.from({ length: 40 }, () => 2000 + Math.random() * 400) };

  const $app = document.getElementById("app");
  const $ = (id) => document.getElementById(id);
  const t = (k) => T[lang][k];
  const L = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v[lang] : v);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function shuffle(a) { const r = a.slice(); for (let i = r.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [r[i], r[j]] = [r[j], r[i]]; } return r; }
  function hash(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return Math.abs(h); }
  function riskOf(a) { const base = { critical: 90, high: 72, medium: 50, low: 28 }[a.severity] || 50; return Math.min(99, base + (hash(a.id) % 8)); }
  function sourceOf(a) { const m = /source=(\w+)/.exec(a.query || ""); return m ? m[1] : "SIEM"; }
  function incId(idx) { return "INC-1222-" + String(141 + idx).padStart(4, "0"); }
  function totalEvents(a) { return a.hist ? a.hist.data.reduce((x, y) => x + y, 0) : a.events.filter((e) => !e.more).length; }
  function shiftTime(i) { const m = 180 + i * 7; return `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`; }
  function scope() { return state ? state.queue : window.ALERTS; }
  function answered() { return state ? state.answers.filter(Boolean) : []; }
  function isDone(i) { return !!(state && state.answers[i]); }

  function toast(msg) {
    const el = $("toast"); el.textContent = msg; el.hidden = false;
    clearTimeout(toast.tm); toast.tm = setTimeout(() => { el.hidden = true; }, 2600);
  }

  function applyStatic() {
    document.documentElement.lang = lang;
    $("lang").textContent = lang === "ru" ? "EN" : "RU";
    document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  }

  function updateBar() {
    $("score").textContent = state ? state.score : 0;
    $("counter").textContent = state ? `${answered().length}/${state.queue.length}` : "0/0";
    $("clock").textContent = state ? shiftTime(state.i) : "03:00";
    $("bell").textContent = state ? state.queue.length - answered().length : 0;
    $("bell").hidden = !state || state.queue.length === answered().length;
    document.querySelectorAll(".rail-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  }

  /* ================= live EPS ================= */

  setInterval(() => {
    eps.value = Math.round(Math.max(1500, Math.min(3200, eps.value + (Math.random() - 0.5) * 220)));
    eps.series.push(eps.value); eps.series.shift();
    $("eps").textContent = eps.value;
    const sp = $("spark"); if (sp) sp.innerHTML = sparkInner();
    const ev = $("epsVal"); if (ev) ev.textContent = eps.value;
  }, 1000);

  function sparkInner() {
    const w = 200, h = 48, min = 1400, max = 3300;
    const pts = eps.series.map((v, i) => `${(i / (eps.series.length - 1) * w).toFixed(1)},${(h - (v - min) / (max - min) * h).toFixed(1)}`);
    return `<polygon points="0,${h} ${pts.join(" ")} ${w},${h}"></polygon><polyline points="${pts.join(" ")}"></polyline>`;
  }

  /* ================= navigation ================= */

  function go(v) {
    closePopover();
    stopGraph();
    view = v;
    updateBar();
    render();
  }

  function render() {
    stopGraph();
    if (view === "dash") return renderDash();
    if (view === "events") return renderEvents();
    if (view === "assets") return renderAssets();
    if (view === "rules") return renderRules();
    if (view === "reports") return renderReports();
    if (view === "settings") return renderSettings();
    if (!state) return renderIntro();
    if (state.finished) return renderEnd();
    return renderAlert(true);
  }

  function noShiftBanner(short) {
    return state ? "" : `<div class="banner">${esc(short ? t("no_shift_short") : t("no_shift"))} <button class="link" type="button" data-go="inc">${esc(t("go_shift"))}</button></div>`;
  }

  /* ================= intro ================= */

  function renderIntro() {
    stopTimer();
    updateBar();
    $app.className = "narrow";
    $app.innerHTML = `
      <section class="panel">
        <h1>SOC Simulator</h1>
        <h2>${esc(t("intro_title"))}</h2>
        <p>${esc(t("intro_text"))}</p>
        <div class="legend">
          <div class="attack"><b>${esc(t("v_attack"))}</b><br>${esc(t("v_attack_d"))}</div>
          <div class="benign"><b>${esc(t("v_benign"))}</b><br>${esc(t("v_benign_d"))}</div>
          <div class="fp"><b>${esc(t("v_fp"))}</b><br>${esc(t("v_fp_d"))}</div>
        </div>
        <div class="step-title">${esc(t("mode_title"))}</div>
        <div class="choices" id="modes">
          ${Object.keys(MODES).map((m) => `<button class="choice ${m === mode ? "selected" : ""}" type="button" data-m="${m}"><b>${esc(t("m_" + m))}</b><br><span class="muted">${esc(t("m_" + m + "_d"))}</span></button>`).join("")}
        </div>
        <p class="muted" style="margin-top:12px">${esc(t("rules"))}</p>
        <button class="btn-primary" id="start" type="button">${esc(t("start"))}</button>
      </section>`;
    $app.querySelectorAll("#modes .choice").forEach((b) => {
      b.onclick = () => { mode = b.dataset.m; store.set("tp_mode", mode); markSelected("#modes", b); };
    });
    $("start").onclick = startShift;
  }

  function startShift() {
    const queue = shuffle(window.ALERTS).slice(0, SHIFT_SIZE);
    state = {
      queue, i: 0, score: 0, answers: new Array(queue.length).fill(null),
      lefts: new Array(queue.length).fill(MODES[mode]),
      time: MODES[mode], finished: false,
      verdict: null, action: null, filter: null, t0: 0
    };
    tab = "events"; qFilter = "all"; view = "inc";
    renderAlert(false);
  }

  /* ================= widgets ================= */

  function widgetsHtml() {
    const open = state.queue.filter((_, idx) => !isDone(idx));
    const counts = SEVS.map((s) => open.filter((a) => a.severity === s).length);
    const total = open.length;
    const C = 2 * Math.PI * 34;
    let offset = 0;
    const segs = SEVS.map((s, k) => {
      if (!counts[k] || !total) return "";
      const len = counts[k] / total * C;
      const seg = `<circle cx="42" cy="42" r="34" stroke="${SEV_COLOR[s]}" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 42 42)"></circle>`;
      offset += len; return seg;
    }).join("");

    const bySrc = {};
    state.queue.forEach((a) => { const s = sourceOf(a); bySrc[s] = (bySrc[s] || 0) + 1; });
    const srcMax = Math.max(1, ...Object.values(bySrc));
    const srcRows = Object.keys(bySrc).sort((x, y) => bySrc[y] - bySrc[x]).slice(0, 5)
      .map((s) => `<div class="hbar"><span>${esc(s)}</span><div class="track"><div class="fill" style="width:${bySrc[s] / srcMax * 100}%"></div></div><b>${bySrc[s]}</b></div>`).join("");

    const ans = answered();
    const ok = ans.filter((x) => x.vOk).length;
    const mttr = ans.length ? Math.round(ans.reduce((s, x) => s + x.spent, 0) / ans.length) : 0;

    return `
      <div class="widgets">
        <div class="widget">
          <div class="pane-title">${esc(t("w_open"))}</div>
          <div class="donut-wrap">
            <svg class="donut" viewBox="0 0 84 84"><circle cx="42" cy="42" r="34" stroke="#1d2833"></circle>${segs}
              <text x="42" y="46" text-anchor="middle">${total}</text><text class="cap" x="42" y="57" text-anchor="middle">${esc(t("total"))}</text></svg>
            <ul class="sev-list">${SEVS.map((s, k) => `<li><i style="background:${SEV_COLOR[s]}"></i>${esc(t("sev")[s])}<b>${counts[k]}</b></li>`).join("")}</ul>
          </div>
        </div>
        <div class="widget">
          <div class="pane-title">${esc(t("w_eps"))} <span><b id="epsVal">${eps.value}</b> ${esc(t("eps_unit"))}</span></div>
          <svg class="spark" id="spark" viewBox="0 0 200 48" preserveAspectRatio="none">${sparkInner()}</svg>
        </div>
        <div class="widget"><div class="pane-title">${esc(t("w_src"))}</div><div class="hbars">${srcRows}</div></div>
        <div class="widget">
          <div class="pane-title">${esc(t("w_shift"))}</div>
          <div class="kv">
            <span>${esc(t("closed"))}</span><b>${ans.length}/${state.queue.length}</b>
            <span>${esc(t("accuracy_s"))}</span><b>${ans.length ? Math.round(ok / ans.length * 100) : 0}%</b>
            <span>${esc(t("mttr"))}</span><b>${mttr} ${esc(t("sec"))}</b>
          </div>
          <div class="progress"><i style="width:${ans.length / state.queue.length * 100}%"></i></div>
        </div>
      </div>`;
  }

  /* ================= queue ================= */

  function queueHtml() {
    return state.queue.map((a, idx) => {
      const ans = state.answers[idx];
      if (qFilter === "open" && ans) return "";
      if (qFilter === "closed" && !ans) return "";
      let cls = "q-item", st = t("st_new"), mark = "";
      if (ans) { cls += " done"; st = t("st_done"); mark = ans.vOk && ans.aOk ? '<span class="ok">✓</span>' : '<span class="bad">✗</span>'; }
      else if (idx === state.i) st = t("st_work");
      if (idx === state.i) cls += " current";
      return `<li><button type="button" class="${cls}" data-idx="${idx}">
        <span class="sev-dot ${esc(a.severity)}"></span>
        <span class="q-body">
          <span class="q-top"><span class="q-id">${incId(idx)}</span><span>${shiftTime(idx)}</span></span>
          <span class="q-name">${esc(L(a.rule))}</span>
          <span class="q-st">${esc(a.ruleId)} · ${esc(st)} ${mark}</span>
        </span>
      </button></li>`;
    }).join("");
  }

  function bindQueue() {
    $app.querySelectorAll("#queue .q-item").forEach((b) => { b.onclick = () => openIncident(Number(b.dataset.idx)); });
    $app.querySelectorAll("#qchips .chip").forEach((c) => {
      c.onclick = () => {
        qFilter = c.dataset.q;
        $app.querySelectorAll("#qchips .chip").forEach((x) => x.classList.toggle("on", x === c));
        $("queue").innerHTML = queueHtml(); bindQueue();
      };
    });
  }

  function openIncident(idx) {
    if (!state || idx === state.i && view === "inc") return;
    if (!isDone(state.i)) state.lefts[state.i] = state.left;
    state.i = idx;
    view = "inc";
    renderAlert(false);
  }

  /* ================= incident tabs ================= */

  function histHtml(a) {
    if (!a.hist) return "";
    const d = a.hist.data, max = Math.max(1, ...d), w = 100 / d.length;
    const bars = d.map((v, i) => { const h = v / max * 66; return `<rect class="${v === max && v > 0 ? "peak" : ""}" x="${(i * w + w * 0.12).toFixed(2)}" y="${(70 - h).toFixed(2)}" width="${(w * 0.76).toFixed(2)}" height="${h.toFixed(2)}"><title>${v}</title></rect>`; }).join("");
    const [hh, mm] = a.hist.start.split(":").map(Number);
    const endM = hh * 60 + mm + a.hist.step * (d.length - 1);
    const end = `${String(Math.floor(endM / 60) % 24).padStart(2, "0")}:${String(endM % 60).padStart(2, "0")}`;
    return `<div class="hist"><div class="pane-title">${esc(t("hist_title"))} <span>${a.hist.step}m · max ${max}</span></div>
      <svg viewBox="0 0 100 70" preserveAspectRatio="none">${bars}</svg>
      <div class="hist-axis"><span>${esc(a.hist.start)}</span><span>${end}</span></div></div>`;
  }

  function rawEvent(e, a) {
    if (sourceOf(a) === "WinSecurity") {
      return [`TimeCreated=2026-12-22T${e.t}`, `EventID=${e.eid}`, `Computer=${e.host}.corp.local`, e.user ? `TargetUserName=${e.user}` : "", e.src ? `IpAddress=${e.src}` : "", e.info].filter(Boolean).join("\n");
    }
    return [`timestamp=2026-12-22T${e.t}`, `source=${sourceOf(a)}`, `event=${e.eid}`, `dest=${e.host}`, e.user ? `user=${e.user}` : "", e.src ? `src_ip=${e.src}` : "", e.info].filter(Boolean).join("\n");
  }

  function eventRows(list) {
    return list.map(({ e, n, a, idx }) => {
      if (e.more) return `<tr class="more"><td colspan="${idx !== undefined ? 7 : 6}">… ${esc(L(e.more))}</td></tr>`;
      const key = `${idx !== undefined ? idx : "c"}-${n}`;
      return `<tr class="ev" data-key="${key}">${idx !== undefined ? `<td><button class="link" type="button" data-open="${idx}">${incId(idx)}</button></td>` : ""}<td>${esc(e.t)}</td><td>${esc(e.eid)}</td><td>${esc(e.host)}</td><td>${esc(e.user || "-")}</td><td>${esc(e.src || "-")}</td><td class="info">${esc(e.info)}</td></tr>
        <tr class="raw" data-raw="${key}" hidden><td colspan="${idx !== undefined ? 7 : 6}"><div class="raw-title">${esc(t("raw"))}</div><pre class="rawtxt">${esc(rawEvent(e, a))}</pre></td></tr>`;
    }).join("");
  }

  function bindRawRows(root) {
    root.querySelectorAll("tr.ev").forEach((row) => {
      row.onclick = (ev) => {
        if (ev.target.closest("[data-open]")) return;
        const raw = root.querySelector(`tr[data-raw="${row.dataset.key}"]`);
        raw.hidden = !raw.hidden; row.classList.toggle("open", !raw.hidden);
      };
    });
    root.querySelectorAll("[data-open]").forEach((b) => { b.onclick = () => openIncident(Number(b.dataset.open)); });
  }

  function eventsTab(a) {
    const f = state.filter;
    const chip = f ? `<div class="filter-chip">${esc(t("filter"))}: <code>${esc(f.k)}=${esc(f.v)}</code> <button type="button" id="clearFilter" aria-label="Clear">✕</button></div>` : "";
    const list = a.events.map((e, n) => ({ e, n, a })).filter(({ e }) => !f || (!e.more && String(e[f.k]) === String(f.v)));
    return `${histHtml(a)}${chip}
      <div class="table-wrap"><table class="events">
        <thead><tr><th>${esc(t("c_time"))}</th><th>${esc(t("c_eid"))}</th><th>${esc(t("c_host"))}</th><th>${esc(t("c_user"))}</th><th>${esc(t("c_src"))}</th><th>${esc(t("c_info"))}</th></tr></thead>
        <tbody>${eventRows(list)}</tbody></table></div>`;
  }

  function timelineTab(a) {
    return `<ul class="timeline">${a.events.map((e) => e.more
      ? `<li class="gap"><div class="tl-time">…</div><div class="muted">${esc(L(e.more))}</div></li>`
      : `<li><div class="tl-time">${esc(e.t)}</div><div class="tl-main">${esc(e.eid)} · ${esc(e.host)} · ${esc(e.user || "-")}${e.src ? " ← " + esc(e.src) : ""}</div><div class="tl-info">${esc(e.info)}</div></li>`).join("")}</ul>`;
  }

  function rawTab(a) { return a.events.filter((e) => !e.more).map((e) => `<div class="raw-block"><pre class="rawtxt">${esc(rawEvent(e, a))}</pre></div>`).join(""); }

  function ruleTab(a) {
    const win = a.hist ? `${a.hist.data.length * a.hist.step} min` : "-";
    return `<div class="pane-title">${esc(t("correlation"))}</div><code class="query">${esc(a.query)}</code>
      <div class="ctx-box rule-meta"><div class="card-title">${esc(t("rule_info"))}<span>${esc(a.ruleId)}</span></div>
        <dl><dt>${esc(t("r_type"))}</dt><dd>${esc(t("r_corr"))}</dd><dt>${esc(t("f_source"))}</dt><dd>${esc(sourceOf(a))}</dd>
        <dt>${esc(t("r_window"))}</dt><dd>${esc(win)}</dd><dt>${esc(t("r_author"))}</dt><dd>${esc(t("r_author_v"))}</dd></dl></div>`;
  }

  function treeTab(a) {
    const node = (p) => `<li><div class="tn ${p.flag ? "flag" : ""}">
        <span class="tn-name">${esc(p.n)}</span><span class="tn-pid">PID ${esc(p.pid)}</span>${p.user ? `<span class="tn-user">${esc(p.user)}</span>` : ""}
        ${p.cmd ? `<div class="tn-cmd">${esc(p.cmd)}</div>` : ""}${p.net ? `<div class="tn-net">⇄ ${esc(p.net)}</div>` : ""}
      </div>${p.kids && p.kids.length ? `<ul>${p.kids.map(node).join("")}</ul>` : ""}</li>`;
    return `<div class="muted small">${esc(t("tree_hint"))}</div><ul class="ptree">${node(a.tree)}</ul>`;
  }

  /* ---------- live investigation graph (force layout, draggable) ---------- */

  function graphTab() {
    return `<div class="graph">
      <div class="graph-legend"><span class="ip">${esc(t("g_ip"))}</span><span class="host">${esc(t("g_host"))}</span><span class="user">${esc(t("g_user"))}</span><em>${esc(t("g_hint"))}</em></div>
      <svg id="gsvg" viewBox="0 0 700 380"></svg></div>`;
  }

  function startGraph(a) {
    stopGraph();
    const svg = $("gsvg"); if (!svg) return;
    const W = 700, H = 380;
    const evs = a.events.filter((e) => !e.more);
    const nodes = [], byKey = {};
    const add = (type, v) => {
      const k = type + "|" + v;
      if (!byKey[k]) {
        const xBias = type === "src" ? 0.18 : type === "host" ? 0.5 : 0.82;
        byKey[k] = { k, type, v, x: W * xBias + (Math.random() - 0.5) * 40, y: H / 2 + (Math.random() - 0.5) * 160, vx: 0, vy: 0, xBias, fixed: false };
        nodes.push(byKey[k]);
      }
      return byKey[k];
    };
    const edgeMap = {};
    evs.forEach((e) => {
      const h = add("host", e.host);
      if (e.src) { const s = add("src", e.src); const k = s.k + ">" + h.k; edgeMap[k] = edgeMap[k] || { s, t: h, c: 0 }; edgeMap[k].c++; }
      if (e.user) { const u = add("user", e.user); const k = u.k + ">" + h.k; edgeMap[k] = edgeMap[k] || { s: u, t: h, c: 0 }; edgeMap[k].c++; }
    });
    const edges = Object.values(edgeMap);
    const ico = { src: "IP", host: "H", user: "U" };

    svg.innerHTML = `<g id="gEdges">${edges.map((e, i) => `<line class="g-edge" data-i="${i}"></line><text class="g-cnt" data-ci="${i}" text-anchor="middle">${e.c}</text>`).join("")}</g>
      <g id="gNodes">${nodes.map((n, i) => `<g class="g-node ${n.type === "src" ? "ip" : n.type}" data-n="${i}"><circle r="18"></circle><text class="g-ico" text-anchor="middle" y="4">${ico[n.type]}</text><text class="g-lbl" text-anchor="middle" y="34">${esc(n.v)}</text></g>`).join("")}</g>`;
    const lineEls = svg.querySelectorAll("line.g-edge");
    const cntEls = svg.querySelectorAll("text.g-cnt");
    const nodeEls = svg.querySelectorAll("g.g-node");

    let alpha = 1, drag = null, tick = 0;
    function step() {
      tick++;
      const k = alpha;
      for (let i = 0; i < nodes.length; i++) {
        const a1 = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          let dx = a1.x - b.x, dy = a1.y - b.y; let d2 = dx * dx + dy * dy; if (d2 < 1) { dx = Math.random(); dy = Math.random(); d2 = 1; }
          const f = 2600 / d2 * k; const d = Math.sqrt(d2);
          a1.vx += dx / d * f; a1.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
        }
        a1.vx += (W * a1.xBias - a1.x) * 0.012 * k;
        a1.vy += (H / 2 - a1.y) * 0.006 * k;
        // gentle idle drift so the graph feels alive
        a1.vx += Math.sin((tick + i * 37) / 90) * 0.02;
        a1.vy += Math.cos((tick + i * 53) / 110) * 0.02;
      }
      edges.forEach((e) => {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - 150) * 0.02 * k;
        e.s.vx += dx / d * f; e.s.vy += dy / d * f; e.t.vx -= dx / d * f; e.t.vy -= dy / d * f;
      });
      nodes.forEach((n) => {
        if (n.fixed) { n.vx = 0; n.vy = 0; return; }
        n.vx *= 0.82; n.vy *= 0.82;
        n.x = Math.max(30, Math.min(W - 30, n.x + n.vx));
        n.y = Math.max(26, Math.min(H - 40, n.y + n.vy));
      });
      alpha = Math.max(0.12, alpha * 0.985);
      edges.forEach((e, i) => {
        lineEls[i].setAttribute("x1", e.s.x); lineEls[i].setAttribute("y1", e.s.y);
        lineEls[i].setAttribute("x2", e.t.x); lineEls[i].setAttribute("y2", e.t.y);
        cntEls[i].setAttribute("x", (e.s.x + e.t.x) / 2); cntEls[i].setAttribute("y", (e.s.y + e.t.y) / 2 - 5);
      });
      nodes.forEach((n, i) => nodeEls[i].setAttribute("transform", `translate(${n.x.toFixed(1)},${n.y.toFixed(1)})`));
      if (document.body.contains(svg)) graphSim = requestAnimationFrame(step); else graphSim = null;
    }

    function toSvg(ev) {
      const r = svg.getBoundingClientRect();
      return { x: (ev.clientX - r.left) / r.width * W, y: (ev.clientY - r.top) / r.height * H };
    }
    nodeEls.forEach((el, i) => {
      el.addEventListener("pointerdown", (ev) => { drag = nodes[i]; drag.fixed = true; el.classList.add("drag"); el.setPointerCapture(ev.pointerId); alpha = 0.8; });
      el.addEventListener("pointermove", (ev) => { if (drag !== nodes[i]) return; const p = toSvg(ev); drag.x = p.x; drag.y = p.y; });
      const end = () => { if (drag === nodes[i]) { drag.fixed = false; drag = null; el.classList.remove("drag"); } };
      el.addEventListener("pointerup", end); el.addEventListener("pointercancel", end);
      el.addEventListener("mouseenter", () => highlight(i, true));
      el.addEventListener("mouseleave", () => highlight(i, false));
    });
    function highlight(i, on) {
      const n = nodes[i];
      edges.forEach((e, j) => lineEls[j].classList.toggle("hl", on && (e.s === n || e.t === n)));
    }
    graphSim = requestAnimationFrame(step);
  }

  function stopGraph() { if (graphSim) { cancelAnimationFrame(graphSim); graphSim = null; } }

  function tabList(a) { return ["events", "graph"].concat(a.tree ? ["tree"] : []).concat(["timeline", "raw", "rule"]); }

  function tabBody(a) {
    if (tab === "graph") return graphTab();
    if (tab === "tree" && a.tree) return treeTab(a);
    if (tab === "timeline") return timelineTab(a);
    if (tab === "raw") return rawTab(a);
    if (tab === "rule") return ruleTab(a);
    return eventsTab(a);
  }

  /* ================= context panel ================= */

  function fieldsHtml(a) {
    const evs = a.events.filter((e) => !e.more);
    const keys = [["user", "c_user"], ["src", "c_src"], ["host", "c_host"], ["eid", "c_eid"]];
    return keys.map(([k, label]) => {
      const cnt = {};
      evs.forEach((e) => { const v = e[k]; if (v !== undefined && v !== "") cnt[v] = (cnt[v] || 0) + 1; });
      const vals = Object.keys(cnt).sort((x, y) => cnt[y] - cnt[x]);
      if (!vals.length) return "";
      const n = evs.length;
      return `<div class="field"><div class="field-name"><b>${esc(t(label))}</b><span>${vals.length} ${esc(t("distinct"))}</span></div>
        ${vals.slice(0, 3).map((v) => `<button type="button" class="fv" data-k="${k}" data-v="${esc(v)}" title="${esc(t("pivot_hint"))}"><span class="lbl"><i style="width:${cnt[v] / n * 100}%"></i><em>${esc(v)}</em></span><b>${Math.round(cnt[v] / n * 100)}%</b></button>`).join("")}</div>`;
    }).join("");
  }

  function cardHtml(c) {
    return `<div class="ctx-box"><div class="card-title">${esc(L(c.title))}<span>${esc(L(c.name))}</span></div>
      <dl>${c.rows.map((r) => `<dt>${esc(L(r[0]))}</dt><dd>${esc(L(r[1]))}</dd>`).join("")}</dl></div>`;
  }

  function toolsHtml(a) {
    const ids = [...new Set(a.events.filter((e) => !e.more).map((e) => e.eid))].filter((id) => EID[id]);
    return `<div class="ctx-box"><div class="pane-title">${esc(t("tools"))}</div>
      ${ids.length ? `<div class="step-title" style="margin-top:4px">${esc(t("tool_eid"))}</div><dl>${ids.map((id) => `<dt>${esc(id)}</dt><dd>${esc(L(EID[id]))}</dd>`).join("")}</dl>` : ""}
      <div class="step-title">${esc(t("tool_dec"))}</div>
      <textarea class="comment" id="decIn" placeholder="${esc(t("dec_ph"))}"></textarea>
      <div class="submit-row" style="margin-top:6px"><button class="choice" type="button" id="decB64">${esc(t("dec_b64"))}</button><button class="choice" type="button" id="decUrl">${esc(t("dec_url"))}</button></div>
      <pre class="rawtxt" id="decOut" style="margin-top:8px"></pre></div>`;
  }

  function decode(kind) {
    const inp = $("decIn").value.trim(), out = $("decOut");
    try {
      if (kind === "b64") {
        const bytes = Uint8Array.from(atob(inp.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
        const utf16 = bytes.length > 1 && bytes[1] === 0; // PowerShell -EncodedCommand is UTF-16LE
        out.textContent = new TextDecoder(utf16 ? "utf-16le" : "utf-8").decode(bytes);
      } else out.textContent = decodeURIComponent(inp.replace(/\+/g, " "));
    } catch (e) { out.textContent = t("dec_err"); }
  }

  function journalHtml(a) {
    const ans = state.answers[state.i];
    const ts = `22.12 ${shiftTime(state.i)}`;
    const items = [[ts, `${t("j_created")} ${a.ruleId}`], [ts, `${t("j_assigned")}: ${t("you")}`], [ts, state.time ? `${t("j_sla")}: ${state.time} ${t("sec")}` : `${t("f_sla")}: ${t("no_sla")}`]];
    if (ans) {
      if (ans.timedOut) items.push([ts, t("j_breach")]);
      items.push([ts, `${t("j_res")}: ${ans.verdict ? t("v_" + ans.verdict) : t("none")}`]);
      items.push([ts, `${t("j_act")}: ${ans.action ? t("a_" + ans.action) : t("none")}`]);
      if (ans.comment) items.push([ts, `${t("j_comment")}: ${ans.comment}`]);
      items.push([ts, t("j_closed")]);
    }
    return `<div class="ctx-box"><div class="pane-title">${esc(t("journal"))}</div><ul class="journal">${items.map((x) => `<li><span>${esc(x[0])}</span>${esc(x[1])}</li>`).join("")}</ul></div>`;
  }

  /* ================= incident screen ================= */

  function renderAlert(keepScroll) {
    stopTimer(); stopGraph();
    const a = state.queue[state.i];
    const done = isDone(state.i);
    state.verdict = null; state.action = null; state.filter = null; state.t0 = Date.now();
    state.left = state.lefts[state.i];
    if (!tabList(a).includes(tab)) tab = "events";
    updateBar();
    $app.className = "wide";
    const risk = riskOf(a);

    $app.innerHTML = `
      <div id="widgets">${widgetsHtml()}</div>
      <div class="siem">
        <aside class="queue">
          <div class="queue-head">
            <div class="pane-title">${esc(t("queue"))} <b>${state.queue.length}</b></div>
            <div class="chips" id="qchips">${["all", "open", "closed"].map((q) => `<button type="button" class="chip ${qFilter === q ? "on" : ""}" data-q="${q}">${esc(t("q_" + q))}</button>`).join("")}</div>
          </div>
          <ul id="queue">${queueHtml()}</ul>
        </aside>

        <section class="work">
          <div class="inc-head">
            <div class="inc-line">
              <span class="sev ${esc(a.severity)}">${esc(a.severity)}</span>
              <span class="inc-id">${incId(state.i)}</span>
              <span class="q-id">${esc(a.ruleId)}</span>
              <span class="status ${done ? "closed" : ""}" id="status">${esc(done ? t("st_done") : t("st_work"))}</span>
            </div>
            <h2 class="rule">${esc(L(a.rule))}</h2>
            <div class="inc-meta">
              <div><span>${esc(t("f_assignee"))}</span><b>${esc(t("you"))}</b></div>
              <div><span>${esc(t("f_created"))}</span><b>22.12 ${shiftTime(state.i)}</b></div>
              <div><span>${esc(t("f_sla"))}</span><b id="slaVal">${state.time ? `${state.left} ${esc(t("sec"))}` : esc(t("no_sla"))}</b></div>
              <div><span>${esc(t("f_source"))}</span><b>${esc(sourceOf(a))}</b></div>
              <div><span>${esc(t("f_events"))}</span><b>${totalEvents(a)}</b></div>
              <div><span>${esc(t("f_risk"))}</span><div class="risk"><b>${risk}</b><div class="track"><i style="width:${risk}%"></i></div></div></div>
            </div>
          </div>
          <div class="tabs" id="tabs">${tabList(a).map((k) => `<button class="tab ${tab === k ? "on" : ""}" type="button" data-tab="${k}">${esc(t("tab_" + k))}${k === "events" ? ` (${totalEvents(a)})` : ""}</button>`).join("")}</div>
          <div class="tab-body" id="tabBody">${tabBody(a)}</div>

          <div class="decision">
            <div class="pane-title">${esc(t("decision"))} <span id="timerLabel"></span></div>
            <div class="timer" id="timer"><i></i></div>
            <div class="step-title">${esc(t("step_verdict"))}</div>
            <div class="choices" id="verdicts">${VERDICTS.map((v) => `<button class="choice" type="button" data-v="${v}">${esc(t("v_" + v))}</button>`).join("")}</div>
            <div class="step-title">${esc(t("step_action"))}</div>
            <div class="choices" id="actions">${ACTIONS.map((x) => `<button class="choice" type="button" data-a="${x}">${esc(t("a_" + x))}</button>`).join("")}</div>
            <div class="step-title">${esc(t("step_comment"))}</div>
            <textarea class="comment" id="comment" placeholder="${esc(t("comment_ph"))}"></textarea>
            <div class="submit-row"><button class="btn-primary" id="submit" type="button" disabled>${esc(t("submit"))}</button></div>
            <div id="result"></div>
          </div>
        </section>

        <aside class="ctx">
          <div class="ctx-box"><div class="pane-title">${esc(t("fields"))}</div>${fieldsHtml(a)}</div>
          ${a.enrich.map(cardHtml).join("")}
          <div id="journal">${journalHtml(a)}</div>
          ${toolsHtml(a)}
        </aside>
      </div>`;

    bindTabBody(a);
    bindQueue();
    $app.querySelectorAll("#tabs .tab").forEach((b) => { b.onclick = () => switchTab(a, b.dataset.tab); });
    $app.querySelectorAll(".fv[data-k]").forEach((el) => { el.onclick = () => { state.filter = { k: el.dataset.k, v: el.dataset.v }; switchTab(a, "events"); }; });
    $app.querySelectorAll("#verdicts .choice").forEach((b) => { b.onclick = () => { if (isDone(state.i)) return; state.verdict = b.dataset.v; markSelected("#verdicts", b); checkReady(); }; });
    $app.querySelectorAll("#actions .choice").forEach((b) => { b.onclick = () => { if (isDone(state.i)) return; state.action = b.dataset.a; markSelected("#actions", b); checkReady(); }; });
    $("submit").onclick = () => submit(false);
    $("decB64").onclick = () => decode("b64");
    $("decUrl").onclick = () => decode("url");

    if (!keepScroll) window.scrollTo({ top: 0, behavior: "smooth" });
    if (done) showResult(false); else startTimer();
  }

  function switchTab(a, k) {
    stopGraph();
    tab = k;
    $app.querySelectorAll("#tabs .tab").forEach((x) => x.classList.toggle("on", x.dataset.tab === k));
    $("tabBody").innerHTML = tabBody(a);
    bindTabBody(a);
  }

  function bindTabBody(a) {
    const cf = $("clearFilter"); if (cf) cf.onclick = () => { state.filter = null; switchTab(a, "events"); };
    bindRawRows($("tabBody"));
    if (tab === "graph") startGraph(a);
  }

  function markSelected(sel, btn) { $app.querySelectorAll(sel + " .choice").forEach((b) => b.classList.remove("selected")); if (btn) btn.classList.add("selected"); }
  function checkReady() { const s = $("submit"); if (s) s.disabled = !(state.verdict && state.action); }

  /* ================= timer ================= */

  function startTimer() {
    stopTimer(); drawTimer();
    if (!state.time) return;
    timerId = setInterval(() => {
      state.left -= 1; state.lefts[state.i] = state.left; drawTimer();
      if (state.left <= 0) submit(true);
    }, 1000);
  }
  function stopTimer() { if (timerId) { clearInterval(timerId); timerId = null; } }
  function drawTimer() {
    const box = $("timer"); if (!box) return;
    if (!state.time) { box.firstElementChild.style.width = "100%"; $("timerLabel").textContent = `${t("time_left")}: ${t("no_sla")}`; return; }
    const left = Math.max(0, state.left);
    box.firstElementChild.style.width = (left / state.time * 100) + "%";
    box.classList.toggle("low", left <= 10);
    const txt = `${left} ${t("sec")}`;
    $("timerLabel").textContent = `${t("time_left")}: ${txt}`;
    const sla = $("slaVal"); if (sla) { sla.textContent = txt; sla.classList.toggle("sla-low", left <= 10); }
  }

  /* ================= answer ================= */

  function submit(timedOut) {
    if (isDone(state.i)) return;
    stopTimer();
    const a = state.queue[state.i];
    const vOk = state.verdict === a.verdict;
    const aOk = !!state.action && a.actions.includes(state.action);
    const speed = vOk && state.time ? Math.round(PTS_SPEED_MAX * Math.max(0, state.left) / state.time) : 0;
    const pts = (vOk ? PTS_VERDICT : 0) + (aOk ? PTS_ACTION : 0) + speed;
    state.score += pts;
    const comment = ($("comment") && $("comment").value.trim()) || "";
    state.answers[state.i] = { idx: state.i, alert: a, verdict: state.verdict, action: state.action, vOk, aOk, pts, timedOut, comment, spent: Math.round((Date.now() - state.t0) / 1000) };
    updateBar();
    $("widgets").innerHTML = widgetsHtml();
    $("queue").innerHTML = queueHtml(); bindQueue();
    $("journal").innerHTML = journalHtml(a);
    showResult(true);
  }

  function nextOpen() {
    const n = state.queue.length;
    for (let k = 1; k <= n; k++) { const j = (state.i + k) % n; if (!isDone(j)) return j; }
    return -1;
  }

  function showResult(scroll) {
    const a = state.queue[state.i], ans = state.answers[state.i];
    $app.querySelectorAll("#verdicts .choice").forEach((b) => {
      b.disabled = true;
      b.classList.toggle("correct", b.dataset.v === a.verdict);
      b.classList.toggle("wrong", b.dataset.v === ans.verdict && b.dataset.v !== a.verdict);
    });
    $app.querySelectorAll("#actions .choice").forEach((b) => {
      b.disabled = true;
      b.classList.toggle("correct", a.actions.includes(b.dataset.a));
      b.classList.toggle("wrong", b.dataset.a === ans.action && !a.actions.includes(b.dataset.a));
    });
    $("submit").style.display = "none";
    const cm = $("comment"); cm.value = ans.comment; cm.disabled = true;
    const st = $("status"); st.textContent = t("st_done"); st.classList.add("closed");
    $("timerLabel").textContent = "";

    const nxt = nextOpen();
    const alsoAct = a.actions.slice(1).map((x) => t("a_" + x)).join(", ");
    $("result").innerHTML = `
      <div class="result">
        ${ans.timedOut ? `<div class="line bad">${esc(t("timeout"))}</div>` : ""}
        <div class="line ${ans.vOk ? "ok" : "bad"}">${ans.vOk ? "✓" : "✗"} ${esc(t("your_verdict"))}: ${esc(ans.verdict ? t("v_" + ans.verdict) : t("none"))}${ans.vOk ? "" : ` → ${esc(t("correct_is"))}: <b>${esc(t("v_" + a.verdict))}</b>`}</div>
        <div class="line ${ans.aOk ? "ok" : "bad"}">${ans.aOk ? "✓" : "✗"} ${esc(t("your_action"))}: ${esc(ans.action ? t("a_" + ans.action) : t("none"))} → ${esc(t("best"))}: <b>${esc(t("a_" + a.actions[0]))}</b>${alsoAct ? `; ${esc(t("acceptable"))}: ${esc(alsoAct)}` : ""}</div>
        <div class="points">+${ans.pts}</div>
        ${a.mitre ? `<div class="mitre">MITRE ATT&amp;CK: ${esc(a.mitre)}</div>` : ""}
        <p>${esc(L(a.explain))}</p>
        <button class="btn-primary" id="next" type="button">${esc(nxt < 0 ? t("finish") : t("next"))}</button>
      </div>`;
    $("next").onclick = () => { if (nxt < 0) finishShift(); else openIncident(nxt); };
    if (scroll) $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  /* ================= end ================= */

  function finishShift() { stopTimer(); state.finished = true; view = "inc"; renderEnd(); }

  function renderEnd() {
    stopTimer();
    updateBar();
    const ans = answered(), n = ans.length;
    const max = n * (PTS_VERDICT + PTS_ACTION + (state.time ? PTS_SPEED_MAX : 0));
    const ratio = max ? state.score / max : 0;
    const rankIdx = ratio >= 0.85 ? 3 : ratio >= 0.65 ? 2 : ratio >= 0.4 ? 1 : 0;
    const best = Math.max(Number(store.get("tp_best", 0)) || 0, state.score);
    store.set("tp_best", String(best));
    const topics = {};
    ans.forEach((x) => { const k = x.alert.topic; topics[k] = topics[k] || { total: 0, ok: 0 }; topics[k].total++; if (x.vOk) topics[k].ok++; });
    const mistakes = ans.filter((x) => !x.vOk || !x.aOk);
    $app.className = "narrow";
    $app.innerHTML = `
      <section class="panel"><h2>${esc(t("end_title"))}</h2><div class="big">${state.score}</div>
        <div class="rank">${esc(t("rank"))}: <b>${esc(t("ranks")[rankIdx])}</b></div>
        <p>${esc(t("accuracy"))}: <b>${ans.filter((x) => x.vOk).length}/${n}</b> · ${esc(t("best_score"))}: <b>${best}</b></p></section>
      <section class="panel"><h2>${esc(t("by_topic"))}</h2><table class="plain"><thead><tr><th>${esc(t("topic"))}</th><th>${esc(t("correct"))}</th></tr></thead>
        <tbody>${Object.keys(topics).map((k) => `<tr><td>${esc(t("topics")[k] || k)}</td><td>${topics[k].ok}/${topics[k].total}</td></tr>`).join("")}</tbody></table></section>
      <section class="panel"><h2>${esc(t("mistakes"))}</h2>
        ${mistakes.length ? `<ul class="mistakes">${mistakes.map((x) => `<li><b>${esc(x.alert.ruleId)} ${esc(L(x.alert.rule))}</b><br>${esc(t("correct_is"))}: ${esc(t("v_" + x.alert.verdict))}, ${esc(t("a_" + x.alert.actions[0]))}</li>`).join("")}</ul>` : `<p>${esc(t("no_mistakes"))}</p>`}
        <button class="btn-primary" id="again" type="button">${esc(t("again"))}</button></section>`;
    $("again").onclick = () => { state = null; view = "inc"; renderIntro(); };
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /* ================= sections ================= */

  function allEvents() {
    const out = [];
    scope().forEach((a, idx) => a.events.forEach((e, n) => { if (!e.more) out.push({ e, n, a, idx: state ? idx : undefined }); }));
    return out;
  }

  function matchQuery(item, q) {
    const terms = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const e = item.e;
    return terms.every((term) => {
      const m = /^(user|host|src|eid|info)=(.+)$/.exec(term);
      if (m) return String(e[m[1]] == null ? "" : e[m[1]]).toLowerCase().includes(m[2].replace(/\*/g, ""));
      return [e.t, e.eid, e.host, e.user, e.src, e.info].join(" ").toLowerCase().includes(term);
    });
  }

  function renderEvents() {
    stopTimer();
    $app.className = "wide";
    const items = allEvents().filter((it) => !evQuery || matchQuery(it, evQuery));
    const shown = items.slice(0, 300);
    const withInc = !!state;
    $app.innerHTML = `${noShiftBanner(false)}
      <section class="panel">
        <h2>${esc(t("ev_title"))}</h2>
        <form id="evForm" class="searchbar"><input id="evQ" type="search" value="${esc(evQuery)}" placeholder="${esc(t("search_ph"))}"><button class="btn-primary" type="submit">↵</button></form>
        <p class="muted small">${esc(t("ev_hint"))} · <b>${items.length}</b> ${esc(t("ev_found"))}${items.length > 300 ? ` · ${esc(t("ev_limit"))}` : ""}</p>
        <div class="table-wrap"><table class="events" id="evTable">
          <thead><tr>${withInc ? `<th>${esc(t("c_inc"))}</th>` : ""}<th>${esc(t("c_time"))}</th><th>${esc(t("c_eid"))}</th><th>${esc(t("c_host"))}</th><th>${esc(t("c_user"))}</th><th>${esc(t("c_src"))}</th><th>${esc(t("c_info"))}</th></tr></thead>
          <tbody>${eventRows(shown.map((x) => withInc ? x : Object.assign({}, x, { idx: undefined })))}</tbody></table></div>
      </section>`;
    $("evForm").onsubmit = (ev) => { ev.preventDefault(); evQuery = $("evQ").value; $("gq").value = evQuery; renderEvents(); };
    bindRawRows($("evTable"));
    bindBannerLinks();
  }

  function renderAssets() {
    stopTimer();
    $app.className = "wide";
    const seen = {}, cards = [];
    scope().forEach((a) => a.enrich.forEach((c) => {
      const key = L(c.title) + "|" + L(c.name);
      if (seen[key]) return; seen[key] = 1; cards.push(c);
    }));
    const q = asQuery.trim().toLowerCase();
    const list = cards.filter((c) => !q || JSON.stringify([L(c.title), L(c.name), c.rows.map((r) => [L(r[0]), L(r[1])])]).toLowerCase().includes(q));
    $app.innerHTML = `${noShiftBanner(false)}
      <section class="panel"><h2>${esc(t("as_title"))} <span class="muted small">${list.length}</span></h2>
        <form id="asForm" class="searchbar"><input id="asQ" type="search" value="${esc(asQuery)}" placeholder="${esc(t("as_filter"))}"><button class="btn-primary" type="submit">↵</button></form>
        <div class="cards-grid">${list.map(cardHtml).join("")}</div></section>`;
    $("asForm").onsubmit = (ev) => { ev.preventDefault(); asQuery = $("asQ").value; renderAssets(); };
    $("asQ").oninput = () => { asQuery = $("asQ").value; clearTimeout(renderAssets.tm); renderAssets.tm = setTimeout(() => { const pos = $("asQ").selectionStart; renderAssets(); const el = $("asQ"); el.focus(); el.setSelectionRange(pos, pos); }, 250); };
    bindBannerLinks();
  }

  function renderRules() {
    stopTimer();
    $app.className = "wide";
    const rules = {};
    window.ALERTS.forEach((a) => { if (!rules[a.ruleId]) rules[a.ruleId] = { a, hits: 0 }; });
    if (state) state.queue.forEach((a) => { rules[a.ruleId].hits++; });
    const ids = Object.keys(rules).sort();
    $app.innerHTML = `${noShiftBanner(true)}
      <section class="panel"><h2>${esc(t("ru_title"))} <span class="muted small">${ids.length}</span></h2>
        <div class="rules-list">${ids.map((id) => { const r = rules[id]; return `<div class="rule-card">
          <div class="inc-line"><span class="sev ${esc(r.a.severity)}">${esc(r.a.severity)}</span><span class="q-id">${esc(id)}</span><span class="muted small">${esc(sourceOf(r.a))}</span>${state ? `<span class="chip ${r.hits ? "on" : ""}">${esc(t("ru_hits"))}: ${r.hits}</span>` : ""}</div>
          <div class="rule-name">${esc(L(r.a.rule))}</div><code class="query">${esc(r.a.query)}</code></div>`; }).join("")}</div></section>`;
    bindBannerLinks();
  }

  function renderReports() {
    stopTimer();
    $app.className = "wide";
    if (!state) { $app.innerHTML = noShiftBanner(true); bindBannerLinks(); return; }
    const rows = state.queue.map((a, idx) => {
      const x = state.answers[idx];
      return `<tr><td><button class="link" type="button" data-open="${idx}">${incId(idx)}</button></td><td><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span></td><td>${esc(L(a.rule))}</td>
        <td>${x ? esc(t("st_done")) : esc(t("st_new"))}</td>
        <td>${x ? `<span class="${x.vOk ? "ok" : "bad"}">${esc(x.verdict ? t("v_" + x.verdict) : t("none"))}</span>` : "-"}</td>
        <td>${x ? esc(t("v_" + a.verdict)) : "-"}</td><td>${x ? x.pts : "-"}</td><td>${x ? x.spent + " " + esc(t("sec")) : "-"}</td></tr>`;
    }).join("");
    $app.innerHTML = `<div id="widgets">${widgetsHtml()}</div>
      <section class="panel"><h2>${esc(t("rep_title"))}</h2>
        <div class="submit-row" style="margin:0 0 12px"><button class="choice" type="button" id="csv">${esc(t("rep_csv"))}</button>${state.finished ? "" : `<button class="choice" type="button" id="endEarly">${esc(t("rep_end"))}</button>`}</div>
        <div class="table-wrap"><table class="events"><thead><tr><th>${esc(t("c_inc"))}</th><th>Sev</th><th>${esc(t("nav_rules"))}</th><th>${esc(t("f_assignee"))}</th><th>${esc(t("rep_your"))}</th><th>${esc(t("rep_right"))}</th><th>${esc(t("rep_pts"))}</th><th>${esc(t("rep_time"))}</th></tr></thead><tbody id="repBody">${rows}</tbody></table></div>
      </section>`;
    $("csv").onclick = downloadCsv;
    const ee = $("endEarly"); if (ee) ee.onclick = () => { if (!answered().length) { toast(t("pop_bell_empty")); return; } finishShift(); };
    bindRawRows($app);
  }

  function downloadCsv() {
    const head = ["incident", "rule_id", "rule", "severity", "your_resolution", "correct_resolution", "your_response", "points", "seconds"];
    const lines = [head.join(";")].concat(state.queue.map((a, idx) => {
      const x = state.answers[idx];
      return [incId(idx), a.ruleId, L(a.rule), a.severity, x && x.verdict || "", x ? a.verdict : "", x && x.action || "", x ? x.pts : "", x ? x.spent : ""].map((v) => `"${String(v).replace(/"/g, '""')}"`).join(";");
    }));
    const blob = new Blob(["\ufeff" + lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a"); link.href = url; link.download = t("csv_name");
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function renderDash() {
    stopTimer();
    $app.className = "wide";
    const items = scope();
    const count = (fn) => { const m = {}; items.forEach((a) => { const k = fn(a); m[k] = (m[k] || 0) + 1; }); return m; };
    const evCount = (key) => { const m = {}; items.forEach((a) => a.events.forEach((e) => { if (!e.more && e[key]) m[e[key]] = (m[e[key]] || 0) + 1; })); return m; };
    const bars = (m, labelFn, color) => { const max = Math.max(1, ...Object.values(m)); return Object.keys(m).sort((x, y) => m[y] - m[x]).slice(0, 7).map((k) => `<div class="hbar"><span>${esc(labelFn ? labelFn(k) : k)}</span><div class="track"><div class="fill" style="width:${m[k] / max * 100}%;${color ? `background:${color(k)}` : ""}"></div></div><b>${m[k]}</b></div>`).join(""); };
    $app.innerHTML = `${noShiftBanner(false)}${state ? `<div id="widgets">${widgetsHtml()}</div>` : ""}
      <div class="dash-grid">
        <div class="widget"><div class="pane-title">${esc(t("dash_topics"))}</div><div class="hbars">${bars(count((a) => a.topic), (k) => t("topics")[k])}</div></div>
        <div class="widget"><div class="pane-title">${esc(t("dash_sev"))}</div><div class="hbars">${bars(count((a) => a.severity), (k) => t("sev")[k], (k) => SEV_COLOR[k])}</div></div>
        <div class="widget"><div class="pane-title">${esc(t("dash_hosts"))}</div><div class="hbars">${bars(evCount("host"))}</div></div>
        <div class="widget"><div class="pane-title">${esc(t("dash_users"))}</div><div class="hbars">${bars(evCount("user"))}</div></div>
        <div class="widget wide2"><div class="pane-title">${esc(t("w_eps"))} <span><b id="epsVal">${eps.value}</b> ${esc(t("eps_unit"))}</span></div><svg class="spark tall" id="spark" viewBox="0 0 200 48" preserveAspectRatio="none">${sparkInner()}</svg></div>
      </div>`;
    bindBannerLinks();
  }

  function renderSettings() {
    stopTimer();
    $app.className = "narrow";
    const splashOn = store.get("tp_splash", "1") === "1";
    $app.innerHTML = `<section class="panel"><h2>${esc(t("set_title"))}</h2>
      <div class="step-title">${esc(t("set_lang"))}</div>
      <div class="choices" id="setLang">${["ru", "en"].map((l) => `<button class="choice ${l === lang ? "selected" : ""}" type="button" data-l="${l}">${l === "ru" ? "Русский" : "English"}</button>`).join("")}</div>
      <div class="step-title">${esc(t("set_mode"))}</div>
      <div class="choices" id="setMode">${Object.keys(MODES).map((m) => `<button class="choice ${m === mode ? "selected" : ""}" type="button" data-m="${m}"><b>${esc(t("m_" + m))}</b><br><span class="muted">${esc(t("m_" + m + "_d"))}</span></button>`).join("")}</div>
      <div class="step-title">${esc(t("set_splash"))}</div>
      <div class="choices" id="setSplash"><button class="choice ${splashOn ? "selected" : ""}" type="button" data-s="1">${esc(t("on"))}</button><button class="choice ${!splashOn ? "selected" : ""}" type="button" data-s="0">${esc(t("off"))}</button></div>
      <div class="submit-row" style="margin-top:20px"><button class="choice" type="button" id="resetBest">${esc(t("set_reset"))}</button><button class="btn-primary" type="button" id="newShift">${esc(t("set_new"))}</button></div>
    </section>`;
    $app.querySelectorAll("#setLang .choice").forEach((b) => { b.onclick = () => { if (b.dataset.l !== lang) toggleLang(); }; });
    $app.querySelectorAll("#setMode .choice").forEach((b) => { b.onclick = () => { mode = b.dataset.m; store.set("tp_mode", mode); markSelected("#setMode", b); toast(t("mode_saved")); }; });
    $app.querySelectorAll("#setSplash .choice").forEach((b) => { b.onclick = () => { store.set("tp_splash", b.dataset.s); markSelected("#setSplash", b); }; });
    $("resetBest").onclick = () => {
      if (!resetArmed) { resetArmed = true; $("resetBest").textContent = t("set_reset_confirm"); setTimeout(() => { resetArmed = false; const el = $("resetBest"); if (el) el.textContent = t("set_reset"); }, 3000); return; }
      resetArmed = false; store.del("tp_best"); $("resetBest").textContent = t("set_reset"); toast(t("set_reset_done"));
    };
    $("newShift").onclick = () => { stopTimer(); startShift(); };
  }

  function bindBannerLinks() { $app.querySelectorAll("[data-go]").forEach((b) => { b.onclick = () => go(b.dataset.go); }); }

  /* ================= popovers ================= */

  function openPopover(anchor, html, bind) {
    const pop = $("popover");
    if (!pop.hidden && pop.dataset.anchor === anchor.id) { closePopover(); return; }
    pop.innerHTML = html; pop.hidden = false; pop.dataset.anchor = anchor.id;
    const r = anchor.getBoundingClientRect();
    pop.style.top = (r.bottom + 8) + "px";
    pop.style.right = Math.max(8, window.innerWidth - r.right) + "px";
    if (bind) bind(pop);
  }
  function closePopover() { const pop = $("popover"); pop.hidden = true; pop.dataset.anchor = ""; }
  document.addEventListener("click", (ev) => {
    const pop = $("popover");
    if (pop.hidden) return;
    if (pop.contains(ev.target) || ev.target.closest("#btnBell, #btnAvatar, #btnCollectors")) return;
    closePopover();
  });

  $("btnCollectors").onclick = (ev) => {
    const html = `<div class="pop-title">${esc(t("pop_coll"))}</div><ul class="pop-list">${SOURCES.map((s, i) => {
      const share = 4 + (hash(s) % 22);
      return `<li><span class="okdot"></span><b>${esc(s)}</b><span class="muted small">${esc(t("pop_coll_ok"))} · ${share}% EPS · ${esc(t("pop_last"))} ${1 + (i % 5)} ${esc(t("sec"))}</span></li>`;
    }).join("")}</ul>`;
    openPopover(ev.currentTarget, html);
  };

  $("btnBell").onclick = (ev) => {
    const open = state ? state.queue.map((a, idx) => ({ a, idx })).filter(({ idx }) => !isDone(idx)) : [];
    const html = `<div class="pop-title">${esc(t("pop_bell"))}</div>${open.length ? `<ul class="pop-list">${open.map(({ a, idx }) => `<li><button type="button" class="pop-item" data-open="${idx}"><span class="sev-dot ${esc(a.severity)}"></span><span><span class="q-id">${incId(idx)}</span> ${esc(L(a.rule))}</span></button></li>`).join("")}</ul>` : `<p class="muted small">${esc(t("pop_bell_empty"))}</p>`}`;
    openPopover(ev.currentTarget, html, (pop) => pop.querySelectorAll("[data-open]").forEach((b) => { b.onclick = () => { closePopover(); openIncident(Number(b.dataset.open)); }; }));
  };

  $("btnAvatar").onclick = (ev) => {
    const html = `<div class="pop-title">${esc(t("pop_prof"))}</div>
      <div class="kv" style="margin-bottom:8px"><span>${esc(t("pop_prof_best"))}</span><b>${esc(store.get("tp_best", "0"))}</b><span>${esc(t("pop_prof_mode"))}</span><b>${esc(t("m_" + mode))}</b><span>${esc(t("score"))}</span><b>${state ? state.score : 0}</b></div>
      <ul class="pop-list">
        <li><button type="button" class="pop-item" data-go="reports">${esc(t("nav_reports"))}</button></li>
        <li><button type="button" class="pop-item" data-go="settings">${esc(t("nav_settings"))}</button></li>
        ${state && !state.finished && answered().length ? `<li><button type="button" class="pop-item" id="popEnd">${esc(t("finish"))}</button></li>` : ""}
      </ul>`;
    openPopover(ev.currentTarget, html, (pop) => {
      pop.querySelectorAll("[data-go]").forEach((b) => { b.onclick = () => go(b.dataset.go); });
      const pe = pop.querySelector("#popEnd"); if (pe) pe.onclick = () => { closePopover(); finishShift(); };
    });
  };

  document.querySelectorAll("[data-view]").forEach((b) => { b.onclick = () => go(b.dataset.view); });

  $("gsearch").onsubmit = (ev) => { ev.preventDefault(); evQuery = $("gq").value; go("events"); };
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "/" && !/INPUT|TEXTAREA/.test(document.activeElement.tagName) && !$("splash")) { ev.preventDefault(); $("gq").focus(); }
    if (ev.key === "Escape") closePopover();
  });

  /* ================= language ================= */

  function toggleLang() {
    lang = lang === "ru" ? "en" : "ru";
    store.set("tp_lang", lang);
    applyStatic();
    closePopover();
    if (view === "inc" && state && !state.finished) {
      const keep = { v: state.verdict, a: state.action, tabNow: tab };
      if (!isDone(state.i)) state.lefts[state.i] = state.left;
      renderAlert(true);
      if (!isDone(state.i)) {
        if (keep.v) { state.verdict = keep.v; markSelected("#verdicts", $app.querySelector(`[data-v="${keep.v}"]`)); }
        if (keep.a) { state.action = keep.a; markSelected("#actions", $app.querySelector(`[data-a="${keep.a}"]`)); }
        checkReady();
      }
    } else render();
  }
  $("lang").onclick = toggleLang;

  /* ================= splash ================= */

  function runSplash() {
    const splash = $("splash"); if (!splash) return;
    if (store.get("tp_splash", "1") !== "1") { splash.remove(); return; }
    const boot = $("boot"), logo = $("logo"), press = $("press");
    const n = window.ALERTS.length;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const lines = lang === "ru" ? [
      ["[ 0.01] Подключение к коллекторам событий", "OK"], ["[ 0.37] Источники: WinSecurity, Sysmon, NGFW, IDS, DNS, WAF, Mail, DLP", "OK"],
      ["[ 0.82] Загрузка правил корреляции", "OK"], ["[ 1.24] Обогащение: CMDB, AD, Service Desk, TI", "OK"],
      [`[ 1.61] Сценариев в базе: ${n}`, "WARN"], ["[ 1.90] Дежурный аналитик: ты", ""]
    ] : [
      ["[ 0.01] Connecting to event collectors", "OK"], ["[ 0.37] Sources: WinSecurity, Sysmon, NGFW, IDS, DNS, WAF, Mail, DLP", "OK"],
      ["[ 0.82] Loading correlation rules", "OK"], ["[ 1.24] Enrichment: CMDB, AD, Service Desk, TI", "OK"],
      [`[ 1.61] Scenarios in base: ${n}`, "WARN"], ["[ 1.90] Analyst on duty: you", ""]
    ];
    let done = false, timers = [], stage = 0;
    const later = (fn, ms) => timers.push(setTimeout(fn, ms));
    const lineHtml = (l) => esc(l[0]) + (l[1] === "OK" ? ' <span class="okk">[ OK ]</span>' : l[1] === "WARN" ? ' <span class="warn">[ !! ]</span>' : "");
    function showAll() { boot.innerHTML = lines.map(lineHtml).join("\n"); logo.classList.add("show"); press.textContent = lang === "ru" ? "Нажми, чтобы заступить на смену" : "Press to start your shift"; press.classList.add("show"); }
    function close() { if (done) return; done = true; timers.forEach(clearTimeout); splash.classList.add("hide"); setTimeout(() => splash.remove(), 800); }
    function onInput(e) {
      if (e.type === "keydown" && ["Shift", "Control", "Alt", "Meta", "Tab"].includes(e.key)) return;
      if (stage === 0) { timers.forEach(clearTimeout); timers = []; showAll(); stage = 1; return; }
      close();
    }
    splash.addEventListener("click", onInput);
    document.addEventListener("keydown", function k(e) { if (!done) { e.preventDefault(); onInput(e); } else document.removeEventListener("keydown", k); });
    splash.focus();
    if (reduced) { showAll(); stage = 1; return; }
    const shown = [];
    lines.forEach((l, idx) => later(() => { shown.push(lineHtml(l)); boot.innerHTML = shown.join("\n") + (idx < lines.length - 1 ? '\n<span class="cursor"></span>' : ""); }, 250 + idx * 330));
    const tLogo = 250 + lines.length * 330 + 200;
    later(() => logo.classList.add("show"), tLogo);
    later(() => { showAll(); stage = 1; }, tLogo + 900);
  }

  applyStatic();
  render();
  runSplash();
})();
