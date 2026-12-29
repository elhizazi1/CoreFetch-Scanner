(function () {
  "use strict";
  var T = {
    en: {
      title: "CoreFetch Scanner", store: "Store", heading: "VirusTotal results for the CoreFetch catalog",
      intro: "Apps published on GitHub and GitLab are checked against VirusTotal when a new release appears. The grade shows how many engines flagged the file. It is information, not a verdict: one detection from one engine is often a false positive. The decision to install always stays with you.",
      search: "Search by name, package or repository",
      note: "Grades: clean = no detections, low = 1 to 2, medium = 3 to 5, high = 6 or more. \"Waiting\" means the file was sent to VirusTotal and the report is not ready yet. Results are valid for the release listed.",
      footer: "Open source, Apache-2.0. Not affiliated with VirusTotal.",
      all: "All", clean: "Clean", low: "Low", medium: "Medium", high: "High", wait: "Waiting", none: "Not scanned",
      listed: "Apps listed", total: "Eligible apps", scanned: "With reports", large: "Size limit", error: "Retry needed", unknown: "Awaiting submission", unprocessed: "Not processed yet", more: "Show more", flagged: "flagged by", engines: "engines", version: "Version", checked: "Checked", report: "Open the VirusTotal report",
      nodet: "No engine flagged this file.", empty: "No apps match.", loading: "Loading…", failed: "Could not load the results.",
      updated: "Updated", catalog: "Catalog"
    },
    ar: {
      title: "CoreFetch Scanner", store: "المتجر", heading: "نتائج VirusTotal لفهرس CoreFetch",
      intro: "تُفحص التطبيقات المنشورة على GitHub وGitLab عبر VirusTotal عند ظهور إصدار جديد. تبيّن الدرجة عدد المحركات التي أبلغت عن الملف. هي معلومة وليست حكماً: كشف واحد من محرك واحد غالباً إنذار كاذب. وقرار التثبيت يبقى لك دائماً.",
      search: "ابحث بالاسم أو الحزمة أو المستودع",
      note: "الدرجات: نظيف = بلا كشف، منخفض = 1 إلى 2، متوسط = 3 إلى 5، مرتفع = 6 أو أكثر. «بالانتظار» يعني أن الملف أُرسل إلى VirusTotal ولم يجهز التقرير بعد. النتائج تخص الإصدار المذكور.",
      footer: "مفتوح المصدر، Apache-2.0. غير تابع لـ VirusTotal.",
      all: "الكل", clean: "نظيف", low: "منخفض", medium: "متوسط", high: "مرتفع", wait: "بالانتظار", none: "لم يُفحص",
      listed: "التطبيقات المدرجة", total: "التطبيقات المؤهلة", scanned: "لها نتائج", large: "تتجاوز حد الحجم", error: "تحتاج إعادة محاولة", unknown: "لم تُرسل بعد", unprocessed: "لم تُعالج بعد", more: "عرض المزيد", flagged: "أبلغ عنه", engines: "محركات", version: "الإصدار", checked: "آخر فحص", report: "افتح تقرير VirusTotal",
      nodet: "لم يُبلغ أي محرك عن هذا الملف.", empty: "لا توجد تطبيقات مطابقة.", loading: "جارٍ التحميل…", failed: "تعذّر تحميل النتائج.",
      updated: "التحديث", catalog: "الفهرس"
    }
  };
  var lang = (function () {
    var stored = "";
    try { stored = localStorage.getItem("lang") || ""; } catch (e) {}
    if (stored === "ar" || stored === "en") return stored;
    return (navigator.language || "").slice(0, 2) === "ar" ? "ar" : "en";
  })();
  var data = null, filter = "all", query = "";
  var LEVELS = ["clean", "low", "medium", "high", "wait", "large", "error", "unknown", "none"];
  var visible = 150;
  var $ = function (id) { return document.getElementById(id); };
  var t = function (k) { return T[lang][k] || k; };

  function levelOf(e) {
    if (e.status === "scanned" && ["clean", "low", "medium", "high"].indexOf(e.level) >= 0) return e.level;
    return ({pending: "wait", too_large: "large", error: "error", not_found: "unknown"})[e.status] || "none";
  }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
  function safeVt(url) { return typeof url === "string" && url.indexOf("https://www.virustotal.com/gui/file/") === 0 ? url : ""; }
  function day(iso) { return typeof iso === "string" ? iso.slice(0, 16).replace("T", " ") + " UTC" : ""; }

  function applyI18n() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n]"), function (n) { n.textContent = t(n.getAttribute("data-i18n")); });
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n-placeholder]"), function (n) { n.placeholder = t(n.getAttribute("data-i18n-placeholder")); });
    $("lang").textContent = lang === "ar" ? "English" : "العربية";
    document.title = t("title");
  }

  function counts() {
    var c = { clean: 0, low: 0, medium: 0, high: 0, wait: 0, large: 0, error: 0, unknown: 0, none: 0 };
    data.apps.forEach(function (e) { c[levelOf(e)]++; });
    return c;
  }

  function renderCards() {
    var c = counts(), box = $("cards");
    box.textContent = "";
    var summary = data.summary || {}, eligible = Number.isInteger(summary.eligible) ? summary.eligible : data.apps.length;
    [[Number.isInteger(summary.eligible) ? "total" : "listed", eligible], ["scanned", c.clean + c.low + c.medium + c.high], ["wait", c.wait],
     ["clean", c.clean], ["low", c.low], ["medium", c.medium], ["high", c.high],
     ["large", c.large], ["error", c.error], ["unknown", c.unknown], ["unprocessed", Math.max(0, eligible - data.apps.length)]].forEach(function (p) {
      var card = el("div", "card"); card.appendChild(el("b", null, String(p[1]))); card.appendChild(el("span", null, t(p[0]))); box.appendChild(card);
    });
    $("meta").textContent = t("updated") + ": " + day(data.generatedAt) + (data.catalogGeneratedAt ? " · " + t("catalog") + ": " + day(data.catalogGeneratedAt) : "");
  }

  function renderChips() {
    var box = $("chips"); box.textContent = "";
    ["all"].concat(LEVELS).forEach(function (k) {
      var b = el("button", "chip", t(k)); b.type = "button"; b.setAttribute("aria-pressed", String(filter === k));
      b.onclick = function () { filter = k; visible = 150; renderChips(); renderList(); }; box.appendChild(b);
    });
  }

  var ORDER = { high: 0, medium: 1, low: 2, wait: 3, error: 4, large: 5, unknown: 6, none: 7, clean: 8 };
  function renderList() {
    var list = $("list"); list.textContent = "";
    var q = query.trim().toLowerCase();
    var rows = data.apps.filter(function (e) {
      if (filter !== "all" && levelOf(e) !== filter) return false;
      return !q || [e.name, e.package, e.repository].join(" ").toLowerCase().indexOf(q) !== -1;
    }).sort(function (a, b) { return ORDER[levelOf(a)] - ORDER[levelOf(b)] || String(a.name).localeCompare(String(b.name)); });
    $("status").textContent = rows.length ? rows.length + " / " + data.apps.length : t("empty");
    rows.slice(0, visible).forEach(function (e) {
      var lvl = levelOf(e), item = el("li"), d = el("details", "item"), s = el("summary");
      s.appendChild(el("span", "name", e.name || e.package));
      s.appendChild(el("span", "sub", [e.package, e.versionName].filter(Boolean).join(" · ")));
      var eng = e.engines || {}, flagged = (eng.malicious || 0) + (eng.suspicious || 0);
      var graded = ["clean", "low", "medium", "high"].indexOf(lvl) >= 0;
      var label = graded ? t(lvl) + " · " + flagged + "/" + (eng.total || 0) : t(lvl);
      s.appendChild(el("span", "badge b-" + (graded ? lvl : "wait"), label));
      d.appendChild(s);
      var body = el("div", "body");
      body.appendChild(el("p", null, t("version") + ": " + (e.versionName || e.releaseTag || "-") + " · " + t("checked") + ": " + day(e.checkedAt)));
      if (e.detections && e.detections.length) {
        var ul = el("ul", "det");
        e.detections.forEach(function (x) { var li = el("li"); li.appendChild(el("span", null, x.engine)); li.appendChild(el("code", null, x.result || x.category)); ul.appendChild(li); });
        body.appendChild(ul);
      } else if (lvl === "clean") body.appendChild(el("p", null, t("nodet")));
      var link = safeVt(e.vtUrl);
      if (link) { var p = el("p"); var a = el("a", null, t("report")); a.href = link; a.rel = "noopener noreferrer"; a.target = "_blank"; p.appendChild(a); body.appendChild(p); }
      d.appendChild(body); item.appendChild(d); list.appendChild(item);
    });
    $("more").hidden = rows.length <= visible;
    $("more").textContent = t("more") + " (" + Math.max(0, rows.length - visible) + ")";
  }

  $("more").onclick = function () { visible += 150; renderList(); };
  function render() { if (!data) return; renderCards(); renderChips(); renderList(); }

  $("lang").onclick = function () { lang = lang === "ar" ? "en" : "ar"; try { localStorage.setItem("lang", lang); } catch (e) {} applyI18n(); render(); };
  $("q").addEventListener("input", function (ev) { query = ev.target.value; visible = 150; if (data) renderList(); });
  applyI18n();
  $("status").textContent = t("loading");
  fetch("results.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
    .then(function (j) { if (!j || !Array.isArray(j.apps)) throw new Error("bad"); data = j; render(); })
    .catch(function () { $("status").textContent = t("failed"); });
})();
