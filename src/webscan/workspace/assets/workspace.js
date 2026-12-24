"use strict";

const page = document.getElementById("page");
const notice = document.getElementById("notice");
const csrf = document.querySelector("[name=csrfmiddlewaretoken]").value;
const titles = {
  overview: "Overview", projects: "Projects", targets: "Targets", scans: "Scan history",
  lab: "Local lab", jobs: "Offline jobs", standards: "Standards", audit: "Audit", findings: "Findings", compare: "Scan comparison", reports: "Reports", modules: "Scanner modules",
  integrations: "External integrations", settings: "Settings", health: "System health", notifications: "Notifications"
};
const root = document.documentElement;
let language = "en";
try { language = localStorage.getItem("webscan-language") === "uz" ? "uz" : "en"; } catch (_) {}
const uz = {
  "Assessment mode": "Tekshiruv rejimi", "HTTP and TLS": "HTTP va TLS", "Mediated browser lab": "Brauzer laboratoriyasi",
  "Batch report import": "Hisobotlar to‘plami importi", "Import batch": "To‘plamni import qilish", "Report files (max 10)": "Hisobot fayllari (10 tagacha)",
  "Other target ID (optional)": "Boshqa target ID (ixtiyoriy)",
  "Local lab": "Mahalliy laboratoriya", "Run local assessment": "Mahalliy tekshiruvni boshlash",
  "Lab mode is disabled. Start workspace serve with --enable-local-lab to enable it.": "Lab rejimi o‘chiq. Serverni --enable-local-lab bilan ishga tushiring.",
  "Confirm that this is your own registered local laboratory.": "Bu o‘zingizga tegishli ro‘yxatga olingan mahalliy laboratoriya ekanini tasdiqlang.",
  "Overview": "Umumiy holat", "Projects": "Loyihalar", "Targets": "Targetlar",
  "Scan history": "Skan tarixi", "Findings": "Topilmalar", "Scan comparison": "Skanlarni taqqoslash",
  "Reports": "Hisobotlar", "Scanner modules": "Skaner modullari", "External integrations": "Tashqi integratsiyalar",
  "Settings": "Sozlamalar", "System health": "Tizim holati", "Offline jobs": "Oflayn topshiriqlar",
  "Standards": "Standartlar", "Audit": "Audit", "Notifications": "Xabarnomalar", "Workspace": "Ish maydoni",
  "Toggle theme": "Mavzuni almashtirish", "Sign out": "Chiqish", "Skip to content": "Asosiy mazmunga o‘tish",
  "Loading…": "Yuklanmoqda…", "Retry": "Qayta urinish", "Refresh": "Yangilash",
  "No finding changes match this comparison.": "Taqqoslashda mos o‘zgarish topilmadi.",
  "No records match this view.": "Mos yozuv topilmadi.", "No observations yet.": "Hozircha kuzatuv yo‘q.",
  "Stored assessments": "Saqlangan baholashlar", "Open concerns": "Ochiq topilmalar",
  "Open severity distribution": "Ochiq topilmalar xavf darajasi", "Reported confidence": "Dalilga ishonch",
  "Finding lifecycle": "Topilmalar holati", "Observed risk trend": "Kuzatilgan risk dinamikasi",
  "Assessments in the last 14 days": "So‘nggi 14 kundagi baholashlar", "Remediation tracking": "Tuzatish muddatlari",
  "Overdue": "Muddati o‘tgan", "Scheduled": "Muddat belgilangan", "Unscheduled": "Muddat belgilanmagan",
  "New project": "Yangi loyiha", "Saved projects": "Saqlangan loyihalar", "Project overview": "Loyiha holati",
  "Project": "Loyiha", "Project ID": "Loyiha ID", "Project name": "Loyiha nomi", "Scope": "Tekshiruv doirasi",
  "Edit allowed origins in Settings → Project scope using the project ID.": "Loyiha ID orqali Sozlamalar → Loyiha doirasi bo‘limida ruxsatli originlarni tahrirlang.",
  "Choose a saved assessment profile or enter a deadline, not both. Leave both blank for defaults.": "Profil yoki vaqt chegarasidan birini tanlang. Standart qiymat uchun ikkalasini bo‘sh qoldiring.",
  "Edit scope": "Doirani tahrirlash", "Back to projects": "Loyihalarga qaytish",
  "Confirm clearing all allowed origins": "Barcha ruxsatli originlarni tozalashni tasdiqlang",
  "Create project": "Loyiha yaratish", "Project scope": "Loyiha doirasi", "Save scope": "Doirani saqlash",
  "Asset inventory": "Asset inventari", "Asset details": "Asset tafsiloti", "Asset type": "Asset turi",
  "New target": "Yangi target", "Target label": "Target nomi", "Add target": "Target qo‘shish",
  "Target": "Target", "Target ID": "Target ID", "Label": "Nomi", "Origin": "Origin",
  "Review state": "Ko‘rib chiqish holati", "Assignee account ID": "Mas’ul akkaunt ID",
  "Reviewer note": "Reviewer izohi", "Remediation note": "Tuzatish izohi",
  "Remediation due": "Tuzatish muddati", "Save review": "Ko‘rib chiqishni saqlash",
  "Review history": "Ko‘rib chiqish tarixi", "Back to findings": "Topilmalarga qaytish",
  "Finding review": "Topilmalarni ko‘rib chiqish", "Details": "Tafsilot", "Search": "Qidirish",
  "Severity": "Xavf darajasi", "Confidence": "Ishonch", "State": "Holat", "Sort": "Saralash",
  "Status": "Holat", "Filters": "Filtrlar", "Apply filters": "Filtrlarni qo‘llash",
  "My assignments": "Menga biriktirilgan", "Any": "Hammasi", "Recent": "Eng yangi",
  "Title": "Nomi", "Observed": "Kuzatilgan vaqt", "Evidence": "Dalil", "Time": "Vaqt", "Action": "Amal",
  "Unread only": "Faqat o‘qilmagan", "Mark as read": "O‘qilgan deb belgilash",
  "Open finding": "Topilmani ochish", "Finding": "Topilma", "Unread": "O‘qilmagan",
  "Assessment queue": "Baholash navbati", "New offline assessment": "Yangi oflayn baholash",
  "Refresh jobs": "Navbatni yangilash", "Queue offline assessment": "Oflayn ishni navbatga qo‘yish",
  "Saved target": "Saqlangan target", "Offline module": "Oflayn modul", "HTML declarations": "HTML deklaratsiyalari",
  "UTF-8 HTML capture": "UTF-8 HTML fayli", "Run deadline (seconds)": "Vaqt chegarasi (soniya)",
  "Assessment profile": "Baholash profili", "Save profiles": "Profillarni saqlash",
  "Cancel": "Bekor qilish", "Download results": "Natijani yuklab olish",
  "Audit events": "Audit hodisalari", "Export audit CSV": "Audit CSV faylini yuklash",
  "Filter audit": "Auditni filtrlash", "Compare": "Taqqoslash", "Previous": "Oldingi", "Next": "Keyingi",
};
const translate = value => language === "uz" && Object.hasOwn(uz, value) ? uz[value] : value;
let currentPage = 1;
let generation = 0;
let findingsQuery = {};
let auditQuery = {};
const reviewStates = ["OPEN", "IN_REVIEW", "ACKNOWLEDGED", "RESOLVED", "REOPENED", "ACCEPTED_RISK", "FALSE_POSITIVE"];

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = translate(text);
  if (className) node.className = className;
  return node;
}

function add(parent, ...children) {
  for (const child of children) if (child) parent.append(child);
  return parent;
}

function cell(value) {
  return value instanceof Node ? value : element("span", value ?? "—");
}

function button(label, action, primary = false) {
  const control = element("button", label, primary ? "primary" : "");
  control.type = "button";
  control.addEventListener("click", async () => {
    control.disabled = true;
    try { await action(); } catch (error) { message(error.message, true); }
    finally { control.disabled = false; }
  });
  return control;
}

function message(text, error = false) {
  notice.textContent = translate(text);
  notice.classList.toggle("error", error);
}

function pretty(error) {
  if (typeof error === "string") return error;
  if (Array.isArray(error)) return error.map(pretty).join(" ");
  if (error && typeof error === "object") return Object.values(error).map(pretty).join(" ");
  return "";
}

async function request(path, options = {}) {
  const headers = {"X-CSRFToken": csrf, ...options.headers};
  const response = await fetch(path.replace(/^\/api\//, "/api/v1/"), {...options, headers, credentials: "same-origin"});
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(pretty(body?.error?.details) || body?.error?.message || pretty(body) || "Request failed (" + response.status + ").");
  }
  return response;
}

async function data(path) { return (await request(path)).json(); }

async function send(path, method, values) {
  return (await request(path, {method, headers: {"Content-Type": "application/json"},
                               body: JSON.stringify(values)})).json();
}

function table(columns, rows) {
  if (!rows.length) return element("p", "No records match this view.");
  const body = element("tbody");
  for (const row of rows) {
    add(body, add(element("tr"), ...row.map(value => add(element("td"), cell(value)))));
  }
  const head = add(element("thead"), add(element("tr"), ...columns.map(label => {
    const th = element("th", label);
    th.scope = "col";
    return th;
  })));
  const region = add(element("div", null, "table-wrap"), add(element("table"), head, body));
  region.tabIndex = 0;
  return region;
}

function fields(items, action, label, initial = {}) {
  const form = element("form", null, "controls");
  for (const [key, title, type, choices] of items) {
    const input = element(choices ? "select" : "input");
    input.name = key;
    if (choices) for (const [value, text] of choices) {
      const option = element("option", text);
      option.value = value;
      if (initial[key] === value) option.selected = true;
      input.append(option);
    }
    else {
      input.type = type ?? "text";
      if (type === "number" || type === "optional-number") {
        input.type = "number"; input.min = "1"; input.required = type === "number";
      }
      if (type === "file" || type === "multiple-file") { input.type = "file"; input.required = true; input.multiple = type === "multiple-file"; }
      if (initial[key] !== undefined && initial[key] !== null) input.value = initial[key];
    }
    add(form, add(element("label", title), input));
  }
  const submit = element("button", label, "primary");
  submit.type = "submit";
  add(form, submit);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    submit.disabled = true;
    try { await action(new FormData(form)); }
    catch (error) { message(error.message, true); }
    finally { submit.disabled = false; }
  });
  return form;
}

function card(title, ...children) { return add(element("section", null, "card"), element("h2", title), ...children); }

async function list(path, query = {}) {
  const params = new URLSearchParams({...query, page: String(currentPage)});
  return data(path + "?" + params);
}

function pager(result) {
  const group = element("div", null, "actions");
  if (result.previous) add(group, button("Previous", () => { currentPage--; return load(); }));
  if (result.next) add(group, button("Next", () => { currentPage++; return load(); }));
  return add(group, element("p", "Page " + currentPage + " · " + result.count + " records"));
}

function bars(values) {
  const chart = element("div");
  const entries = Object.entries(values);
  const maximum = Math.max(1, ...entries.map(([, value]) => value));
  if (!entries.length) return element("p", "No observations yet.");
  for (const [label, count] of entries) {
    const bar = element("progress");
    bar.max = maximum;
    bar.value = count;
    bar.setAttribute("aria-label", label + ": " + count);
    add(chart, add(element("div", null, "progress-line"), element("span", label), bar, element("span", count)));
  }
  return chart;
}

async function overview() {
  const info = await data("/api/overview/");
  const metrics = [["Projects", info.projects], ["Targets", info.targets], ["Stored assessments", info.scans],
                   ["Open concerns", info.open_findings]];
  const strip = add(element("div", null, "cards"), ...metrics.map(([title, count]) =>
    add(element("div", null, "card"), element("span", count, "metric"), element("span", title, "metric-label"))
  ));
  return add(element("div"), strip, card("Remediation tracking",
    button("Overdue", async () => {
      findingsQuery = {remediation: "overdue"}; location.hash = "findings";
    }), element("p", info.overdue_findings), button("Refresh", load)),
             trendCard(info.risk_trend),
             card("Open severity distribution", bars(info.severity)),
             card("Reported confidence", bars(info.confidence)),
             card("Finding lifecycle", bars(info.lifecycle)),
             card("Assessments in the last 14 days", bars(Object.fromEntries(info.trend.map(row => [row.date, row.total])))));
}

async function projects() {
  const result = await list("/api/projects/");
  const form = fields([["name", "Project name"], ["scope", "Allowed origins, comma separated"]], async values => {
    await send("/api/projects/", "POST", {name: values.get("name"),
      allowed_origins: values.get("scope").split(",").map(value => value.trim()).filter(Boolean)});
    await load(); message("Project created.");
  }, "Create project");
  return add(element("div"), card("New project", form), card("Saved projects",
    table(["ID", "Project", "Scope", "Overview", "Edit scope"], result.results.map(row => [
      row.id, row.name, row.scope.join(", ") || "Open origin list",
      button("Project overview", async () => {
        const report = await data("/api/portfolio/projects/" + row.id + "/");
        const counts = report.portfolio;
        page.replaceChildren(card(row.name, element("p",
          counts.assets + " assets · " + counts.assessments + " assessments · " + counts.open_concerns + " open concerns"),
          element("h3", "Open severity"), bars(counts.open_severity),
          element("h3", "Finding lifecycle"), bars(counts.lifecycle), button("Back to projects", load)));
      }), button("Edit scope", async () => {
        const current = await data("/api/projects/" + row.id + "/");
        const edit = fields([["scope", "Allowed origins, comma separated"]], async values => {
          const origins = values.get("scope").split(",").map(value => value.trim()).filter(Boolean);
          if (!origins.length && current.scope.length && !window.confirm(translate("Confirm clearing all allowed origins"))) return;
          await send("/api/projects/" + row.id + "/", "PATCH", {allowed_origins: origins});
          await load(); message("Project scope updated.");
        }, "Save scope", {scope: current.scope.join(", ")});
        page.replaceChildren(card(current.name, edit, button("Back to projects", load)));
      })])), pager(result)));
}

async function targets() {
  const result = await list("/api/targets/");
  const form = fields([["project", "Project ID", "number"], ["label", "Target label"], ["url", "HTTP(S) URL", "url"],
    ["asset_type", "Asset type", null, [["WEB", "Web application"], ["SERVICE", "Service inventory"]]],
    ["owner_label", "Asset owner label"], ["tags", "Tags, comma separated"]], async values => {
    await send("/api/targets/", "POST", {project: values.get("project"), label: values.get("label"), url: values.get("url"),
      asset_type: values.get("asset_type"), owner_label: values.get("owner_label"),
      tags: values.get("tags").split(",").map(value => value.trim()).filter(Boolean)});
    await load(); message("Target recorded.");
  }, "Add target");
  return add(element("div"), card("New target", form), card("Asset inventory",
    table(["ID", "Project ID", "Label", "Origin", "Type", "Inventory"], result.results.map(row =>
      [row.id, row.project, row.label, row.origin, row.asset_type, button("Asset details", () => assetDetails(row.id))])), pager(result)));
}

async function scans() {
  const result = await list("/api/scans/");
  return card("Stored assessments", table(["ID", "Origin", "Source", "Recorded", "Errors", "Module outcomes", "Results"],
    result.results.map(row => [row.id, row.origin, row.source, row.ingested_at, row.errors,
      Object.entries(row.modules).map(([key, value]) => key + " " + value).join(" · "),
      button("Download results", () => download("/api/scans/" + row.id + "/report/", "webscan-" + row.id + ".json"))])), pager(result));
}

async function findingDetail(id) {
  const row = await data("/api/findings/" + id + "/");
  const [entries, reviews] = await Promise.all([data("/api/findings/" + id + "/history/"),
    data("/api/findings/" + id + "/reviews/")]);
  const field = fields([["state", "Review state", null, reviewStates.map(state => [state, state])],
    ["assignee", "Assignee account ID"], ["cvss_vector", "CVSS 3.1 base vector"],
    ["reviewer_note", "Reviewer note"], ["remediation_note", "Remediation note"],
    ["remediation_due", "Remediation due", "date"]], async values => {
    await send("/api/findings/" + id + "/", "PATCH", {...Object.fromEntries(values), assignee: values.get("assignee") || null, remediation_due: values.get("remediation_due") || null});
    await findingDetail(id); message("Finding review updated.");
  }, "Save review", row);
  const score = row.cvss?.status === "REVIEWER_SCORED" ? row.cvss.score + " " + row.cvss.severity : "Not scored";
  const links = (row.references ?? []).map(reference => {
    const anchor = element("a", reference); anchor.href = reference; return anchor;
  });
  page.replaceChildren(card(row.title, element("p", row.origin + " · " + row.state + " · " + row.source),
    element("p", row.recommendation), element("p", "Manual CVSS " + score), ...links, field,
    table(["Scan", "Observed", "Status", "Severity", "Evidence"], entries.results.map(item =>
      [item.scan, item.observed_at, item.status, item.severity, item.evidence])),
    element("h3", "Review history"), table(["Time", "Action", "Previous state", "State", "CVSS"],
      reviews.results.map(item => [item.created_at, item.action, item.details.before, item.details.after,
        item.details.score_after])), button("Back to findings", async () => {
      if (location.hash === "#findings") await load();
      else location.hash = "findings";
    })));
}

async function findings() {
  const result = await list("/api/findings/", findingsQuery);
  const option = values => values.map(value => [value, value || "Any"]);
  const form = fields([["q", "Search"], ["severity", "Severity", null, option(["", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])],
    ["confidence", "Confidence", null, option(["", "HIGH", "MEDIUM", "LOW"])], ["module", "Module"],
    ["state", "State", null, option(["", ...reviewStates])],
    ["project", "Project ID"], ["target", "Target ID"], ["assignee", "Assignee account ID", null,
      [["", "Any"], ["me", "My assignments"]]],
    ["remediation", "Remediation tracking", null, [["", "Any"], ["overdue", "Overdue"],
      ["scheduled", "Scheduled"], ["unscheduled", "Unscheduled"]]],
    ["sort", "Sort", null, [["", "Recent"], ["severity", "Severity"], ["due", "Remediation due"]]]], async values => {
    findingsQuery = Object.fromEntries(values); currentPage = 1; await load();
  }, "Apply filters", findingsQuery);
  return add(element("div"), card("Filters", form), card("Finding review",
    table(["Title", "Origin", "Severity", "Confidence", "State", "Remediation due", "Review"], result.results.map(row =>
      [row.title, row.origin, row.severity, row.confidence, row.state, row.remediation_due,
       button("Details", () => findingDetail(row.id))])), pager(result)));
}

async function comparison() {
  const result = element("div");
  const form = fields([["before", "Earlier scan ID", "number"], ["after", "Later scan ID", "number"],
    ["status", "Status", null, ["", "ADDED", "CHANGED", "NO_LONGER_OBSERVED", "UNVERIFIED_BASELINE",
      "UNVERIFIED_CURRENT"].map(value => [value, value || "Any"])], ["module", "Module"]], async values => {
    const response = await data("/api/compare/?" + new URLSearchParams(values));
    if (!response.changes.length) {
      result.replaceChildren(element("p", "No finding changes match this comparison."));
      return;
    }
    result.replaceChildren(bars(response.counts), table(["Change", "Check", "Finding", "Before", "After"],
      response.changes.map(row => [row.status, row.check_id, row.title, row.before.join(", "), row.after.join(", ")])));
  }, "Compare");
  return card("Compare reports for one target", form, result);
}

async function reports() {
  const inputs = await data("/api/modules/");
  const importForm = fields([["target", "Target ID", "number"], ["source", "Report source", null,
    inputs.imports.map(source => [source, source])], ["file", "Report file", "file"]], async form => {
    const result = await (await request("/api/reports/import/", {method: "POST", body: form})).json();
    message((result.created ? "Imported scan " : "Existing scan ") + result.id);
  }, "Import report");
  const exportForm = fields([["id", "Scan ID", "number"], ["format", "Format", null,
    ["json", "html", "csv", "pdf"].map(format => [format, format.toUpperCase()])]], async values => {
    const format = values.get("format"), id = values.get("id");
    const response = await request("/api/scans/" + encodeURIComponent(id) + "/report/?format=" + encodeURIComponent(format));
    const url = URL.createObjectURL(await response.blob());
    const link = element("a");
    link.href = url; link.download = "webscan-" + id + "." + format;
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, "Export report");
  const batchResults = element("div");
  const batchForm = fields([["target", "Target ID", "number"], ["source", "Report source", null,
    inputs.imports.map(source => [source, source])], ["files", "Report files (max 10)", "multiple-file"]], async form => {
    const result = await (await request("/api/reports/import-batch/", {method: "POST", body: form})).json();
    batchResults.replaceChildren(table(["File index", "Scan ID", "Status"], result.results.map(row => [row.index, row.id || "-", row.status])));
    message(result.failed ? "Some files could not be imported." : "Batch import completed.");
  }, "Import batch");
  const portfolio = fields([["kind", "Scope", null, [["projects", "Project"], ["assets", "Asset"]]],
    ["id", "Project or asset ID", "number"], ["profile", "Profile", null,
      ["executive", "technical", "remediation", "lifecycle", "standards", "risk-trend"].map(value => [value, value])],
    ["format", "Format", null, ["json", "html", "csv", "pdf"].map(value => [value, value.toUpperCase()])]],
    async values => {
      const format = values.get("format"), kind = values.get("kind"), id = values.get("id");
      await download(`/api/portfolio/${kind}/${encodeURIComponent(id)}/?format=${format}&profile=${values.get("profile")}`,
                     `webscan-${kind}-${id}.${format}`);
    }, "Export portfolio report");
  return add(element("div"), card("Import a saved report", importForm), card("Download a saved report", exportForm), card("Batch report import", batchForm, batchResults),
    card("Project and asset reports", portfolio));
}

async function modulePage() {
  const info = await data("/api/modules/");
  return card("Native modules", table(["Module", "Coverage", "Execution"], info.modules.map(row =>
    [row.name, row.description, row.execution])));
}

async function integrations() {
  const info = await data("/api/modules/");
  return card("External integrations", table(["Source", "Capability"], info.imports.filter(source => source !== "webscan")
    .map(source => [source, "Offline report import"])));
}

async function settings() {
  const form = fields([["project", "Project ID", "number"], ["scope", "Allowed origins, comma separated"]], async values => {
    await send("/api/projects/" + encodeURIComponent(values.get("project")) + "/", "PATCH",
      {allowed_origins: values.get("scope").split(",").map(value => value.trim()).filter(Boolean)});
    message("Project scope updated.");
  }, "Save scope");
  const entries = element("div");
  const roles = ["ADMIN", "ANALYST", "REVIEWER", "VIEWER"].map(role => [role, role]);
  const show = async project => {
    const result = await data("/api/projects/" + project + "/members/");
    entries.replaceChildren(table(["Account ID", "Account", "Role"], result.results.map(row =>
      [row.id, row.username, row.role])), element("p", result.count + " memberships"));
  };
  const members = fields([["project", "Project ID", "number"]], values =>
    show(encodeURIComponent(values.get("project"))), "View members");
  const grant = fields([["project", "Project ID", "number"], ["username", "Existing account"], ["role", "Project role", null, roles]],
    async values => {
      const project = encodeURIComponent(values.get("project"));
      await send("/api/projects/" + project + "/members/", "POST", {username: values.get("username"), role: values.get("role")});
      await show(project); message("Project membership saved.");
    }, "Save membership");
  const revoke = fields([["project", "Project ID", "number"], ["account", "Account ID", "number"]], async values => {
    const project = encodeURIComponent(values.get("project"));
    await request("/api/projects/" + project + "/members/" + encodeURIComponent(values.get("account")) + "/", {method: "DELETE"});
    await show(project); message("Project membership removed.");
  }, "Revoke membership");
  const profileList = element("div");
  async function showProfiles(project) {
    const row = await data("/api/projects/" + project + "/");
    profileList.replaceChildren(table(["Assessment profile", "Run deadline (seconds)"], Object.entries(row.profiles)));
    return row.profiles;
  }
  const profiles = fields([["project", "Project ID", "number"]], values =>
    showProfiles(encodeURIComponent(values.get("project"))), "View profiles");
  const saveProfiles = fields([["project", "Project ID", "number"], ["profile", "Assessment profile"],
    ["timeout", "Run deadline (seconds)", "optional-number"]], async values => {
      const path = encodeURIComponent(values.get("project"));
      const name = values.get("profile").trim();
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(name)) throw new Error("Enter a valid profile name.");
      const current = await showProfiles(path);
      const timeout = values.get("timeout");
      if (timeout) Object.defineProperty(current, name, {value: Number(timeout), enumerable: true, configurable: true});
      else delete current[name];
      await send("/api/projects/" + path + "/", "PATCH", {assessment_profiles: current});
      await showProfiles(path);
    }, "Save profiles");
  return add(element("div"), card("Project scope", form), card("Assessment profile", profiles,
    element("p", "Leave the deadline blank to remove the named profile."), saveProfiles, profileList),
    card("Project membership", members, entries, grant, revoke));
}

async function health() {
  const result = await data("/api/health/");
  return card("Workspace health", element("p", "SQLite workspace is " + result.status + "."));
}

async function download(path, filename) {
  const response = await request(path);
  const url = URL.createObjectURL(await response.blob());
  const link = element("a");
  link.href = url; link.download = filename;
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return response;
}

async function assetDetails(id) {
  const row = await data("/api/assets/" + id + "/");
  page.replaceChildren(card(row.label, element("p", row.origin + " · " + row.asset_type),
    element("p", "Last recorded assessment " + (row.last_assessment || "Unavailable")),
    element("p", "Owner " + (row.owner_label || "Unspecified") + " · " + row.tags.join(", ")),
    bars(row.risk), table(["Source", "Assessment", "Observation"], row.observations.map(item =>
      [item.source, item.scan, item.statement])), element("p", row.limitations.join(" ")),
    trendCard(row.risk_trend), button("Back to inventory", load)));
}

async function lab() {
  const capability = await data("/api/lab-assessment/");
  if (!capability.enabled) return card("Local lab", element("p", "Lab mode is disabled. Start workspace serve with --enable-local-lab to enable it."));
  const result = element("div");
  const modes = [["http", "HTTP and TLS"]];
  if (capability.browser_installed) modes.push(["browser", "Mediated browser lab"]);
  const form = fields([["target", "Target ID", "number"], ["mode", "Assessment mode", null, modes]], async values => {
    if (!window.confirm(translate("Confirm that this is your own registered local laboratory."))) return;
    message("Running the local assessment…");
    const scan = await send("/api/lab-assessment/", "POST", {target: Number(values.get("target")), confirm_local_lab: true, mode: values.get("mode")});
    result.replaceChildren(element("p", "Saved assessment " + scan.id + " · errors: " + scan.errors),
      button("Download results", () => download("/api/scans/" + scan.id + "/report/", "webscan-" + scan.id + ".json")));
    message("Assessment saved.");
  }, "Run local assessment");
  return card("Local lab", element("p", "Only explicitly scoped 127.0.0.1 root targets. No redirects or arbitrary ports."),
    element("p", "Ports: " + capability.ports.join(", ")), form, result);
}

async function jobs() {
  const [result, inventory] = await Promise.all([list("/api/jobs/"), data("/api/targets/?page_size=100")]);
  const matches = inventory.results.map(row => [String(row.id), row.label + " (" + row.origin + ")"]);
  const form = matches.length ? fields([["target", "Saved target", null, matches],
    ["target_override", "Other target ID (optional)", "optional-number"],
    ["module", "Offline module", null, [["html", "HTML declarations"]]],
    ["profile", "Assessment profile"], ["timeout_seconds", "Run deadline (seconds)", "optional-number"],
    ["file", "UTF-8 HTML capture", "file"]], async payload => {
      if (payload.get("target_override")?.trim()) payload.set("target", payload.get("target_override"));
      payload.delete("target_override");
      for (const field of ["timeout_seconds", "profile"]) if (!payload.get(field)?.trim()) payload.delete(field);
      if (payload.has("profile") && payload.has("timeout_seconds")) {
        throw new Error("Choose a profile or a deadline, not both.");
      }
      const job = await (await request("/api/jobs/", {method: "POST", body: payload})).json();
      currentPage = 1; await load(); message("Queued job " + job.id + ".");
    }, "Queue offline assessment") : element("p", "Save a target to queue an assessment.");
  const rows = result.results.map(row => [
    row.id, row.target, row.module, row.cancel_requested && row.state === "RUNNING" ? "CANCELLING" : row.state,
    row.error_code || (row.truncated ? "Capture truncated" : null),
    row.scan ? button("Download results", () => download("/api/scans/" + row.scan + "/report/", "webscan-" + row.scan + ".json")) : null,
    ["PENDING", "RUNNING"].includes(row.state) && !row.cancel_requested ? button("Cancel", async () => {
      await request("/api/jobs/" + row.id + "/cancel/", {method: "POST"});
      await load(); message("Cancellation recorded.");
    }) : null
  ]);
  return add(element("div"), card("New offline assessment",
    element("p", "Upload saved HTML declarations for static analysis. The worker makes no target requests."),
    element("p", "Choose a saved assessment profile or enter a deadline, not both. Leave both blank for defaults."), form),
    card("Assessment queue", button("Refresh jobs", load),
      table(["ID", "Target", "Module", "State", "Detail", "Results", "Action"], rows), pager(result)));
}

async function standards() {
  const result = await data("/api/standards/");
  return add(element("div"), card("OWASP Top 10 " + result.owasp_top10, element("p", result.limitations.join(" ")),
    table(["Category", "Title", "Coverage", "Related rules"], result.coverage.map(row =>
      [row.id, row.title, row.status, row.rules.join(", ")]))),
    card("ASVS " + result.asvs + " rule relationships", table(["Check", "ASVS requirement", "Evidence scope"],
      Object.entries(result.rules).filter(([, row]) => row.asvs.length).map(([rule, row]) =>
        [rule, row.asvs.join(", "), row.scope]))));
}

async function audit() {
  const result = await list("/api/audit/", auditQuery);
  const form = fields([["project", "Project ID"], ["action", "Action code"]], async values => {
    auditQuery = Object.fromEntries(values); currentPage = 1; await load();
  }, "Filter audit", auditQuery);
  return card("Audit events", form, button("Export audit CSV", async () => {
    const response = await download("/api/audit/?" + new URLSearchParams({...auditQuery, format: "csv"}), "webscan-audit.csv");
    if (response.headers.get("X-WebScan-Truncated") === "true") message("Export limited to 1000 events. Narrow the filters.");
  }), table(["Time", "Action", "Project", "Actor", "Object", "Details"], result.results.map(row =>
    [row.created_at, row.action, row.project, row.actor, row.object_type + " " + (row.object_id ?? ""),
      JSON.stringify(row.details)])), pager(result));
}

function trendCard(points) {
  return card("Observed risk trend", bars(Object.fromEntries(points.map(row => [row.date, row.distinct_findings]))),
    element("p", "Distinct findings observed in stored assessments per UTC day."));
}

let unreadOnly = false;
async function notifications() {
  const result = await list("/api/notifications/", {unread: String(unreadOnly)});
  const toggle = button("Unread only", async () => { unreadOnly = !unreadOnly; currentPage = 1; await load(); });
  toggle.setAttribute("aria-pressed", String(unreadOnly));
  return card("Notifications", element("p", translate("Unread") + " · " + result.unread), toggle,
    table(["Time", "Project", "Finding", "State", "Remediation due", "Action"], result.results.map(row =>
      [row.created_at, row.project, button("Open finding", () => findingDetail(row.finding)),
        row.details.after, row.details.due_after, row.read_at ? null : button("Mark as read", async () => {
          await request("/api/notifications/" + row.id + "/read/", {method: "POST"});
          await load();
        })])), pager(result));
}

const routes = {overview, projects, targets, scans, findings, lab, compare: comparison, reports,
                modules: modulePage, integrations, settings, health, jobs, standards, audit, notifications};

async function load() {
  const name = location.hash.slice(1);
  const route = Object.hasOwn(routes, name) ? name : "overview";
  const stamp = ++generation;
  document.getElementById("page-title").textContent = translate(titles[route]);
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === "#" + route) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  message("");
  page.setAttribute("aria-busy", "true");
  page.replaceChildren(element("p", "Loading…"));
  try {
    const content = await routes[route]();
    if (stamp === generation) page.replaceChildren(content);
  } catch (error) {
    if (stamp !== generation) return;
    page.replaceChildren(element("p", error.message, "error"), button("Retry", load));
  } finally {
    if (stamp === generation) page.removeAttribute("aria-busy");
  }
}

try { root.dataset.theme = localStorage.getItem("webscan-theme") === "light" ? "light" : "dark"; }
catch (_) { root.dataset.theme = "dark"; }
document.getElementById("theme").addEventListener("click", () => {
  root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
  try { localStorage.setItem("webscan-theme", root.dataset.theme); } catch (_) {}
});
function applyLanguage() {
  root.lang = language;
  for (const link of document.querySelectorAll("nav a")) link.textContent = translate(titles[link.hash.slice(1)]);
  document.querySelector("nav").setAttribute("aria-label", translate("Workspace"));
  document.querySelector(".skip").textContent = translate("Skip to content");
  document.getElementById("theme").textContent = translate("Toggle theme");
  document.querySelector("form[action='/logout/'] button").textContent = translate("Sign out");
  const button = document.getElementById("language");
  button.textContent = language === "uz" ? "English" : "O‘zbekcha";
  button.lang = language === "uz" ? "en" : "uz";
}
document.getElementById("language").addEventListener("click", () => {
  language = language === "uz" ? "en" : "uz";
  try { localStorage.setItem("webscan-language", language); } catch (_) {}
  applyLanguage(); load();
});
applyLanguage();
window.addEventListener("hashchange", () => {
  currentPage = 1; load(); document.getElementById("page-title").focus();
});
load();
