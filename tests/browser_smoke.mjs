import {writeFile} from "node:fs/promises";
const configuration = JSON.parse(process.env.WEBSCAN_SMOKE);
const targets = await (await fetch("http://127.0.0.1:" + configuration.devtools + "/json/list")).json();
const channel = new WebSocket(targets.find(entry => entry.type === "page").webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  channel.addEventListener("open", resolve, {once: true});
  channel.addEventListener("error", reject, {once: true});
});
const requests = new Map();
let next = 0;
channel.addEventListener("message", event => {
  const update = JSON.parse(event.data);
  const complete = requests.get(update.id);
  if (!complete) {
    if (update.method === "Runtime.exceptionThrown") process.stderr.write("Browser exception: " + update.params.exceptionDetails.exception.description + "\n");
    return;
  }
  requests.delete(update.id);
  if (update.error) complete.reject(new Error(update.error.message));
  else complete.resolve(update.result);
});
function cdp(method, params = {}) {
  const id = ++next;
  return new Promise((resolve, reject) => {
    requests.set(id, {resolve, reject});
    channel.send(JSON.stringify({id, method, params}));
  });
}
async function evaluate(expression) {
  const data = await cdp("Runtime.evaluate", {expression, returnByValue: true});
  if (data.exceptionDetails) throw new Error("Browser expression failed");
  return data.result.value;
}
async function waitFor(expression, label) {
  const until = Date.now() + 10000;
  while (Date.now() < until) {
    try { if (await evaluate(expression)) return; } catch (_) {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error("Browser state not reached: " + label);
}
try {
  await cdp("Runtime.enable");
  await cdp("Emulation.setDeviceMetricsOverride", {width: 1440, height: 900, deviceScaleFactor: 1, mobile: false});
  await cdp("Page.navigate", {url: configuration.base + "/login/"});
  await waitFor("Boolean(document.getElementById('id_username'))", "login form");
  await evaluate("document.querySelector('#id_username').value=" + JSON.stringify(configuration.user) +
    "; document.querySelector('#id_password').value=" + JSON.stringify(configuration.password) +
    "; document.querySelector('form').requestSubmit(); true");
  await waitFor("document.querySelectorAll('.metric').length === 4 && [...document.querySelectorAll('.metric')].map(node=>node.textContent).join(',') === '1,1,1," + configuration.count + "'", "dashboard metrics from imported SQLite report");
  await waitFor("document.querySelector('#page').textContent.includes('Observed risk trend')", "risk trend");
  const screenshot = await cdp("Page.captureScreenshot", {format: "png"});
  await writeFile(configuration.screenshot, Buffer.from(screenshot.data, "base64"));
  await evaluate("location.hash = 'projects'");
  await waitFor("[...document.querySelectorAll('button')].some(node => node.textContent === 'Edit scope')", "project scope editor");
  await evaluate("[...document.querySelectorAll('button')].find(node => node.textContent === 'Edit scope').click(); true");
  await waitFor("document.querySelector('#page input[name=scope]')?.value === 'https://example.test'", "existing scope prefilled");
  await evaluate("document.querySelector('#page input[name=scope]').form.requestSubmit(); true");
  await waitFor("document.querySelector('#notice').textContent.includes('Project scope updated.')", "scope saved");
  await evaluate("location.hash = 'scans'");
  await waitFor("[...document.querySelectorAll('button')].some(node => node.textContent === 'Download results')", "history report download control");
  await evaluate("location.hash = 'findings'");
  await waitFor("Array.from(document.querySelectorAll('button')).some(button => button.textContent === 'Details')", "finding list");
  await evaluate("Array.from(document.querySelectorAll('button')).find(button => button.textContent === 'Details').click(); true");
  await waitFor("document.querySelector('#page').textContent.includes('Source reported WARNING')", "normalized evidence");
  await evaluate("document.querySelector('#page [name=remediation_due]').value='2025-01-05'; document.querySelector('#page [name=remediation_due]').form.requestSubmit(); true");
  await waitFor("document.querySelector('#notice').textContent.includes('Finding review updated.') && document.querySelector('#page [name=remediation_due]').value === '2025-01-05'", "remediation deadline saved");
  await evaluate("location.hash = 'targets'");
  await waitFor("document.querySelector('#page').textContent.includes('Asset inventory')", "asset inventory");
  await evaluate("[...document.querySelectorAll('button')].find(button => button.textContent === 'Asset details').click(); true");
  await waitFor("document.querySelector('#page').textContent.includes('Last recorded assessment')", "asset details");
  await evaluate("location.hash = 'standards'");
  await waitFor("document.querySelector('#page').textContent.includes('NOT_TESTED')", "standards matrix");
  await evaluate("location.hash = 'jobs'");
  await waitFor("Boolean(document.querySelector('#page input[type=file]'))", "offline job upload");
  const {root} = await cdp("DOM.getDocument");
  const {nodeId} = await cdp("DOM.querySelector", {nodeId: root.nodeId, selector: "#page input[type=file]"});
  await cdp("DOM.setFileInputFiles", {nodeId, files: [configuration.capture]});
  await evaluate("document.querySelector('#page input[type=file]').form.requestSubmit(); true");
  await waitFor("document.querySelector('#page').textContent.includes('PENDING')", "persisted queued job");
  await evaluate("[...document.querySelectorAll('button')].find(button => button.textContent === 'Cancel').click(); true");
  await waitFor("document.querySelector('#page').textContent.includes('CANCELLED')", "cancelled job");
  await evaluate("location.hash = 'audit'");
  await waitFor("document.querySelector('#page').textContent.includes('JOB_CANCELLED')", "audit events");
  await evaluate("location.hash = 'compare'");
  await waitFor("Boolean(document.querySelector('#page input[name=before]'))", "comparison form");
  await evaluate("const a = document.querySelector('#page input[name=before]'); a.value=999999; a.form.querySelector('[name=after]').value=999999; a.form.requestSubmit(); true");
  await waitFor("document.querySelector('#notice.error').textContent.includes('Resource not found')", "API error state");
  await waitFor("document.getElementById('page-title').tabIndex === -1", "keyboard focus target");
  await evaluate("location.hash = 'notifications'");
  await waitFor("document.querySelector('#page').textContent.includes('Unread')", "notifications page");
  await evaluate("document.getElementById('language').click(); true");
  await waitFor("document.documentElement.lang === 'uz' && document.getElementById('page-title').textContent === 'Xabarnomalar'", "Uzbek language");
  await evaluate("document.getElementById('language').click(); true");
  await waitFor("document.documentElement.lang === 'en' && document.getElementById('page-title').textContent === 'Notifications'", "English language");
  await evaluate("document.getElementById('theme').click(); true");
  await waitFor("document.documentElement.dataset.theme === 'light'", "theme switch");
  await cdp("Emulation.setDeviceMetricsOverride", {width: 390, height: 844, deviceScaleFactor: 1, mobile: true});
  await waitFor("document.documentElement.scrollWidth <= document.documentElement.clientWidth", "mobile layout");
  process.stdout.write("Chromium login, real metrics, finding evidence, asset inventory, standards, job upload and cancellation, audit, comparison error, risk trend, notifications, both languages, light theme and mobile layout passed.\n");
} catch (error) {
  process.stderr.write(JSON.stringify(await evaluate("({url: location.pathname, title: document.title, body: document.body.innerText.slice(0, 650)})")) + "\n");
  throw error;
} finally {
  channel.close();
}
