let lastReport = null;

async function scanWebsite() {
  const input = document.getElementById("websiteInput").value.trim();
  if (!input) return alert("Please enter a website URL.");
  document.getElementById("scoreValue").textContent = "—";
  document.getElementById("riskLevel").textContent = "Checking public security signals…";
  document.getElementById("riskList").replaceChildren(Object.assign(document.createElement("li"), { textContent: "Checking TLS, redirects, headers and URL indicators…" }));
  document.getElementById("recommendationList").replaceChildren();
  document.getElementById("alternativeGrid").replaceChildren(Object.assign(document.createElement("div"), { className: "alt-card", textContent: "Looking for same-purpose services and checking their public security signals…" }));
  try {
    const response = await fetch("/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: input }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan request failed.");
    lastReport = { url: input, data, scannedAt: new Date() };
    document.getElementById("downloadReportButton").disabled = false;
    updateUI(data);
    if (data.score !== null) saveScanHistory(input, data.score, data.riskLevel);
  } catch (error) {
    lastReport = null;
    document.getElementById("downloadReportButton").disabled = true;
    applyTheme("Unable to Verify");
    document.getElementById("riskLevel").textContent = "Scan Error";
    document.getElementById("riskList").replaceChildren(Object.assign(document.createElement("li"), { textContent: error.message }));
  }
}
function updateUI(data) {
  document.getElementById("scoreValue").textContent = data.score === null ? "—" : data.score;
  document.getElementById("riskLevel").textContent = data.riskLevel;
  applyTheme(data.riskLevel);
  if (data.riskLevel === "High Risk") playHighRiskBeep();
  fillList("riskList", data.risks || []);
  fillList("recommendationList", data.recommendations || []);
  const grid = document.getElementById("alternativeGrid");
  grid.replaceChildren();
  if (!(data.alternatives || []).length) {
    const empty = document.createElement("div"); empty.className = "alt-card";
    empty.textContent = data.service ? `No verified safer ${data.service.toLowerCase()} alternatives were available in this scan. No unrelated sites are substituted.` : "No same-purpose alternatives are configured for this site yet.";
    grid.append(empty);
  } else {
    for (const site of data.alternatives) {
      const card = document.createElement("div"); card.className = "alt-card";
      const title = document.createElement("h3"); title.textContent = site.name;
      const description = document.createElement("p"); description.textContent = site.description;
      const link = document.createElement("a"); link.href = site.url; link.target = "_blank"; link.rel = "noopener noreferrer"; link.textContent = "Visit →";
      card.append(title, description, link); grid.append(card);
    }
  }
  const note = document.getElementById("scanLimitations");
  if (note) note.textContent = data.limitations || "";
}
function fillList(id, entries) {
  const list = document.getElementById(id); list.replaceChildren();
  entries.forEach(entry => { const li = document.createElement("li"); li.textContent = entry; list.append(li); });
}
function applyTheme(level) {
  const colors = { "Safe": "#39bd70", "Moderate Risk": "#e9b83f", "High Risk": "#e45555", "Unable to Verify": "#55b9e8" };
  document.documentElement.style.setProperty("--theme", colors[level] || "#55b9e8");
  document.body.dataset.risk = level === "Safe" ? "safe" : level === "Moderate Risk" ? "moderate" : level === "High Risk" ? "high" : "unknown";
}
function saveScanHistory(url, score, level) {
  try {
    const history = JSON.parse(localStorage.getItem("scanHistory") || "[]");
    history.unshift({ url, score, level, date: new Date().toLocaleString() });
    localStorage.setItem("scanHistory", JSON.stringify(history.slice(0, 5)));
    displayScanHistory();
  } catch (_) { /* storage may be unavailable */ }
}
function displayScanHistory() {
  const box = document.getElementById("historyBox"); if (!box) return;
  let history = []; try { history = JSON.parse(localStorage.getItem("scanHistory") || "[]"); } catch (_) { }
  box.replaceChildren();
  if (!history.length) { box.textContent = "No scans yet."; return; }
  history.forEach(item => { const row = document.createElement("div"); row.textContent = `${item.date || ""} — ${item.url} — ${item.score}/100 (${item.level})`; box.append(row); });
}
async function submitFeedback() {
  const name = document.getElementById("feedbackName").value.trim();
  const feedback = document.getElementById("feedbackText").value.trim();
  if (!name || !feedback) return alert("Please fill both fields.");
  try {
    const response = await fetch("/feedback", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, feedback }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not save feedback.");
    alert(data.emailSent ? "Thanks! Your feedback was saved and emailed to the developer." : (data.message || "Feedback was saved locally, but email delivery is not configured."));
    document.getElementById("feedbackName").value = ""; document.getElementById("feedbackText").value = "";
  } catch (error) { alert(`${error.message} Please make sure the local server is running.`); }
}
function showFeature(type) {
  const messages = { https: "Checks the submitted and final URL schemes and refuses insecure redirects.", headers: "Checks common browser security headers. A missing header is a hardening opportunity, not proof of a vulnerability.", risk: "Checks TLS reachability, redirects, selected headers and URL warning signs. It does not run malware or phishing reputation checks.", score: "A heuristic summary of observable signals, not a guarantee that a site is safe.", alternatives: "For supported services, alternatives are checked live and shown only if HTTPS works and the sampled posture score is higher." };
  alert(messages[type] || "");
}
window.addEventListener("DOMContentLoaded", displayScanHistory);

function downloadReport() {
  if (!lastReport) return;
  const { url, data, scannedAt } = lastReport;
  const lines = [
    "SecureScan Pro - Website Security Report",
    "",
    `Scanned URL: ${url}`,
    `Scan date: ${scannedAt.toLocaleString()}`,
    `Risk level: ${data.riskLevel || "Unknown"}`,
    `Security posture score: ${data.score === null ? "Not available" : `${data.score}/100`}`,
    "",
    "DETECTED RISKS",
    ...(data.risks || []).map((x, i) => `${i + 1}. ${x}`),
    "",
    "RECOMMENDED ACTIONS",
    ...(data.recommendations || []).map((x, i) => `${i + 1}. ${x}`),
    "",
    "SAFER ALTERNATIVES",
    ...((data.alternatives || []).length ? data.alternatives.map(x => `${x.name}: ${x.description} (${x.url})`) : ["No verified safer alternatives were available for this scan."]),
    "",
    "SCOPE AND LIMITATIONS",
    data.limitations || "This heuristic scan does not guarantee a website is safe."
  ];
  const ascii = value => String(value).normalize("NFKD").replace(/[^\x20-\x7E]/g, "?");
  const wrap = (value, max = 88) => {
    const words = ascii(value).split(/\s+/); const result = []; let line = "";
    for (const word of words) { if (line && (line + " " + word).length > max) { result.push(line); line = word; } else line += (line ? " " : "") + word; }
    result.push(line); return result;
  };
  const pageLines = lines.flatMap(line => line ? wrap(line) : [""]);
  const pages = [];
  while (pageLines.length) pages.push(pageLines.splice(0, 49));
  const objects = [];
  const pageIds = pages.map((_, i) => 4 + i * 2);
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageIds.map(id => `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
  pages.forEach((rows, i) => {
    const pageId = 4 + i * 2, contentId = pageId + 1;
    const commands = ["BT", "/F1 10 Tf", "50 790 Td", "14 TL"];
    rows.forEach((row, index) => {
      if (index) commands.push("T*");
      commands.push(`(${ascii(row).replace(/([\\()])/g, "\\$1")}) Tj`);
    });
    commands.push("ET");
    const stream = commands.join("\n");
    objects[pageId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentId} 0 R >>`;
    objects[contentId] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  });
  let pdf = "%PDF-1.4\n%SecureScan\n"; const offsets = [0];
  for (let id = 1; id < objects.length; id++) { offsets[id] = pdf.length; pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`; }
  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (let id = 1; id < objects.length; id++) pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  const blob = new Blob([pdf], { type: "application/pdf" });
  const link = document.createElement("a"); link.href = URL.createObjectURL(blob);
  let hostname = "website"; try { hostname = new URL(url.includes("://") ? url : `https://${url}`).hostname; } catch (_) { }
  link.download = `securescan-report-${hostname.replace(/[^a-z0-9.-]/gi, "-")}.pdf`;
  document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function playHighRiskBeep() {
  try {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextClass) return;
    const context = new AudioContextClass();
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    oscillator.connect(gain);
    gain.connect(context.destination);
    oscillator.type = "sawtooth";
    oscillator.frequency.value = 700;
    gain.gain.value = 0.2;
    oscillator.start();
    oscillator.stop(context.currentTime + 0.5);
    oscillator.onended = () => context.close();
  } catch (_) { /* Audio may be unavailable or blocked by browser settings. */ }
}
