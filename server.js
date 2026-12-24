const express = require("express");
const fs = require("node:fs/promises");
const path = require("node:path");
const scanWebsite = require("./scanner");

function loadLocalEnv() {
  try {
    const envText = require("node:fs").readFileSync(path.join(__dirname, ".env"), "utf8");
    for (const row of envText.split(/\r?\n/)) {
      const match = row.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^(["'])(.*)\1$/, "$2");
    }
  } catch (_) { /* Render values are configured in the service environment. */ }
}
loadLocalEnv();

const app = express();
const PORT = process.env.PORT || 3000;
const root = path.join(__dirname, "..");
const feedbackFile = path.join(__dirname, "feedback.jsonl");
app.disable("x-powered-by");
app.use(express.json({ limit: "16kb", strict: true }));
app.get("/", (req, res) => res.sendFile(path.join(root, "index.html")));
app.get("/style.css", (req, res) => res.sendFile(path.join(root, "style.css")));
app.get("/script.js", (req, res) => res.sendFile(path.join(root, "script.js")));
app.post("/scan", async (req, res) => {
  if (typeof req.body?.url !== "string") return res.status(400).json({ error: "Website URL is required as text." });
  res.set("Cache-Control", "no-store");
  res.json(await scanWebsite(req.body.url));
});
app.post("/feedback", async (req, res) => {
  const name = typeof req.body?.name === "string" ? req.body.name.trim().slice(0, 80) : "";
  const feedback = typeof req.body?.feedback === "string" ? req.body.feedback.trim().slice(0, 2000) : "";
  if (!name || !feedback) return res.status(400).json({ error: "Name and feedback are required." });
  const createdAt = new Date().toISOString();
  try {
    await fs.appendFile(feedbackFile, JSON.stringify({ name, feedback, createdAt }) + "\n", { encoding: "utf8", mode: 0o600 });
  } catch (error) {
    console.error("Feedback save failed:", error.message);
    return res.status(500).json({ error: "Feedback could not be saved." });
  }

  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.RESEND_FROM_EMAIL;
  const to = process.env.FEEDBACK_TO_EMAIL;
  if (!apiKey || !from || !to) {
    return res.status(201).json({ saved: true, emailSent: false, message: "Feedback was saved locally. Email delivery is not configured yet." });
  }

  try {
    const mailResponse = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from,
        to: [to],
        subject: "New SecureScan Pro feedback",
        text: `A user submitted feedback to SecureScan Pro.\n\nName: ${name}\nReceived: ${createdAt}\n\nFeedback:\n${feedback}`
      }),
      signal: AbortSignal.timeout(10000)
    });
    if (!mailResponse.ok) {
      const details = await mailResponse.text();
      console.error("Feedback email delivery failed:", mailResponse.status, details.slice(0, 500));
      return res.status(502).json({ saved: true, emailSent: false, error: "Feedback was saved locally, but the email could not be sent. Check the email configuration." });
    }
    res.status(201).json({ saved: true, emailSent: true });
  } catch (error) {
    console.error("Feedback email delivery failed:", error.message);
    res.status(502).json({ saved: true, emailSent: false, error: "Feedback was saved locally, but the email service could not be reached." });
  }
});
app.listen(PORT, () => console.log(`SecureScan Pro running on http://localhost:${PORT}`));
