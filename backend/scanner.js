const axios = require("axios");
const dns = require("node:dns").promises;
const net = require("node:net");

const alternativesByService = [
  { match: /whatsapp|whatsap/i, service: "Messaging", items: [ ["Signal", "End-to-end encrypted messaging", "https://signal.org"], ["Element", "Open, federated messaging", "https://element.io"], ["Telegram", "Messaging and group channels", "https://telegram.org"] ] },
  { match: /\bx\.com\b|twitter/i, service: "Social networking", items: [ ["Bluesky", "Social network with portable accounts", "https://bsky.app"], ["Mastodon", "Federated social networking", "https://joinmastodon.org"], ["Reddit", "Community discussions", "https://www.reddit.com"] ] },
  { match: /reddit/i, service: "Community discussions", items: [ ["Lemmy", "Federated community discussions", "https://join-lemmy.org"], ["Hacker News", "Community link discussions", "https://news.ycombinator.com"], ["Stack Exchange", "Topic focused Q&A communities", "https://stackexchange.com"] ] },
  { match: /telegram/i, service: "Messaging", items: [ ["Signal", "End-to-end encrypted messaging", "https://signal.org"], ["WhatsApp", "Messaging and calling", "https://www.whatsapp.com"], ["Element", "Open, federated messaging", "https://element.io"] ] },
  { match: /instagram|tiktok|snapchat/i, service: "Social sharing", items: [ ["Pixelfed", "Federated photo sharing", "https://pixelfed.org"], ["Bluesky", "Social updates and media", "https://bsky.app"], ["Mastodon", "Federated social networking", "https://joinmastodon.org"] ] },
  { match: /netflix|primevideo|disneyplus|hulu|stream|movie/i, service: "Video streaming", items: [ ["YouTube", "Video streaming and sharing", "https://www.youtube.com"], ["Tubi", "Ad supported video streaming", "https://tubitv.com"], ["Kanopy", "Film streaming through participating libraries", "https://www.kanopy.com"] ] },
  { match: /paypal|stripe|bank|finance|wallet/i, service: "Payments and finance", items: [ ["Wise", "International payments and transfers", "https://wise.com"], ["PayPal", "Online payments", "https://www.paypal.com"], ["Your bank’s official website", "Use the website listed on your bank card", "https://www.consumerfinance.gov/consumer-tools/bank-accounts/"] ] },
  { match: /shop|store|buy|amazon|ebay/i, service: "Online shopping", items: [ ["Etsy", "Marketplace for independent sellers", "https://www.etsy.com"], ["eBay", "Online marketplace", "https://www.ebay.com"], ["Walmart", "Online retail marketplace", "https://www.walmart.com"] ] },
  { match: /mail|gmail|outlook/i, service: "Email", items: [ ["Proton Mail", "Privacy focused email", "https://proton.me/mail"], ["Outlook", "Email and calendar", "https://outlook.com"], ["Fastmail", "Email and calendar", "https://www.fastmail.com"] ] },
  { match: /cloud|drive|dropbox|file/i, service: "Cloud file storage", items: [ ["Proton Drive", "Encrypted cloud storage", "https://proton.me/drive"], ["OneDrive", "Cloud file storage", "https://onedrive.live.com"], ["Dropbox", "Cloud file storage and sharing", "https://www.dropbox.com"] ] }
];

function isPublicAddress(address) {
  const version = net.isIP(address);
  if (version === 4) {
    const p = address.split(".").map(Number);
    return !(p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224 || (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || (p[0] === 192 && p[1] === 0 && p[2] === 0) || (p[0] === 198 && (p[1] === 18 || p[1] === 19)));
  }
  if (version === 6) {
    const a = address.toLowerCase();
    return !(a === "::" || a === "::1" || a.startsWith("fc") || a.startsWith("fd") || /^fe[89ab]/.test(a) || a.startsWith("::ffff:127.") || a.startsWith("::ffff:10.") || a.startsWith("::ffff:192.168."));
  }
  return false;
}

async function validateTarget(url) {
  if (!/^https?:$/.test(url.protocol)) throw new Error("Only HTTP and HTTPS website URLs can be scanned.");
  if (url.username || url.password) throw new Error("URLs containing a username or password are not accepted.");
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) throw new Error("Private or local network addresses cannot be scanned.");
  let addresses;
  if (net.isIP(host)) addresses = [{ address: host }];
  else addresses = await dns.lookup(host, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(x => !isPublicAddress(x.address))) throw new Error("The hostname resolves to a private or reserved network address and cannot be scanned.");
  return host;
}

async function requestPublic(url) {
  let current = new URL(url);
  let response;
  for (let hop = 0; hop <= 5; hop++) {
    const host = await validateTarget(current);
    response = await axios.get(current.href, {
      timeout: 10000, maxRedirects: 0, proxy: false, responseType: "text", maxContentLength: 1024 * 1024,
      validateStatus: () => true,
      headers: { "User-Agent": "SecureScanPro/2.0 (security posture checker)", "Accept": "text/html,application/xhtml+xml,*/*;q=0.5" },
      lookup: (hostname, options, callback) => dns.lookup(hostname, { all: true, verbatim: true }).then(rows => {
        const matching = rows.filter(row => isPublicAddress(row.address));
        if (!matching.length || rows.some(row => !isPublicAddress(row.address))) return callback(new Error("Host resolved to a restricted address"));
        const chosen = options?.family ? matching.find(row => row.family === options.family) : matching[0];
        if (!chosen) return callback(new Error("No address available for connection"));
        callback(null, chosen.address, chosen.family);
      }).catch(callback)
    });
    const location = response.headers.location;
    if (![301,302,303,307,308].includes(response.status) || !location) return { response, finalUrl: current };
    if (hop === 5) throw new Error("Website redirected too many times.");
    current = new URL(location, current);
  }
  return { response, finalUrl: current };
}

function classifyRisk(score, critical, unreachable = false) {
  if (unreachable) return "Unable to Verify";
  if (critical || score < 45) return "High Risk";
  if (score < 75) return "Moderate Risk";
  return "Safe";
}

async function scanWebsite(input) {
  let url;
  try {
    const raw = String(input || "").trim();
    if (!raw || raw.length > 2048) throw new Error("Enter a website URL under 2,048 characters.");
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
    if (!/^https?:$/.test(url.protocol)) throw new Error("Only HTTP and HTTPS website URLs can be scanned.");
    const targetHost = url.hostname;
    const { response, finalUrl } = await requestPublic(url.href);
    const h = response.headers || {};
    const risks = [], recommendations = [];
    let score = 100, critical = false;
    const issue = (points, message, advice, severe = false) => { score -= points; risks.push(message); recommendations.push(advice); if (severe) critical = true; };
    if (url.protocol !== "https:") issue(35, "The submitted URL uses unencrypted HTTP.", "Use the HTTPS version and avoid entering passwords or payment details on HTTP.", true);
    if (finalUrl.protocol !== "https:") issue(35, "The final page is not delivered over HTTPS.", "Use a destination that remains on HTTPS after redirects.", true);
    if (finalUrl.hostname.toLowerCase() !== targetHost.toLowerCase()) risks.push(`The site redirected to a different host (${finalUrl.hostname}). Check that this is expected before signing in.`);
    if (response.status >= 400) issue(response.status >= 500 ? 12 : 5, `The server returned HTTP ${response.status}; this indicates availability, not necessarily a security flaw.`, "Check the site’s status and retry later.");
    if (!h["strict-transport-security"] && finalUrl.protocol === "https:") issue(5, "HSTS is not advertised.", "Enable HSTS after confirming all subdomains support HTTPS.");
    if (!h["content-security-policy"]) issue(7, "No Content-Security-Policy header was observed.", "Configure a Content Security Policy appropriate to the site.");
    if (!h["x-content-type-options"] || String(h["x-content-type-options"]).toLowerCase() !== "nosniff") issue(4, "X-Content-Type-Options: nosniff was not observed.", "Set X-Content-Type-Options: nosniff.");
    if (!h["referrer-policy"]) issue(3, "No Referrer-Policy header was observed.", "Set a policy such as strict-origin-when-cross-origin.");
    if (!h["permissions-policy"]) issue(2, "No Permissions-Policy header was observed.", "Restrict browser features the site does not need.");
    if (!h["x-frame-options"] && !/\bframe-ancestors\b/i.test(h["content-security-policy"] || "")) issue(4, "No clickjacking framing restriction was observed.", "Set CSP frame-ancestors or X-Frame-Options.");
    if (!h["cross-origin-opener-policy"]) issue(1, "Cross-Origin-Opener-Policy was not observed.", "Review whether COOP is appropriate for this site.");
    if (!h["cross-origin-resource-policy"]) issue(1, "Cross-Origin-Resource-Policy was not observed.", "Review whether CORP is appropriate for this site.");
    if (h["x-powered-by"]) issue(2, "The response discloses its server framework.", "Remove unnecessary X-Powered-By headers.");
    if (h.server) risks.push("The response includes a Server header; this is informational and does not prove a vulnerability.");
    if (url.hostname.startsWith("xn--") || url.hostname.split(".").some(x => x.startsWith("xn--"))) issue(10, "The hostname contains an internationalized punycode label; verify the spelling carefully.", "Open the domain from a trusted source and confirm it is the intended organization.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname)) issue(8, "The URL uses a raw IP address instead of a recognizable domain.", "Confirm the IP address through a trusted source before continuing.");
    if (url.hostname.split(".").length > 5) issue(5, "The hostname has many subdomain levels; check for a misleading lookalike domain.", "Verify the registered domain and organization independently.");
    if (url.href.length > 180) issue(3, "The URL is unusually long, which can make its destination harder to inspect.", "Check the domain and avoid opening unexpected links.");
    if (risks.length === 0) risks.push("No issues were found in the checks available to this scanner.");
    if (recommendations.length === 0) recommendations.push("Continue checking the domain before sharing sensitive information.");
    score = Math.max(0, Math.min(100, Math.round(score)));
    const riskLevel = classifyRisk(score, critical);
    const match = alternativesByService.find(x => x.match.test(targetHost));
    let alternatives = [];
    if (match) {
      const candidates = match.items.filter(x => { try { return new URL(x[2]).hostname !== targetHost; } catch { return false; } });
      for (const [name, description, candidateUrl] of candidates) {
        try {
          const candidate = await requestPublic(candidateUrl);
          const ch = candidate.response.headers || {};
          const candidateScore = Math.max(0, 100 - (candidate.finalUrl.protocol !== "https:" ? 35 : 0) - (!ch["strict-transport-security"] ? 5 : 0) - (!ch["content-security-policy"] ? 7 : 0) - (!ch["x-content-type-options"] ? 4 : 0) - (!ch["referrer-policy"] ? 3 : 0));
          if (candidate.finalUrl.protocol === "https:" && candidateScore > score) alternatives.push({ name, description: `${description}. Live checks scored ${candidateScore}, above this site’s ${score}.`, url: candidateUrl });
        } catch (_) { /* unavailable candidates are not presented */ }
      }
    }
    return { score, riskLevel, risks, recommendations, alternatives, service: match?.service || null, checkedAt: new Date().toISOString(), limitations: "Checks the public HTTP response, TLS connection and selected URL indicators. It does not test application logic, malware, phishing reputation, DNS records, or vulnerabilities behind authentication. A good score is not a guarantee of safety." };
  } catch (error) {
    const message = error.message || "The site could not be reached.";
    return { score: null, riskLevel: "Unable to Verify", risks: [message], recommendations: ["Check the URL and try again. An unavailable site is not automatically a malicious site."], alternatives: [], service: null, checkedAt: new Date().toISOString(), limitations: "The scanner could not complete its checks, so it has not assigned a security score." };
  }
}

module.exports = scanWebsite;
