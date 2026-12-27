// Builds the job summary, sets outputs and applies the pass/fail rules.
import { readFileSync, appendFileSync } from "node:fs";

const file = process.argv[2];
const domain = process.env.SLF_SCAN_DOMAIN || "";
const minScore = Number(process.env.SLF_MIN_SCORE || "0");
const failOnHigh = (process.env.SLF_FAIL_ON_HIGH || "false") === "true";

function fail(msg) {
  console.log("::error::" + msg);
  process.exit(1);
}

let data;
try {
  data = JSON.parse(readFileSync(file, "utf8"));
} catch {
  fail("The SLF Guardian scan API returned a response that is not valid JSON.");
}
if (!data || data.ok !== true || typeof data.score !== "number") {
  const reason = data && data.error ? String(data.error) : "unexpected response";
  fail("The SLF Guardian scan could not be completed for " + domain + " (" + reason + ").");
}

const score = data.score;
const grade = typeof data.grade === "string" ? data.grade : "";
const findings = Array.isArray(data.findings) ? data.findings : [];
const counts = data.counts && typeof data.counts === "object" ? data.counts : {};
const scannedDomain = typeof data.domain === "string" && data.domain ? data.domain : domain;
const enc = encodeURIComponent(scannedDomain);
const reportUrl = "https://slfguardian.com/scan?domain=" + enc;
const badgeUrl = "https://slfguardian.com/badge/" + enc + ".svg";

function cell(v) {
  return String(v ?? "")
    .replace(/\r?\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}
function evidence(e) {
  if (!e) return "";
  if (typeof e === "string") return e;
  if (typeof e === "object") return [e.url, e.masked].filter(Boolean).join(" ");
  return String(e);
}
const order = { critical: 0, high: 1, medium: 2, low: 3 };
const sorted = [...findings].sort(
  (a, b) => (order[String(a.sev).toLowerCase()] ?? 9) - (order[String(b.sev).toLowerCase()] ?? 9)
);
const sevCount = (s) =>
  typeof counts[s] === "number" ? counts[s] : findings.filter((f) => String(f.sev).toLowerCase() === s).length;
const highCritical = sevCount("critical") + sevCount("high");

const lines = [];
lines.push("## SLF Guardian Website Security");
lines.push("");
lines.push("[![SLF Guardian security grade for " + cell(scannedDomain) + "](" + badgeUrl + ")](" + reportUrl + ")");
lines.push("");
lines.push("| Domain | Score | Grade | Findings |");
lines.push("| --- | --- | --- | --- |");
lines.push("| " + cell(scannedDomain) + " | " + score + "/100 | " + cell(grade) + " | " + findings.length + " |");
lines.push("");
lines.push(
  "By severity: " +
    sevCount("critical") + " critical, " +
    sevCount("high") + " high, " +
    sevCount("medium") + " medium, " +
    sevCount("low") + " low."
);
lines.push("");

if (data.partial === true) {
  const why = data.block_reason ? " (" + cell(data.block_reason) + ")" : "";
  lines.push("> The scan was partial" + why + ". The site answered with a block page, so only part of the checks ran.");
  lines.push("");
}

if (sorted.length === 0) {
  lines.push("No findings were reported.");
} else {
  lines.push("| Severity | Category | Finding | Evidence |");
  lines.push("| --- | --- | --- | --- |");
  for (const f of sorted) {
    lines.push(
      "| " + cell(f.sev) + " | " + cell(f.cat) + " | " + cell(f.title) + " | " + cell(evidence(f.evidence)) + " |"
    );
  }
  const withFix = sorted.filter((f) => typeof f.fix === "string" && f.fix.trim());
  if (withFix.length) {
    lines.push("");
    lines.push("<details><summary>How to fix</summary>");
    lines.push("");
    for (const f of withFix) {
      lines.push("**" + cell(f.title) + "**");
      lines.push("");
      lines.push("~~~");
      lines.push(String(f.fix).replace(/~~~/g, "'''").trim());
      lines.push("~~~");
      lines.push("");
    }
    lines.push("</details>");
  }
}
lines.push("");
lines.push(
  "[Full free scan](https://slfguardian.com/scan) | [Result for this domain](" +
    reportUrl +
    ") | [Periodic monitoring](https://slfguardian.com/security)"
);
lines.push("");

if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
} else {
  console.log(lines.join("\n"));
}

const outputs = [
  "score=" + score,
  "grade=" + grade,
  "findings-count=" + findings.length,
  "report-url=" + reportUrl,
  "badge-url=" + badgeUrl,
].join("\n");
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, outputs + "\n");

console.log(scannedDomain + ": score " + score + "/100, grade " + grade + ", findings " + findings.length);

let failed = false;
if (score < minScore) {
  console.log("::error::Security score " + score + " is below the required minimum of " + minScore + " for " + scannedDomain + ".");
  failed = true;
}
if (failOnHigh && highCritical > 0) {
  console.log("::error::" + highCritical + " high or critical finding(s) reported for " + scannedDomain + " and fail-on-high is true.");
  failed = true;
}
if (failed) {
  console.log("See " + reportUrl + " for details.");
  process.exit(1);
}
console.log("Check passed.");
