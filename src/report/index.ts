// Report generation: the customer-facing "AI Activity Discovery Report" in
// markdown (the assessment deliverable) plus a machine-readable JSON.

import { fmtBytes } from "../utils.js";
import type { AiDetection, ScanReport } from "../types.js";

export function toJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

function riskBand(score: number): string {
  if (score >= 70) return "HIGH";
  if (score >= 40) return "MODERATE";
  if (score > 0) return "LOW";
  return "NONE";
}

export function toMarkdown(report: ScanReport): string {
  const t = report.totals;
  const L: string[] = [];

  L.push(`# AI Activity Discovery Report`);
  L.push("");
  L.push(`_Generated ${report.generatedAt} by AgentRadar_`);
  L.push("");
  L.push(`**Environment AI-Risk Score: ${report.riskScore}/100 (${riskBand(report.riskScore)})**`);
  L.push("");

  // --- Executive summary ---
  L.push(`## Executive Summary`);
  L.push("");
  L.push(
    `AgentRadar analyzed **${t.eventsScanned.toLocaleString()}** egress events and identified ` +
      `**${t.aiDetections.toLocaleString()}** AI-related connections to **${t.aiProviders}** distinct AI ` +
      `providers, originating from **${t.sourcesUsingAi}** workloads/identities.`
  );
  L.push("");
  L.push(`Key findings:`);
  L.push("");
  L.push(`- **${t.shadowDetections}** connections to **shadow AI** (providers not on your approved list).`);
  L.push(`- **${t.blockedDetections}** connections to **policy-blocked** providers.`);
  L.push(`- **${t.sensitiveSourceDetections}** AI connections originated from **sensitive sources** (prod / finance / CI / etc.).`);
  L.push(`- **${fmtBytes(t.estimatedBytesToAi)}** of outbound data was sent to AI endpoints (potential data-egress surface).`);
  L.push("");

  // --- AI providers inventory ---
  L.push(`## AI Providers Detected`);
  L.push("");
  L.push(`| Provider | Category | Status | Workloads | Events | Data Out | Max Risk |`);
  L.push(`| --- | --- | --- | ---: | ---: | ---: | ---: |`);
  for (const p of report.providers) {
    L.push(
      `| ${p.provider} | ${p.category} | ${statusBadge(p.status)} | ${p.sources} | ${p.events} | ${fmtBytes(
        p.bytesOut
      )} | ${p.maxRisk} |`
    );
  }
  L.push("");

  // --- Shadow AI callout ---
  const shadowProviders = report.providers.filter((p) => p.status === "shadow" || p.status === "blocked" || p.status === "mixed");
  if (shadowProviders.length) {
    L.push(`## Shadow & Unapproved AI`);
    L.push("");
    L.push(`These providers are **not fully approved** and warrant immediate review:`);
    L.push("");
    for (const p of shadowProviders) {
      L.push(`- **${p.provider}** (${statusBadge(p.status)}, ${p.category}) — ${p.sources} workload(s), ${p.events} event(s).`);
    }
    L.push("");
  }

  // --- Top workloads using AI ---
  L.push(`## Top Workloads / Identities Using AI`);
  L.push("");
  L.push(`| Source | IP | Providers | Categories | Events | Data Out | Shadow | Sensitive | Max Risk |`);
  L.push(`| --- | --- | --- | --- | ---: | ---: | ---: | :---: | ---: |`);
  for (const s of report.sources.slice(0, 20)) {
    L.push(
      `| ${s.key} | ${s.srcIp || "—"} | ${s.providers.join(", ")} | ${s.categories.join(", ")} | ${
        s.events
      } | ${fmtBytes(s.bytesOut)} | ${s.shadow} | ${s.sensitive ? "⚠️" : ""} | ${s.maxRisk} |`
    );
  }
  L.push("");

  // --- Top findings ---
  L.push(`## Top Risk Findings`);
  L.push("");
  if (report.topFindings.length === 0) {
    L.push(`_No AI activity detected._`);
  } else {
    report.topFindings.slice(0, 15).forEach((f, i) => {
      L.push(`### ${i + 1}. ${f.signature.provider} — risk ${f.riskScore}/100 (${statusBadge(f.status)})`);
      L.push("");
      L.push(`- **Source:** ${findingSource(f)}`);
      L.push(`- **Destination:** \`${f.event.destHost}\` (${f.signature.category})`);
      if (f.event.bytesOut) L.push(`- **Data out:** ${fmtBytes(f.event.bytesOut)}`);
      if (f.event.timestamp) L.push(`- **When:** ${f.event.timestamp}`);
      if (f.flags.length) L.push(`- **Flags:** ${f.flags.join("; ")}`);
      L.push("");
    });
  }

  // --- Recommendations ---
  L.push(`## Recommended Remediation`);
  L.push("");
  for (const rec of recommendations(report)) L.push(`- ${rec}`);
  L.push("");

  L.push(`---`);
  L.push(`_Methodology: passive analysis of egress/proxy/DNS telemetry against AgentRadar's AI provider signature database. No content was decrypted. Detection is destination- and metadata-based; absence of a finding is not proof of absence._`);
  L.push("");

  return L.join("\n");
}

function statusBadge(status: string): string {
  if (status === "approved") return "✅ approved";
  if (status === "blocked") return "⛔ BLOCKED";
  if (status === "mixed") return "🟠 mixed";
  return "🟡 shadow";
}

function findingSource(f: AiDetection): string {
  const id = f.event.srcUser || f.event.srcHost || "unknown";
  return `${id}${f.event.srcIp ? ` (${f.event.srcIp})` : ""}${f.sensitiveSource ? " — ⚠️ sensitive" : ""}`;
}

function recommendations(report: ScanReport): string[] {
  const recs: string[] = [];
  const t = report.totals;
  if (t.blockedDetections > 0)
    recs.push(`**Investigate ${t.blockedDetections} policy-blocked connection(s) immediately** — these violate your stated policy (e.g. blocked providers).`);
  if (t.shadowDetections > 0)
    recs.push(`**Review ${t.shadowDetections} shadow-AI connection(s).** Decide per provider: approve, block, or migrate to a sanctioned provider.`);
  if (t.sensitiveSourceDetections > 0)
    recs.push(`**Prioritize the ${t.sensitiveSourceDetections} AI connection(s) from sensitive sources** (prod/finance/CI). Confirm what data these workloads send to models.`);
  const exfil = report.topFindings.filter((f) => f.flags.some((x) => x.startsWith("Large outbound")));
  if (exfil.length) recs.push(`**Inspect ${exfil.length} large-payload upload(s) to model APIs** for potential sensitive-data egress.`);
  if (report.providers.some((p) => p.category === "mcp_tool" || p.category === "agent_observability"))
    recs.push(`**Action-taking agents are present** (MCP tool calls / agent observability detected). Inventory their permissions and consider runtime approval controls.`);
  recs.push(`**Establish an approved-AI policy** and re-scan on a schedule to track drift. Add newly-approved providers to \`data/policy.json\`.`);
  return recs;
}
