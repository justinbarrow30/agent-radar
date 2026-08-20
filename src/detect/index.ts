// Detection: match each egress event against the AI signature DB, then apply
// the customer policy (approved / shadow / blocked) and compute a risk score.

import { clamp } from "../utils.js";
import type {
  AiDetection,
  EgressEvent,
  Policy,
  ProvidersDb,
  Signature,
} from "../types.js";

export function matchSignature(destHost: string, db: ProvidersDb): Signature | null {
  if (!destHost) return null;
  // Longest / most-specific match wins.
  let best: Signature | null = null;
  for (const sig of db.signatures) {
    if (destHost === sig.match || destHost.endsWith("." + sig.match) || destHost.includes(sig.match)) {
      if (!best || sig.match.length > best.match.length) best = sig;
    }
  }
  return best;
}

export function detectEvent(
  event: EgressEvent,
  db: ProvidersDb,
  policy: Policy
): AiDetection | null {
  const sig = matchSignature(event.destHost, db);
  if (!sig) return null;

  const sensitiveSource = isSensitive(event, policy);

  let status: AiDetection["status"] = "shadow";
  if (policy.blocked_providers.includes(sig.provider)) status = "blocked";
  else if (
    policy.approved_providers.includes(sig.provider) &&
    isSanctioned(event, policy)
  )
    status = "approved";
  else if (policy.approved_providers.includes(sig.provider)) status = "approved";

  const flags: string[] = [];
  if (status === "shadow") flags.push("Shadow AI (provider not on approved list)");
  if (status === "blocked") flags.push("POLICY VIOLATION (blocked provider)");
  if (sensitiveSource) flags.push("Sensitive source (prod/finance/CI/etc.)");
  if (event.bytesOut >= policy.data_exfil_threshold_bytes)
    flags.push(`Large outbound payload to model (${event.bytesOut.toLocaleString()} bytes)`);
  if (sig.category === "llm_gateway") flags.push("LLM gateway obscures the real model used");
  if (sig.category === "mcp_tool") flags.push("MCP tool call — indicates an action-taking agent");
  if (sig.category === "agent_observability")
    flags.push("Agent observability backend — indicates agents in production");
  if (sig.category === "consumer_ui")
    flags.push("Consumer AI web app — possible data leak / shadow usage");

  const riskScore = scoreRisk(sig, status, sensitiveSource, event, policy);

  return { event, signature: sig, status, sensitiveSource, flags, riskScore };
}

export function detectAll(
  events: EgressEvent[],
  db: ProvidersDb,
  policy: Policy
): AiDetection[] {
  const out: AiDetection[] = [];
  for (const ev of events) {
    const d = detectEvent(ev, db, policy);
    if (d) out.push(d);
  }
  return out;
}

function isSensitive(ev: EgressEvent, policy: Policy): boolean {
  const hay = `${ev.srcHost} ${ev.srcUser} ${ev.srcIp}`.toLowerCase();
  return policy.sensitive_sources.patterns.some((p) => hay.includes(p.toLowerCase()));
}

function isSanctioned(ev: EgressEvent, policy: Policy): boolean {
  const id = `${ev.srcHost} ${ev.srcUser}`.toLowerCase();
  return policy.sanctioned_workloads.some((w) => id.includes(w.toLowerCase()));
}

function scoreRisk(
  sig: Signature,
  status: AiDetection["status"],
  sensitive: boolean,
  ev: EgressEvent,
  policy: Policy
): number {
  let score = sig.risk * 6; // base 0-60 from signature sensitivity
  if (status === "shadow") score += 20;
  if (status === "blocked") score += 35;
  if (status === "approved") score -= 15;
  if (sensitive) score += 18;
  if (ev.bytesOut >= policy.data_exfil_threshold_bytes) score += 20;
  return clamp(Math.round(score), 0, 100);
}
