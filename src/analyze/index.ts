// Analysis: aggregate raw detections into provider profiles, source (workload/
// identity) profiles, the top findings, and an overall environment AI-risk score.

import { clamp } from "../utils.js";
import type {
  AiDetection,
  ProviderProfile,
  ScanReport,
  SourceProfile,
} from "../types.js";

export function analyze(
  detections: AiDetection[],
  eventsScanned: number,
  inputs: string[]
): ScanReport {
  const providers = buildProviders(detections);
  const sources = buildSources(detections);

  const shadow = detections.filter((d) => d.status === "shadow").length;
  const blocked = detections.filter((d) => d.status === "blocked").length;
  const sensitive = detections.filter((d) => d.sensitiveSource).length;
  const bytesToAi = detections.reduce((s, d) => s + d.event.bytesOut, 0);

  const topFindings = [...detections]
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 25);

  return {
    generatedAt: new Date().toISOString(),
    inputs,
    totals: {
      eventsScanned,
      aiDetections: detections.length,
      aiProviders: providers.length,
      sourcesUsingAi: sources.length,
      shadowDetections: shadow,
      blockedDetections: blocked,
      sensitiveSourceDetections: sensitive,
      estimatedBytesToAi: bytesToAi,
    },
    providers,
    sources,
    topFindings,
    riskScore: environmentRisk(detections, providers, sources),
  };
}

function buildProviders(dets: AiDetection[]): ProviderProfile[] {
  const map = new Map<string, ProviderProfile & { _statuses: Set<string>; _srcs: Set<string> }>();
  for (const d of dets) {
    const key = d.signature.provider;
    let p = map.get(key);
    if (!p) {
      p = {
        provider: key,
        category: d.signature.category,
        status: d.status,
        events: 0,
        sources: 0,
        bytesOut: 0,
        maxRisk: 0,
        _statuses: new Set(),
        _srcs: new Set(),
      };
      map.set(key, p);
    }
    p.events++;
    p.bytesOut += d.event.bytesOut;
    p.maxRisk = Math.max(p.maxRisk, d.riskScore);
    p._statuses.add(d.status);
    p._srcs.add(sourceKey(d));
  }
  return [...map.values()]
    .map((p) => {
      p.sources = p._srcs.size;
      p.status = p._statuses.size > 1 ? "mixed" : (([...p._statuses][0] as any) ?? "shadow");
      const { _statuses, _srcs, ...clean } = p as any;
      return clean as ProviderProfile;
    })
    .sort((a, b) => b.maxRisk - a.maxRisk || b.events - a.events);
}

function buildSources(dets: AiDetection[]): SourceProfile[] {
  const map = new Map<string, SourceProfile & { _prov: Set<string>; _cat: Set<string> }>();
  for (const d of dets) {
    const key = sourceKey(d);
    let s = map.get(key);
    if (!s) {
      s = {
        key,
        srcIp: d.event.srcIp,
        srcUser: d.event.srcUser,
        srcHost: d.event.srcHost,
        providers: [],
        categories: [],
        events: 0,
        bytesOut: 0,
        shadow: 0,
        blocked: 0,
        sensitive: false,
        maxRisk: 0,
        _prov: new Set(),
        _cat: new Set(),
      };
      map.set(key, s);
    }
    s.events++;
    s.bytesOut += d.event.bytesOut;
    s.maxRisk = Math.max(s.maxRisk, d.riskScore);
    s.sensitive = s.sensitive || d.sensitiveSource;
    // Enrich identity/hostname from whichever log format carries them.
    if (!s.srcUser && d.event.srcUser) s.srcUser = d.event.srcUser;
    if (!s.srcHost && d.event.srcHost) s.srcHost = d.event.srcHost;
    if (d.status === "shadow") s.shadow++;
    if (d.status === "blocked") s.blocked++;
    s._prov.add(d.signature.provider);
    s._cat.add(d.signature.category);
  }
  return [...map.values()]
    .map((s) => {
      s.providers = [...s._prov];
      s.categories = [...s._cat];
      // Display label = best available identity, even though we joined on IP.
      s.key = s.srcUser || s.srcHost || s.srcIp || "unknown";
      const { _prov, _cat, ...clean } = s as any;
      return clean as SourceProfile;
    })
    .sort((a, b) => b.maxRisk - a.maxRisk || b.events - a.events);
}

// Join sources on IP (the one field present in every log format); identity and
// hostname are enriched onto that IP when a log that has them is seen. Falls
// back to user/host when an event has no IP.
function sourceKey(d: AiDetection): string {
  return d.event.srcIp || d.event.srcUser || d.event.srcHost || "unknown";
}

function environmentRisk(
  dets: AiDetection[],
  providers: ProviderProfile[],
  sources: SourceProfile[]
): number {
  if (dets.length === 0) return 0;
  const avgTop = topAvg(dets.map((d) => d.riskScore), 10);
  const shadowProviders = providers.filter((p) => p.status !== "approved").length;
  const blocked = dets.some((d) => d.status === "blocked");
  const sensitiveHits = sources.filter((s) => s.sensitive && (s.shadow > 0 || s.blocked > 0)).length;

  let score = avgTop * 0.6;
  score += Math.min(shadowProviders * 4, 20);
  score += Math.min(sensitiveHits * 5, 15);
  if (blocked) score += 10;
  return clamp(Math.round(score), 0, 100);
}

function topAvg(nums: number[], n: number): number {
  const top = [...nums].sort((a, b) => b - a).slice(0, n);
  if (top.length === 0) return 0;
  return top.reduce((a, b) => a + b, 0) / top.length;
}
