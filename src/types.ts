// Shared types for AgentRadar.

/** A single normalized egress event (one outbound connection / request). */
export interface EgressEvent {
  timestamp: string; // ISO-ish; best-effort
  srcIp: string;
  srcUser: string; // identity if known, else ""
  srcHost: string; // workload / hostname if known, else ""
  destHost: string; // destination hostname (the key signal)
  destIp: string;
  bytesOut: number;
  bytesIn: number;
  raw?: string; // original log line, for evidence
}

export type AiCategory =
  | "llm_api"
  | "llm_gateway"
  | "model_host"
  | "model_download"
  | "vector_db"
  | "agent_framework"
  | "agent_observability"
  | "mcp_tool"
  | "ai_tool"
  | "consumer_ui";

export interface Signature {
  match: string;
  provider: string;
  category: AiCategory;
  risk: number;
}

export interface ProvidersDb {
  version: string;
  signatures: Signature[];
  categories: Record<string, string>;
}

export interface Policy {
  approved_providers: string[];
  blocked_providers: string[];
  sanctioned_workloads: string[];
  sensitive_sources: { patterns: string[] };
  data_exfil_threshold_bytes: number;
}

/** An egress event that matched an AI signature, plus derived findings. */
export interface AiDetection {
  event: EgressEvent;
  signature: Signature;
  /** "approved" | "shadow" | "blocked" per policy. */
  status: "approved" | "shadow" | "blocked";
  sensitiveSource: boolean;
  flags: string[]; // human-readable risk flags
  riskScore: number; // 0-100
}

/** Aggregated view of one source (workload/identity) talking to AI. */
export interface SourceProfile {
  key: string; // best identity: user || host || ip
  srcIp: string;
  srcUser: string;
  srcHost: string;
  providers: string[];
  categories: string[];
  events: number;
  bytesOut: number;
  shadow: number;
  blocked: number;
  sensitive: boolean;
  maxRisk: number;
}

/** Aggregated view of one AI provider seen in the environment. */
export interface ProviderProfile {
  provider: string;
  category: AiCategory;
  status: "approved" | "shadow" | "blocked" | "mixed";
  events: number;
  sources: number;
  bytesOut: number;
  maxRisk: number;
}

export interface ScanReport {
  generatedAt: string;
  inputs: string[];
  totals: {
    eventsScanned: number;
    aiDetections: number;
    aiProviders: number;
    sourcesUsingAi: number;
    shadowDetections: number;
    blockedDetections: number;
    sensitiveSourceDetections: number;
    estimatedBytesToAi: number;
  };
  providers: ProviderProfile[];
  sources: SourceProfile[];
  topFindings: AiDetection[];
  riskScore: number; // overall environment AI-risk 0-100
}
