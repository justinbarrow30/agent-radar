// Generates realistic synthetic egress logs so AgentRadar runs out-of-the-box
// and produces a compelling demo report. Writes three formats into /samples.

import { fromRoot, writeFileEnsured } from "./utils.js";

interface Row {
  ts: string;
  ip: string;
  user: string;
  host: string;
  dest: string;
  destIp: string;
  out: number;
  in: number;
}

const NON_AI = [
  "github.com",
  "registry.npmjs.org",
  "slack.com",
  "api.datadoghq.com",
  "s3.amazonaws.com",
  "login.microsoftonline.com",
  "api.stripe.com",
  "cdn.jsdelivr.net",
];

const AI_HOSTS: Array<[string, number]> = [
  ["api.openai.com", 1], // approved
  ["api.anthropic.com", 1], // approved
  ["generativelanguage.googleapis.com", 1], // shadow
  ["api.deepseek.com", 1], // blocked
  ["openrouter.ai", 1], // shadow gateway
  ["api.mistral.ai", 1], // shadow
  ["mcp.internal-tools.acme.com", 1], // mcp
  ["cloud.langfuse.com", 1], // agent observability
  ["api.perplexity.ai", 1], // shadow
  ["chatgpt.com", 1], // consumer ui
];

const WORKLOADS = [
  { ip: "10.0.5.21", user: "svc-ai-platform", host: "prod-agent-runner-1" }, // sanctioned + sensitive
  { ip: "10.0.5.22", user: "svc-support-bot", host: "prod-support-bot" }, // sanctioned + sensitive
  { ip: "10.0.1.34", user: "jdoe", host: "eng-laptop-jdoe" },
  { ip: "10.0.1.55", user: "akhan", host: "eng-laptop-akhan" },
  { ip: "10.0.5.90", user: "", host: "ci-runner-07" }, // sensitive
  { ip: "10.0.9.12", user: "finance-bot", host: "finance-reconciler" }, // sensitive
  { ip: "10.0.1.77", user: "mlee", host: "data-science-vm" },
];

function rndTs(): string {
  const base = Date.parse("2026-06-26T08:00:00Z");
  return new Date(base + Math.floor(Math.random() * 8 * 3600 * 1000)).toISOString();
}
function pick<T>(a: T[]): T {
  return a[Math.floor(Math.random() * a.length)];
}

function generate(): Row[] {
  const rows: Row[] = [];
  // Background non-AI noise.
  for (let i = 0; i < 220; i++) {
    const w = pick(WORKLOADS);
    rows.push({
      ts: rndTs(),
      ip: w.ip,
      user: w.user,
      host: w.host,
      dest: pick(NON_AI),
      destIp: `93.184.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      out: Math.floor(Math.random() * 50000),
      in: Math.floor(Math.random() * 200000),
    });
  }
  // AI traffic.
  for (let i = 0; i < 140; i++) {
    const w = pick(WORKLOADS);
    const [dest] = pick(AI_HOSTS);
    // Occasionally a big upload (data egress) to a model API.
    const big = Math.random() < 0.12;
    rows.push({
      ts: rndTs(),
      ip: w.ip,
      user: w.user,
      host: w.host,
      dest,
      destIp: `104.18.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      out: big ? 6_000_000 + Math.floor(Math.random() * 9_000_000) : 2000 + Math.floor(Math.random() * 40000),
      in: 1000 + Math.floor(Math.random() * 60000),
    });
  }
  // Make sure each AI host appears at least once.
  for (const [dest] of AI_HOSTS) {
    const w = pick(WORKLOADS);
    rows.push({ ts: rndTs(), ip: w.ip, user: w.user, host: w.host, dest, destIp: "104.18.1.1", out: 12000, in: 8000 });
  }
  return rows.sort((a, b) => a.ts.localeCompare(b.ts));
}

export function writeSamples(): string[] {
  const rows = generate();

  // 1) Normalized CSV (proxy/SIEM export shape).
  const csv = [
    "timestamp,src_ip,src_user,src_host,dest_host,dest_ip,bytes_out,bytes_in",
    ...rows.map((r) => `${r.ts},${r.ip},${r.user},${r.host},${r.dest},${r.destIp},${r.out},${r.in}`),
  ].join("\n");

  // 2) Squid access.log (time elapsed client action size method URL user).
  const squid = rows
    .map((r) => {
      const epoch = (Date.parse(r.ts) / 1000).toFixed(3);
      return `${epoch}   123 ${r.ip} TCP_MISS/200 ${r.in} CONNECT ${r.dest}:443 ${r.user || "-"} HIER_DIRECT/${r.destIp} -`;
    })
    .join("\n");

  // 3) dnsmasq query log (subset).
  const dns = rows
    .filter((_, i) => i % 2 === 0)
    .map((r) => `Jun 26 ${r.ts.slice(11, 19)} dnsmasq[2201]: query[A] ${r.dest} from ${r.ip}`)
    .join("\n");

  const files = [
    fromRoot("samples", "proxy-export.csv"),
    fromRoot("samples", "squid-access.log"),
    fromRoot("samples", "dnsmasq.log"),
  ];
  writeFileEnsured(files[0], csv);
  writeFileEnsured(files[1], squid);
  writeFileEnsured(files[2], dns);
  return files;
}
