// Log ingestion. Reads one or more log files, auto-detects format, and yields
// normalized EgressEvent records. Real enterprises have many log formats; this
// MVP supports the most common egress sources plus a normalized CSV/JSONL.

import fs from "node:fs";
import path from "node:path";
import { parseCsvLine } from "../utils.js";
import type { EgressEvent } from "../types.js";

export type LogFormat = "auto" | "csv" | "jsonl" | "squid" | "dns";

export interface IngestResult {
  events: EgressEvent[];
  perFile: Record<string, { format: LogFormat; lines: number; parsed: number }>;
}

export function ingestPaths(paths: string[], format: LogFormat = "auto"): IngestResult {
  const files = expandFiles(paths);
  const events: EgressEvent[] = [];
  const perFile: IngestResult["perFile"] = {};

  for (const file of files) {
    const text = fs.readFileSync(file, "utf8");
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const fmt = format === "auto" ? detectFormat(file, lines) : format;
    let parsed = 0;
    for (const line of lines) {
      const ev = parseLine(line, fmt);
      if (ev) {
        events.push(ev);
        parsed++;
      }
    }
    perFile[file] = { format: fmt, lines: lines.length, parsed };
  }
  return { events, perFile };
}

function expandFiles(paths: string[]): string[] {
  const out: string[] = [];
  for (const p of paths) {
    const stat = fs.existsSync(p) ? fs.statSync(p) : null;
    if (!stat) continue;
    if (stat.isDirectory()) {
      for (const f of fs.readdirSync(p)) {
        const full = path.join(p, f);
        if (fs.statSync(full).isFile()) out.push(full);
      }
    } else out.push(p);
  }
  return out;
}

function detectFormat(file: string, lines: string[]): LogFormat {
  const ext = path.extname(file).toLowerCase();
  const sample = lines.find((l) => !l.startsWith("#")) ?? "";
  if (ext === ".jsonl" || sample.trim().startsWith("{")) return "jsonl";
  if (ext === ".csv" || /timestamp\s*,|src_ip\s*,/i.test(lines[0] ?? "")) return "csv";
  if (/\bquery\[A{1,4}\]\b/i.test(sample) || /\bdnsmasq\b/i.test(sample)) return "dns";
  // Squid: epoch, elapsed, client, code/status, bytes, method, URL ...
  if (/^\d{10}(\.\d+)?\s+\d+\s+\d+\.\d+\.\d+\.\d+/.test(sample)) return "squid";
  return "csv";
}

function parseLine(line: string, fmt: LogFormat): EgressEvent | null {
  if (line.startsWith("#")) return null;
  switch (fmt) {
    case "jsonl":
      return parseJsonl(line);
    case "squid":
      return parseSquid(line);
    case "dns":
      return parseDns(line);
    case "csv":
    default:
      return parseCsv(line);
  }
}

// Normalized CSV header:
// timestamp,src_ip,src_user,src_host,dest_host,dest_ip,bytes_out,bytes_in
function parseCsv(line: string): EgressEvent | null {
  if (/^timestamp\s*,/i.test(line)) return null; // header
  const f = parseCsvLine(line);
  if (f.length < 5) return null;
  return {
    timestamp: f[0] || "",
    srcIp: f[1] || "",
    srcUser: f[2] || "",
    srcHost: f[3] || "",
    destHost: (f[4] || "").toLowerCase(),
    destIp: f[5] || "",
    bytesOut: num(f[6]),
    bytesIn: num(f[7]),
    raw: line,
  };
}

function parseJsonl(line: string): EgressEvent | null {
  try {
    const o = JSON.parse(line);
    const destHost = (o.dest_host ?? o.destination ?? o.host ?? o.url ?? "").toString();
    return {
      timestamp: (o.timestamp ?? o.ts ?? o.time ?? "").toString(),
      srcIp: (o.src_ip ?? o.client_ip ?? o.source ?? "").toString(),
      srcUser: (o.src_user ?? o.user ?? o.identity ?? "").toString(),
      srcHost: (o.src_host ?? o.hostname ?? o.workload ?? "").toString(),
      destHost: hostOnly(destHost).toLowerCase(),
      destIp: (o.dest_ip ?? o.server_ip ?? "").toString(),
      bytesOut: num(o.bytes_out ?? o.sent ?? o.tx_bytes),
      bytesIn: num(o.bytes_in ?? o.received ?? o.rx_bytes),
      raw: line,
    };
  } catch {
    return null;
  }
}

// Squid access.log: time elapsed client action/code size method URL user ...
function parseSquid(line: string): EgressEvent | null {
  const f = line.trim().split(/\s+/);
  if (f.length < 7) return null;
  const client = f[2];
  const size = num(f[4]);
  const url = f[6] ?? "";
  const user = f[7] && f[7] !== "-" ? f[7] : "";
  return {
    timestamp: new Date(Number(f[0]) * 1000).toISOString(),
    srcIp: client,
    srcUser: user,
    srcHost: "",
    destHost: hostOnly(url).toLowerCase(),
    destIp: "",
    bytesOut: 0,
    bytesIn: size,
    raw: line,
  };
}

// dnsmasq-style: "<ts> dnsmasq[pid]: query[A] api.openai.com from 10.0.1.5"
function parseDns(line: string): EgressEvent | null {
  const m = line.match(/query\[[A-Z]+\]\s+(\S+)\s+from\s+(\S+)/i);
  if (!m) return null;
  return {
    timestamp: "",
    srcIp: m[2],
    srcUser: "",
    srcHost: "",
    destHost: m[1].toLowerCase(),
    destIp: "",
    bytesOut: 0,
    bytesIn: 0,
    raw: line,
  };
}

function hostOnly(urlOrHost: string): string {
  let s = urlOrHost.replace(/^[a-z]+:\/\//i, "");
  s = s.split("/")[0];
  s = s.split(":")[0];
  return s;
}

function num(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}
