import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, "..");

export function fromRoot(...p: string[]): string {
  return path.resolve(PROJECT_ROOT, ...p);
}

export function readFile(p: string): string {
  return fs.readFileSync(p, "utf8");
}

export function writeFileEnsured(p: string, contents: string): void {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, contents, "utf8");
}

export function ensureDir(p: string): void {
  fs.mkdirSync(p, { recursive: true });
}

export function fsTimestamp(d = new Date()): string {
  return d.toISOString().replace(/\.\d+Z$/, "").replace(/:/g, "-");
}

/** Split a line into fields, respecting simple double-quoted segments. */
export function splitFields(line: string, delim = /\s+/): string[] {
  if (delim instanceof RegExp) return line.trim().split(delim);
  return line.split(delim);
}

/** Parse a CSV line handling quoted commas. */
export function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') inQ = !inQ;
    else if (ch === "," && !inQ) {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

export function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (c: string, s: string) => (useColor ? `\x1b[${c}m${s}\x1b[0m` : s);
export const c = {
  bold: (s: string) => paint("1", s),
  dim: (s: string) => paint("2", s),
  red: (s: string) => paint("31", s),
  green: (s: string) => paint("32", s),
  yellow: (s: string) => paint("33", s),
  cyan: (s: string) => paint("36", s),
};
