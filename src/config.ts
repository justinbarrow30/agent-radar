import { fromRoot, readFile } from "./utils.js";
import type { Policy, ProvidersDb } from "./types.js";

let _db: ProvidersDb | null = null;
let _policy: Policy | null = null;

export function loadProvidersDb(customPath?: string): ProvidersDb {
  if (_db && !customPath) return _db;
  const raw = readFile(customPath ?? fromRoot("data", "ai-providers.json"));
  const db = JSON.parse(raw) as ProvidersDb;
  if (!customPath) _db = db;
  return db;
}

export function loadPolicy(customPath?: string): Policy {
  if (_policy && !customPath) return _policy;
  const raw = readFile(customPath ?? fromRoot("data", "policy.json"));
  const p = JSON.parse(raw) as Policy;
  if (!customPath) _policy = p;
  return p;
}
