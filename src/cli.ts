// AgentRadar CLI.
//
//   npm run gen-samples                      # write synthetic logs into /samples
//   npm run radar -- scan <paths...> [opts]  # scan logs, write a report
//
// Options:
//   --format auto|csv|jsonl|squid|dns   (default: auto)
//   --providers <file>                  override data/ai-providers.json
//   --policy <file>                     override data/policy.json
//   --out <dir>                         output dir (default: outputs/<ts>)

import path from "node:path";
import { fromRoot, writeFileEnsured, ensureDir, fsTimestamp, fmtBytes, c } from "./utils.js";
import { ingestPaths, type LogFormat } from "./ingest/index.js";
import { detectAll } from "./detect/index.js";
import { analyze } from "./analyze/index.js";
import { toMarkdown, toJson } from "./report/index.js";
import { loadPolicy, loadProvidersDb } from "./config.js";
import { writeSamples } from "./gen-samples.js";

interface Args {
  cmd: string;
  paths: string[];
  format: LogFormat;
  providers?: string;
  policy?: string;
  out?: string;
  help: boolean;
}

function parseArgs(argv: string[]): Args {
  const a: Args = { cmd: argv[0] ?? "help", paths: [], format: "auto", help: false };
  for (let i = 1; i < argv.length; i++) {
    const t = argv[i];
    if (t === "--format") a.format = argv[++i] as LogFormat;
    else if (t === "--providers") a.providers = argv[++i];
    else if (t === "--policy") a.policy = argv[++i];
    else if (t === "--out") a.out = argv[++i];
    else if (t === "--help" || t === "-h") a.help = true;
    else if (!t.startsWith("--")) a.paths.push(t);
  }
  return a;
}

function help(): void {
  console.log(`
${c.bold("AgentRadar")} — log-first AI activity discovery

Commands:
  gen-samples                      Write synthetic egress logs into ./samples
  scan <paths...>                  Scan log files/dirs and produce a report

Scan options:
  --format auto|csv|jsonl|squid|dns   Input format (default: auto-detect)
  --providers <file>                  Override the AI signature DB
  --policy <file>                     Override the governance policy
  --out <dir>                         Output directory (default: outputs/<timestamp>)

Examples:
  npm run gen-samples
  npm run radar -- scan samples/
  npm run radar -- scan samples/proxy-export.csv --format csv
`);
}

function cmdGenSamples(): void {
  const files = writeSamples();
  console.log(c.green("Wrote synthetic sample logs:"));
  for (const f of files) console.log("  " + path.relative(fromRoot(), f));
  console.log(`\nNow run:  ${c.cyan("npm run radar -- scan samples/")}`);
}

function cmdScan(a: Args): void {
  if (a.paths.length === 0) {
    console.error(c.red("scan: provide at least one log file or directory."));
    help();
    process.exitCode = 1;
    return;
  }
  const db = loadProvidersDb(a.providers);
  const policy = loadPolicy(a.policy);

  console.log(c.bold(`\nAgentRadar — scanning ${a.paths.join(", ")}`));
  const { events, perFile } = ingestPaths(a.paths, a.format);
  for (const [file, info] of Object.entries(perFile)) {
    console.log(c.dim(`  ${path.relative(fromRoot(), file)} [${info.format}] ${info.parsed}/${info.lines} events`));
  }

  const detections = detectAll(events, db, policy);
  const report = analyze(detections, events.length, a.paths);

  const outDir = a.out ?? fromRoot("outputs", `${fsTimestamp()}-scan`);
  ensureDir(outDir);
  const mdPath = path.join(outDir, "ai-activity-report.md");
  const jsonPath = path.join(outDir, "report.json");
  writeFileEnsured(mdPath, toMarkdown(report));
  writeFileEnsured(jsonPath, toJson(report));

  // Console summary.
  const t = report.totals;
  console.log(c.bold(c.cyan("\n=== AI Activity Summary ===")));
  console.log(`Events scanned:     ${t.eventsScanned.toLocaleString()}`);
  console.log(`AI detections:      ${c.bold(String(t.aiDetections))}  across ${t.aiProviders} providers`);
  console.log(`Workloads using AI: ${t.sourcesUsingAi}`);
  console.log(`Shadow AI:          ${t.shadowDetections === 0 ? c.green("0") : c.yellow(String(t.shadowDetections))}`);
  console.log(`Policy-blocked:     ${t.blockedDetections === 0 ? c.green("0") : c.red(String(t.blockedDetections))}`);
  console.log(`Sensitive-source AI:${" "}${t.sensitiveSourceDetections === 0 ? c.green("0") : c.yellow(String(t.sensitiveSourceDetections))}`);
  console.log(`Data sent to AI:    ${fmtBytes(t.estimatedBytesToAi)}`);
  const band = report.riskScore >= 70 ? c.red : report.riskScore >= 40 ? c.yellow : c.green;
  console.log(`Environment risk:   ${band(`${report.riskScore}/100`)}`);
  console.log(c.bold("\nReport written:"));
  console.log("  " + c.cyan(path.relative(fromRoot(), mdPath)));
  console.log("  " + path.relative(fromRoot(), jsonPath));
}

function main(): void {
  const a = parseArgs(process.argv.slice(2));
  if (a.help || a.cmd === "help") return help();
  if (a.cmd === "gen-samples") return cmdGenSamples();
  if (a.cmd === "scan") return cmdScan(a);
  console.error(c.red(`Unknown command: ${a.cmd}`));
  help();
  process.exitCode = 1;
}

main();
