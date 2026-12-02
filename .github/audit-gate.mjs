#!/usr/bin/env node
/**
 * The release gate for the tree a consumer installs: fails on any high or
 * critical advisory in the production tree of the current directory, except
 * the advisories listed in ALLOWED, each for one package and until one date.
 *
 * An entry is here only when no release of the dependency that pins the
 * affected package exists yet, the reason is written beside it and in the
 * README's dependency section, and the date makes the entry lapse by itself:
 * after it, this script fails again and the entry has to be removed or
 * argued for anew. An empty list is the normal state.
 *
 * Run from the directory to audit: node /path/to/.github/audit-gate.mjs
 */
import { spawnSync } from 'node:child_process';

const ALLOWED = [
  {
    id: 'GHSA-37g9-w4hg-h9qr',
    pkg: 'ws',
    until: '2026-12-15',
    why: 'viem pins ws 8.21.0 exactly and has no release with the fixed ws yet (2.58.8 is the latest). ' +
      'This package depends on ws ^8.23.1 itself, so every other path resolves to a fixed ws. Nothing loads ' +
      'the copy under viem: viem reaches ws only through isows, which resolves to the fixed copy, and this ' +
      'server never opens a viem WebSocket transport.',
  },
];

const today = (process.env.AUDIT_GATE_TODAY || new Date().toISOString().slice(0, 10));
const run = spawnSync('npm audit --omit=dev --json', { encoding: 'utf8', shell: true, maxBuffer: 64 * 1024 * 1024 }); // a fixed string; npm is a .cmd on Windows
let report;
try { report = JSON.parse(run.stdout); } catch { console.error('audit-gate: npm audit did not answer with JSON; failing closed.\n' + String(run.stderr || '').slice(0, 2000)); process.exit(2); }
if (report.error || report.auditReportVersion !== 2 || typeof report.vulnerabilities !== 'object' || !report.metadata?.vulnerabilities) {
  console.error('audit-gate: npm audit answered in a shape this script does not know; failing closed.\n' + JSON.stringify(report.error ?? Object.keys(report)).slice(0, 2000));
  process.exit(2);
}

const serious = (s) => s === 'high' || s === 'critical';
const advisories = new Map(); // "GHSA in package" -> advisory
for (const v of Object.values(report.vulnerabilities)) {
  for (const via of v.via || []) {
    if (typeof via === 'string' || !serious(via.severity)) continue;
    const id = String(via.url || '').split('/').pop() || '(no id)';
    advisories.set(`${id} in ${via.name}`, { id, pkg: via.name, title: via.title, severity: via.severity, range: via.range });
  }
}
const counted = report.metadata.vulnerabilities.high + report.metadata.vulnerabilities.critical;
if (counted > 0 && advisories.size === 0) {
  console.error(`audit-gate: npm counts ${counted} high or critical findings but names no advisory; failing closed.`);
  process.exit(2);
}

const refused = [];
const excused = [];
for (const [key, a] of advisories) {
  const entry = ALLOWED.find((e) => e.id === a.id && e.pkg === a.pkg);
  if (!entry) refused.push(`${key} (${a.severity}): ${a.title}`);
  else if (today > entry.until) refused.push(`${key} (${a.severity}): the exception for it lapsed on ${entry.until}`);
  else excused.push(`${key} (${a.severity}), excused until ${entry.until}: ${entry.why}`);
}
// A package npm marks high or critical takes that mark from an advisory in the report (its own, or one of a
// package it depends on), and every such advisory was judged above, so the marks need no second pass.

for (const line of excused) console.log('audit-gate: ' + line);
if (refused.length) {
  console.error('audit-gate: high or critical advisories in the installed tree:\n  ' + refused.join('\n  '));
  process.exit(1);
}
console.log(`audit-gate: no high or critical advisory outside the ${excused.length} dated exception(s) above.`);
