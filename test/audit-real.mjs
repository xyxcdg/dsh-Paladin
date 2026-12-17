/**
 * 只读诊断：对真实 DSH_HOME 跑一次审查并打印清单（只写插件自己的审计报告到 DSH_HOME/dsh-paladin/reports）。
 * 运行：ELECTRON_RUN_AS_NODE=1 "<DeepSeek Harness.exe>" test/audit-real.mjs [profile|all] [deep]
 */
import { createService } from '../lib/service.js';

const profile = process.argv[2] || 'active';
const deep = process.argv[3] === 'deep';
const svc = createService({ config: { intervalMinutes: 0, autoConfirmLow: false, deep: false }, logger: { info() {}, warn() {}, error() {} } });
const rep = await svc.audit({ profile, scope: 'all', deep });
console.log(JSON.stringify({ auditId: rep.auditId, host: rep.host, durationMs: rep.durationMs, options: rep.options, summary: rep.summary, stats: rep.stats, libWarnings: svc.env.libWarnings }, null, 2));
const bySev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
for (const f of rep.findings) {
  bySev[f.severity] = (bySev[f.severity] || 0) + 1;
  if (f.severity === 'info' && bySev.info > 25) continue;
  console.log(`[${f.severity}] ${f.rule} | ${f.profile || '-'} | ${f.target}`);
  console.log(`    ${f.title}`);
  if (f.detail) console.log(`    ${String(f.detail).replace(/\s+/g, ' ').slice(0, 260)}`);
  if (f.repair) console.log(`    repair: ${f.repair.rule} (${f.repair.risk}) ${f.repair.description || ''}`);
}
console.log('report:', svc.getPaths().reportsDir + '\\' + rep.auditId + '.json');
