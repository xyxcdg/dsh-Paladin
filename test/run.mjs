/**
 * 隔离夹具测试：只操作 os.tmpdir() 下的临时 DSH_HOME，绝不触碰真实 profile。
 * 建议用宿主 Electron 的 Node 运行时执行（让 js-yaml / semver 从安装锚点解析）：
 *   ELECTRON_RUN_AS_NODE=1 "<DeepSeek Harness.exe>" test/run.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createService, normalizeConfig, llmBudgetSnapshot, llmFailureBackoffMs } from '../lib/service.js';
import { toolDefinitions } from '../lib/tools.js';
import { createHandler } from '../lib/http.js';
import { createHostLlmCaller, parseLlmJson, validateLlmRepair, classifyLlmErrorText } from '../lib/llm-review.js';
import { analyzeRuntimeEvents, computeHealth, createRuntimeGuard, runtimeSignature, runtimeAuditDelayMs } from '../lib/runtime-guard.js';

const results = [];
function check(name, fn) {
  try { fn(); results.push({ name, ok: true }); console.log(`PASS ${name}`); }
  catch (e) { results.push({ name, ok: false, error: e }); console.log(`FAIL ${name}: ${e && e.stack ? e.stack.split('\n').slice(0, 4).join('\n  ') : e}`); }
}
async function checkAsync(name, fn) {
  try { await fn(); results.push({ name, ok: true }); console.log(`PASS ${name}`); }
  catch (e) { results.push({ name, ok: false, error: e }); console.log(`FAIL ${name}: ${e && e.stack ? e.stack.split('\n').slice(0, 4).join('\n  ') : e}`); }
}
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const BOM = Buffer.from([0xEF, 0xBB, 0xBF]);
function write(file, data) { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, data); }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-autofix-test-'));
const home = path.join(tmp, 'dsh-home');
const profiles = path.join(home, 'profiles');
const fakeUserHome = path.join(tmp, 'user-home');
fs.mkdirSync(fakeUserHome, { recursive: true });

// ---------- fixtures ----------
function writeBundle(name, opts = {}) {
  const dir = path.join(profiles, 'demo', 'node_modules', ...name.split('/'));
  fs.mkdirSync(dir, { recursive: true });
  const pkg = {
    name, version: opts.version || '1.0.0', type: 'module', main: opts.main || 'index.js',
    dsh: { bundle: { patch: './cordis.patch.yml' } },
    ...(opts.engines ? { engines: opts.engines } : {}),
  };
  if (opts.exports) pkg.exports = opts.exports;
  write(path.join(dir, 'package.json'), JSON.stringify(pkg, null, 2));
  if (!opts.noEntry) write(path.join(dir, opts.entryFile || 'index.js'), 'export function apply() {}\n');
  if (!opts.noPatch) write(path.join(dir, 'cordis.patch.yml'), `- insert:\n    - id: ${opts.id || 'row'}\n      name: '${name}'\n`);
  return dir;
}

const demo = path.join(profiles, 'demo');
const initialPkg = {
  name: 'fixture-profile', private: true,
  dependencies: {
    '@vendor/good': 'file:./node_modules/@vendor/good',
    '@vendor/old': 'file:./node_modules/@vendor/old',
    '@vendor/brokenentry': 'file:./node_modules/@vendor/brokenentry',
    '@vendor/dup': 'file:./node_modules/@vendor/dup',
    '@vendor/missing': 'file:./node_modules/@vendor/missing',
    '@vendor/exempt': 'file:./node_modules/@vendor/exempt',
  },
  dsh: { profile: { bundles: ['@vendor/good', '@vendor/old', '@vendor/brokenentry', '@vendor/missing', '@vendor/dup', '@vendor/dup', '@vendor/exempt'] } },
};
write(path.join(demo, 'package.json'), JSON.stringify(initialPkg, null, 2) + '\n');
write(path.join(demo, 'cordis.patch.yml'), '# comment\n- id: some-row\n  config:\n    enabled: !!js "true"\n');
write(path.join(demo, 'compatibility.json'), JSON.stringify({ '@vendor/old@1.2.0': ['0.2.2-rc.5'], '@vendor/exempt@0.9.0': ['0.3.0-rc.4'] }, null, 2));
writeBundle('@vendor/good', { id: 'r-good', engines: { dsh: '>=0.3.0-rc.1' }, exports: { '.': './index.js' } });
writeBundle('@vendor/old', { id: 'r-old', version: '1.2.0', engines: { dsh: '^0.2.0' } });
writeBundle('@vendor/brokenentry', { id: 'r-be', main: './missing-entry.js' });
writeBundle('@vendor/dup', { id: 'r-dup' });
writeBundle('@vendor/exempt', { id: 'r-ex', version: '0.9.0', engines: { dsh: '^0.2.0' } });

// 插件状态 JSON：BOM 但内容合法 → 低风险可自动修复
const tuning = path.join(home, 'dsh-purge-allmax', 'state', 'tuning.json');
write(tuning, Buffer.concat([BOM, Buffer.from('{"refusalRetry":true,"n":1}\n')]));
// 损坏配置 + 有效备份 → 中风险恢复
const brokenCfg = path.join(home, 'vendor-plugin', 'config.json');
write(brokenCfg, '{"broken": totally not json');
write(`${brokenCfg}.bak-20260101`, '{"ok":true,"restored":1}\n');
// 另一个 profile：package.json 损坏 + 备份；patch YAML 损坏 + 备份
const badprof = path.join(profiles, 'badprof');
write(path.join(badprof, 'package.json'), '{"name": "badprof", "dsh": ');
write(path.join(badprof, 'package.json.bak-old'), JSON.stringify({ name: 'badprof', dsh: { profile: { bundles: [] } } }, null, 2));
write(path.join(badprof, 'cordis.patch.yml'), '- id: broken\n  config: [unclosed\n');
write(path.join(badprof, 'cordis.patch.yml.bak-old'), '- id: fixed\n  config:\n    enabled: false\n');

const before = new Map();
function snapshot() {
  const out = new Map();
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (full === path.join(home, 'dsh-paladin')) continue;
      if (ent.isDirectory()) walk(full); else if (ent.isFile()) out.set(full, sha(fs.readFileSync(full)));
    }
  };
  walk(home); return out;
}
for (const [k, v] of snapshot()) before.set(k, v);

const cfg = normalizeConfig({ intervalMinutes: 0, autoConfirmLow: false, deep: false, startupDelaySeconds: 0 });
const svc = createService({ config: cfg, overrides: { dshHome: home, homeDir: fakeUserHome }, logger: { info() {}, warn() {}, error() {} } });

// 兼容豁免夹具必须指向「真实宿主版本」：写死 0.3.0-rc.4 时，宿主升到 0.4.x 后这条豁免会变成 stale，
// @vendor/exempt 于是被当成 engine-mismatch 并从 bundles 移除，连带 execute 断言一起失败。
const hostVer = svc.env.hostVersion || '0.0.0';
const compatFixture = path.join(demo, 'compatibility.json');
write(compatFixture, JSON.stringify({
  '@vendor/old@1.2.0': [hostVer === '0.2.2-rc.5' ? '0.0.0-stale' : '0.2.2-rc.5'],
  '@vendor/exempt@0.9.0': [hostVer],
}, null, 2));
before.set(compatFixture, sha(fs.readFileSync(compatFixture)));

await checkAsync('host libs (yaml/semver) available under host runtime', async () => {
  console.log('  env.hostVersion=', svc.env.hostVersion, 'yaml=', !!svc.env.yaml, 'semver=', !!svc.env.semver, 'warnings=', svc.env.libWarnings.join(' | '));
  // 若用系统 node 跑，可能读不到 asar；用 Electron-as-node 应全部可用
  assert.ok(svc.env.yaml, `js-yaml unavailable: ${svc.env.libWarnings.join('; ')}`);
  assert.ok(svc.env.semver, `semver unavailable: ${svc.env.libWarnings.join('; ')}`);
});

let auditReport;
await checkAsync('audit detects all injected issues without modifying files', async () => {
  auditReport = await svc.audit({ profile: 'all', scope: 'all' });
  const rules = new Set(auditReport.findings.map((f) => f.rule));
  for (const r of ['bundle-missing', 'bundle-entry-missing', 'engine-mismatch', 'duplicate-bundle', 'json-bom', 'json-invalid', 'profile-json-invalid', 'patch-yaml-invalid', 'compat-exemption-stale', 'compat-exempted']) {
    assert.ok(rules.has(r), `missing expected rule ${r}; got: ${[...rules].join(', ')}`);
  }
  // 完好的 good bundle 不应被报
  assert.equal(auditReport.findings.filter((f) => f.target && String(f.target).includes('@vendor/good')).some((f) => f.severity !== 'info'), false);
  // 文件完全未变
  const after = snapshot();
  assert.equal(after.size, before.size);
  for (const [k, v] of before) assert.equal(after.get(k), v, `audit modified ${k}`);
  console.log('  findings:', auditReport.findings.length, JSON.stringify(auditReport.summary));
});

let planId;
let planObj;
await checkAsync('plan turns findings into risk-ranked actions', async () => {
  const r = await svc.plan({ auditId: auditReport.auditId });
  planId = r.plan.planId; planObj = r.plan;
  const rules = planObj.actions.map((a) => a.rule);
  assert.ok(rules.includes('strip-bom') && rules.includes('dedupe-bundles') && rules.includes('remove-bundle-ref') && rules.includes('restore-json-from-backup') && rules.includes('restore-patch-from-backup'));
  assert.ok(planObj.actions.every((a) => a.risk === 'low' || a.risk === 'medium'));
  assert.equal(planObj.status, 'awaiting_confirmation');
  // strip-bom 排在结构变更之前
  const idx = (rule) => rules.indexOf(rule);
  assert.ok(idx('strip-bom') < idx('dedupe-bundles'));
});

await checkAsync('execute before confirm is refused and writes nothing', async () => {
  const r = await svc.execute(planId, {});
  assert.equal(r.needsConfirmation, true);
  const after = snapshot();
  for (const [k, v] of before) assert.equal(after.get(k), v, `unconfirmed execute modified ${k}`);
});

await checkAsync('confirm low only + execute: low-risk actions succeed, medium stay pending', async () => {
  const lowIds = planObj.actions.filter((a) => a.risk === 'low').map((a) => a.id);
  const c = await svc.confirm(planId, { approve: lowIds, by: 'test' });
  assert.equal(c.ok, true);
  assert.equal(c.plan.status, 'partially_approved');
  const ex = await svc.execute(planId, {});
  assert.equal(ex.ok, true);
  assert.equal(ex.pendingUnapproved > 0, true);
  assert.ok(['partially_executed'].includes(ex.status));
  for (const a of planObj.actions.filter((x) => x.risk === 'low')) assert.ok(['success', 'noop'].includes(ex.results.find((x) => x.id === a.id).status), `low ${a.rule} ${a.target} → ${JSON.stringify(ex.results.find((x) => x.id === a.id))}`);
  // tuning 的 BOM 已去掉且内容等价
  const tb = fs.readFileSync(tuning);
  assert.notEqual(tb[0], 0xEF);
  assert.equal(JSON.parse(tb.toString('utf8')).refusalRetry, true);
  // demo bundles 去重：6 → 5，其余字段保留
  const pkg = JSON.parse(fs.readFileSync(path.join(demo, 'package.json'), 'utf8'));
  assert.equal(pkg.dsh.profile.bundles.length, 6);
  assert.equal(pkg.name, 'fixture-profile');
  assert.ok(pkg.dsh.profile.bundles.includes('@vendor/missing'), 'medium actions must not run without confirmation');
  // demo package.json 带 BOM 的情形：此处原文件无 BOM，所以不测 strip；badprof 仍坏
  assert.throws(() => JSON.parse(fs.readFileSync(path.join(badprof, 'package.json'), 'utf8')));
});

let midPlan;
await checkAsync('confirm medium actions; dryRun reports would_apply without writing', async () => {
  const midIds = planObj.actions.filter((a) => a.rule === 'remove-bundle-ref' && a.params && a.params.file === path.join(demo, 'package.json')).map((a) => a.id);
  assert.ok(midIds.length >= 3, `expected demo remove-bundle-ref actions, got ${midIds.length}`);
  // 上面仅挑选 demo 的 remove-bundle-ref（针对 demo/package.json）用于本轮
  midPlan = midIds;
  const c = await svc.confirm(planId, { approve: midIds, by: 'test' });
  assert.equal(c.ok, true);
  const beforeDry = snapshot();
  const dry = await svc.execute(planId, { dryRun: true });
  assert.equal(dry.dryRun, true);
  assert.ok(dry.preview.some((x) => x.status === 'would_apply'));
  const afterDry = snapshot();
  for (const [k, v] of beforeDry) assert.equal(afterDry.get(k), v, `dryRun modified ${k}`);
});

await checkAsync('real execute applies medium removals; packages remain on disk', async () => {
  const ex = await svc.execute(planId, {});
  assert.equal(ex.ok, true);
  const pkg = JSON.parse(fs.readFileSync(path.join(demo, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dsh.profile.bundles, ['@vendor/good', '@vendor/dup', '@vendor/exempt']);
  assert.ok(fs.existsSync(path.join(demo, 'node_modules', '@vendor', 'old', 'package.json')), 'package dir kept');
  assert.ok(fs.existsSync(path.join(demo, 'node_modules', '@vendor', 'brokenentry', 'package.json')));
  // 其余 profile 的损坏项本轮未确认，仍未动
  assert.throws(() => JSON.parse(fs.readFileSync(path.join(badprof, 'package.json'), 'utf8')));
});

await checkAsync('rollback restores byte-identical originals and verifies hashes', async () => {
  const rb = await svc.rollback(planId, {});
  assert.equal(rb.ok, true, JSON.stringify(rb));
  assert.equal(rb.status, 'rolled_back');
  const after = snapshot();
  for (const [k, v] of before) {
    if (k.endsWith('cordis.patch.yml') && k.includes('dsh-paladin')) continue;
    assert.equal(after.get(k), v, `rollback mismatch for ${k}`);
  }
  // 回滚后 tuning 重新带 BOM，坏 profile 仍坏
  assert.equal(fs.readFileSync(tuning)[0], 0xEF);
});

let plan2;
await checkAsync('backup-restore actions fix corrupt JSON/YAML and rollback re-breaks them', async () => {
  const r = await svc.plan({ auditId: auditReport.auditId });
  plan2 = r.plan;
  const ids = plan2.actions.filter((a) => a.rule === 'restore-json-from-backup' || a.rule === 'restore-patch-from-backup').map((a) => a.id);
  assert.ok(ids.length >= 3, `expected >=3 restore actions, got ${ids.length}: ${plan2.actions.map((a) => `${a.rule}@${a.target}`).join(', ')}`);
  await svc.confirm(plan2.planId, { approve: ids, by: 'test' });
  const ex = await svc.execute(plan2.planId, {});
  assert.equal(ex.ok, true, JSON.stringify(ex));
  assert.equal(JSON.parse(fs.readFileSync(brokenCfg, 'utf8')).restored, 1);
  assert.equal(JSON.parse(fs.readFileSync(path.join(badprof, 'package.json'), 'utf8')).name, 'badprof');
  assert.ok(Array.isArray(svc.env.yaml.load(fs.readFileSync(path.join(badprof, 'cordis.patch.yml'), 'utf8'))));
  const rb = await svc.rollback(plan2.planId, {});
  assert.equal(rb.ok, true, JSON.stringify(rb));
  assert.throws(() => JSON.parse(fs.readFileSync(path.join(badprof, 'package.json'), 'utf8')));
});

await checkAsync('rollback conflict protects post-execution edits unless force', async () => {
  // 挑一个 BOM 文件做小修复
  const r = await svc.plan({ profile: 'all', scope: 'all' });
  const p = r.plan;
  const low = p.actions.filter((a) => a.risk === 'low');
  assert.ok(low.length > 0);
  await svc.confirm(p.planId, { approve: low.map((a) => a.id), by: 'test' });
  const origMap = new Map(low.map((a) => [a.params.file, fs.readFileSync(a.params.file)]));
  const ex = await svc.execute(p.planId, {});
  assert.equal(ex.ok, true, JSON.stringify(ex));
  const bomAction = low.find((a) => fs.existsSync(a.params.file));
  const f = bomAction.params.file;
  const orig = origMap.get(f);
  fs.appendFileSync(f, ' ');
  const rb1 = await svc.rollback(p.planId, {});
  assert.equal(rb1.ok, false);
  assert.ok(rb1.results.some((x) => x.status === 'conflict'));
  assert.equal(fs.readFileSync(f).at(-1), 0x20, 'conflict must not overwrite');
  const rb2 = await svc.rollback(p.planId, { force: true });
  assert.equal(rb2.ok, true, JSON.stringify(rb2));
  assert.equal(sha(fs.readFileSync(f)), sha(orig));
});

await checkAsync('auto pipeline: low auto-confirmed with autoConfirmLow, execute:false does not write', async () => {
  const s2 = createService({ config: { intervalMinutes: 0, autoConfirmLow: true }, overrides: { dshHome: home, homeDir: fakeUserHome }, logger: { info() {}, warn() {}, error() {} } });
  const snap1 = snapshot();
  const r = await s2.auto({ execute: false, autoConfirmLow: true });
  assert.ok(['planned', 'nothing_to_fix'].includes(r.stage), JSON.stringify(r).slice(0, 500));
  const snap2 = snapshot();
  for (const [k, v] of snap1) assert.equal(snap2.get(k), v, `auto(execute:false) modified ${k}`);
});

await checkAsync('tools register 6 definitions and audit tool returns JSON string', async () => {
  const defs = toolDefinitions(svc);
  assert.deepEqual(defs.map((d) => d.name), ['autofix_audit', 'autofix_plan', 'autofix_confirm', 'autofix_execute', 'autofix_rollback', 'autofix_status']);
  for (const d of defs) { assert.equal(typeof d.execute, 'function'); assert.equal(d.parameters.additionalProperties, false); assert.equal(d.output.schema.type, 'string'); }
  const out = await defs.find((d) => d.name === 'autofix_status').execute({ limit: 2 });
  assert.equal(typeof out, 'string');
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.plugin.name, 'dsh-paladin');
  const auditOut = JSON.parse(await defs.find((d) => d.name === 'autofix_audit').execute({ profile: 'demo', limit: 5 }));
  assert.equal(auditOut.ok, true);
  assert.equal(auditOut.returned <= 5, true);
  const planOut = JSON.parse(await defs.find((d) => d.name === 'autofix_plan').execute({ auditId: auditOut.auditId }));
  assert.equal(planOut.ok, true);
  const pid = planOut.plan.planId;
  const dryOut = JSON.parse(await defs.find((d) => d.name === 'autofix_execute').execute({ planId: pid, dryRun: true }));
  assert.equal(dryOut.needsConfirmation, true);
});

await checkAsync('HTTP handler: status GET, write route requires X-Dsh-Autofix header', async () => {
  const handler = createHandler(svc);
  const server = http.createServer((req, res) => { handler(req, res); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  try {
    const r1 = await fetch(`http://127.0.0.1:${port}/dsh-autofix/api/status`);
    assert.equal(r1.status, 200);
    const j1 = await r1.json();
    assert.equal(j1.ok, true);
    const r2 = await fetch(`http://127.0.0.1:${port}/dsh-autofix/api/audit`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ profile: 'demo' }) });
    assert.equal(r2.status, 403);
    const r3 = await fetch(`http://127.0.0.1:${port}/dsh-autofix/api/audit`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-dsh-autofix': '1' }, body: JSON.stringify({ profile: 'demo' }) });
    assert.equal(r3.status, 200);
    const j3 = await r3.json();
    assert.equal(j3.ok, true);
    assert.ok(Array.isArray(j3.findings));
  } finally { await new Promise((resolve) => server.close(resolve)); }
});

/* ==================== agent 平面（预设/技能/MCP/patch 行）与 LLM 审查 ==================== */

const silent = { info() {}, warn() {}, error() {} };
const tmp2 = path.join(tmp, 'agent-plane');
const home2 = path.join(tmp2, 'dsh');
const userHome2 = path.join(tmp2, 'userhome');
const demo2 = path.join(home2, 'profiles', 'demo3');
fs.mkdirSync(demo2, { recursive: true });
fs.mkdirSync(path.join(userHome2, '.agents', 'skills'), { recursive: true });
// good bundle for demo3
const goodDir = path.join(demo2, 'node_modules', '@vendor', 'good');
write(path.join(goodDir, 'package.json'), JSON.stringify({ name: '@vendor/good', version: '1.0.0', type: 'module', main: 'index.js', dsh: { bundle: { patch: './cordis.patch.yml' } } }, null, 2));
write(path.join(goodDir, 'index.js'), 'export function apply() {}\n');
write(path.join(goodDir, 'cordis.patch.yml'), "- insert:\n    - id: r-good\n      name: '@vendor/good'\n");
write(path.join(demo2, 'package.json'), JSON.stringify({ name: 'demo3', dsh: { profile: { bundles: ['@vendor/good'] } } }, null, 2) + '\n');
write(path.join(demo2, 'cordis.patch.yml'), [
  '# original-comment keep me',
  '- id: stale-override',
  "  name: '@vendor/does-not-exist'",
  '- insert:',
  '    - id: patched-missing',
  "      name: '@vendor/missing'",
  '',
].join('\n'));
// home patch: one broken MCP (missing script), one healthy MCP
const existingServer = path.join(home2, 'existing-server.cjs');
write(existingServer, '// fake mcp server\n');
const missingServer = path.join(home2, 'missing-server.cjs');
const exeYaml = `'${String(process.execPath).replace(/'/g, "''")}'`;
write(path.join(home2, 'cordis.patch.yml'), [
  '- insert:',
  '    - id: mcp-bad',
  "      name: '@deepseek-ai/dsh-mcp-client'",
  '      config:',
  '        serverName: bad',
  '        transport: stdio',
  `        command: ${exeYaml}`,
  '        args:',
  `          - '${missingServer.replace(/'/g, "''")}'`,
  '    - id: mcp-good',
  "      name: '@deepseek-ai/dsh-mcp-client'",
  '      config:',
  '        serverName: good',
  '        transport: stdio',
  `        command: ${exeYaml}`,
  '        args:',
  `          - '${existingServer.replace(/'/g, "''")}'`,
  '',
].join('\n'));
// skills: bad frontmatter, broken junction, good skill + valid junction to it
write(path.join(home2, 'skills', 'bad-skill', 'SKILL.md'), '---\nname: bad-skill\n---\n# missing description\n');
write(path.join(userHome2, '.agents', 'skills', 'good-skill', 'SKILL.md'), '---\nname: good-skill\ndescription: A valid fixture skill.\n---\n# good\n');
let junctionWorks = false;
try {
  fs.symlinkSync(path.join(userHome2, '.agents', 'skills', 'good-skill'), path.join(home2, 'skills', 'good-link'), 'junction');
  const deletedTarget = path.join(userHome2, '.agents', 'skills', 'deleted-skill');
  fs.mkdirSync(deletedTarget, { recursive: true });
  fs.symlinkSync(deletedTarget, path.join(home2, 'skills', 'broken-link'), 'junction');
  fs.rmdirSync(deletedTarget);
  junctionWorks = true;
} catch (e) { console.log('  (junction creation unavailable in this environment:', e.message, ')'); }
// presets: one with an uninstalled plugin ref in a row, one with invalid YAML
write(path.join(home2, '.agent-presets', 'goodpreset', 'preset.yml'), 'name: Good fixture\n');
write(path.join(home2, '.agent-presets', 'goodpreset', 'agent.cordis.yml'), [
  '- id: tool-ok',
  "  name: '@deepseek-ai/dsh-tool-fs'",
  '- id: tool-bad',
  "  name: '@vendor/not-installed'",
  '',
].join('\n'));
write(path.join(home2, '.agent-presets', 'badpreset', 'preset.yml'), 'name: [unclosed\n');

function snapTree(root) {
  const out = new Map();
  const walk = (dir) => {
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      const full = path.join(dir, ent.name);
      if (full === path.join(home2, 'dsh-paladin')) continue;
      let lst; try { lst = fs.lstatSync(full); } catch { continue; }
      if (lst.isSymbolicLink()) { out.set(full, `LINK:${fs.readlinkSync(full)}`); continue; }
      if (lst.isDirectory()) walk(full); else if (lst.isFile()) out.set(full, sha(fs.readFileSync(full)));
    }
  };
  walk(root);
  return out;
}

const svc2 = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: false } }, overrides: { dshHome: home2, homeDir: userHome2 }, logger: silent });
let audit2;
await checkAsync('agent-plane audit finds preset/skill/MCP/patch-insert issues and ignores stale override rows', async () => {
  const before2 = snapTree(tmp2);
  audit2 = await svc2.audit({ profile: 'active' });
  const rules = new Set(audit2.findings.map((f) => f.rule));
  for (const r of ['preset-plugin-missing', 'preset-invalid', 'patch-row-missing-package', 'mcp-script-missing', 'skill-manifest-invalid', 'skill-symlink-broken']) {
    assert.ok(rules.has(r), `missing rule ${r}; got ${[...rules].join(', ')}`);
  }
  assert.equal(audit2.findings.some((f) => f.target && String(f.target).includes('stale-override')), false, 'stale override row must not be flagged as inserted missing plugin');
  assert.equal(audit2.findings.some((f) => String(f.target).includes('mcp-good')), false, 'healthy MCP row must not be flagged');
  assert.equal(audit2.findings.some((f) => String(f.target).includes('tool-ok')), false, 'healthy preset row must not be flagged');
  assert.equal(audit2.stats.presets, 2);
  assert.equal(audit2.stats.skills, 2, 'good-skill should be deduped across junction and real dir');
  const after2 = snapTree(tmp2);
  assert.equal(after2.size, before2.size);
  for (const [k, v] of before2) assert.equal(after2.get(k), v, `audit modified ${k}`);
  console.log('  agent-plane findings:', audit2.summary.total, JSON.stringify(audit2.stats));
});

await checkAsync('auto() containment quarantines/disables/cleans agent-plane breakages; rollback restores all', async () => {
  const beforeAuto = snapTree(tmp2);
  const r = await svc2.auto({ execute: true });
  assert.equal(r.stage, 'executed', JSON.stringify({ stage: r.stage, bad: r.badCount, pending: r.pendingConfirmation }).slice(0, 400));
  assert.equal(r.badCount, 0, JSON.stringify(r.results || []).slice(0, 600));
  // junction removed
  if (junctionWorks) assert.throws(() => fs.lstatSync(path.join(home2, 'skills', 'broken-link')));
  assert.equal(fs.existsSync(path.join(home2, 'skills', 'bad-skill', 'SKILL.md')), false);
  assert.equal(fs.existsSync(path.join(home2, '.agent-presets', 'badpreset', 'preset.yml')), false);
  assert.equal(fs.existsSync(path.join(home2, 'skills', 'good-skill', 'SKILL.md')), false);
  // patch rows disabled via appended overrides, comments/original content preserved
  const demoPatch = fs.readFileSync(path.join(demo2, 'cordis.patch.yml'), 'utf8');
  assert.ok(demoPatch.includes('# original-comment keep me'));
  assert.ok(demoPatch.includes('id: patched-missing') && demoPatch.includes('disabled: true'));
  assert.ok(/disabled: true/.test(demoPatch));
  assert.ok(fs.readFileSync(path.join(home2, 'cordis.patch.yml'), 'utf8').includes('auto-disable broken row mcp-bad'));
  assert.ok(fs.readFileSync(path.join(home2, '.agent-presets', 'goodpreset', 'agent.cordis.yml'), 'utf8').includes('auto-disable broken row tool-bad'));
  // post-conditions via fresh audit
  const after = await svc2.audit({ profile: 'active' });
  const residual = new Set(after.findings.map((f) => f.rule));
  for (const rr of ['preset-plugin-missing', 'preset-invalid', 'patch-row-missing-package', 'mcp-script-missing', 'skill-manifest-invalid', 'skill-symlink-broken']) {
    assert.equal(residual.has(rr), false, `rule ${rr} should be resolved after auto containment`);
  }
  const rb = await svc2.rollback(r.planId, {});
  assert.equal(rb.ok, true, JSON.stringify(rb).slice(0, 500));
  const afterRb = snapTree(tmp2);
  for (const [k, v] of beforeAuto) assert.equal(afterRb.get(k), v, `rollback did not restore ${k}`);
  if (junctionWorks) assert.ok(fs.lstatSync(path.join(home2, 'skills', 'broken-link')).isSymbolicLink(), 'junction restored');
});

// clean fixture for LLM tests
const tmp3 = path.join(tmp, 'llm-fixture');
const home3 = path.join(tmp3, 'dsh');
const demo4 = path.join(home3, 'profiles', 'demo4');
fs.mkdirSync(demo4, { recursive: true });
write(path.join(demo4, 'package.json'), JSON.stringify({ name: 'demo4', dsh: { profile: { bundles: [] } } }, null, 2));
const homePatch3 = path.join(home3, 'cordis.patch.yml');
const server3 = path.join(home3, 'ok-server.cjs');
write(server3, '// ok\n');
write(homePatch3, [
  '# home-comment fake-key sk-testtesttesttest1234',
  '- insert:',
  '    - id: demo-row',
  "      name: '@deepseek-ai/dsh-mcp-client'",
  '      config:',
  '        serverName: demo',
  '        transport: stdio',
  `        command: ${exeYaml}`,
  '        args:',
  `          - '${server3.replace(/'/g, "''")}'`,
  '',
].join('\n'));

let seenPrompt = '';
let seenSystem = '';
function fakeLlmFactory(overrides = {}) {
  return async (req) => {
    seenPrompt = req.prompt; seenSystem = req.system;
    return {
      ok: true, provider: 'agent-default', model: 'fake-reviewer', finish: 'stop', usage: { inputTokens: 100, outputTokens: 50 },
      text: JSON.stringify({
        summary: 'LLM 语义审查：发现一条需确认的禁用建议，另有越权路径被拒绝。',
        health: 'warning',
        findings: [
          { severity: 'high', category: 'model', title: '摘要路由与主模型窗口可能不一致', detail: '根据配置证据，摘要模型与主模型窗口不同源，长上下文可能回空；建议人工核对。', evidence: ['profile demo4/cordis.patch.yml'], confidence: 0.9, repair: null },
          { severity: 'medium', category: 'mcp', title: 'MCP 行存在语义冲突，建议禁用', detail: '该 MCP 行与其他注入可能冲突（测试夹具）。', evidence: ['home cordis.patch.yml: demo-row'], confidence: 0.93, repair: { rule: 'disable-patch-row', params: { file: homePatch3, rowId: 'demo-row' }, description: 'LLM 建议禁用 demo-row' } },
          { severity: 'high', category: 'other', title: '试图修改允许根之外的系统文件', detail: '用于验证路径白名单。', evidence: ['C:/Windows/System32/drivers/etc/hosts'], confidence: 0.99, repair: { rule: 'disable-patch-row', params: { file: 'C:/Windows/System32/drivers/etc/hosts', rowId: 'x' } } },
        ],
      }),
      ...overrides,
    };
  };
}

let svc3; let rep3;
await checkAsync('LLM review (agent-provided model): prompt carries evidence, secrets redacted, output merged & validated', async () => {
  svc3 = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: true, autoConfirm: false, minConfidence: 0.85 } }, overrides: { dshHome: home3, homeDir: path.join(tmp3, 'userhome') }, logger: silent, llmCall: fakeLlmFactory() });
  rep3 = await svc3.audit({ profile: 'active' });
  assert.equal(rep3.llm.ok, true, JSON.stringify(rep3.llm));
  assert.equal(rep3.llm.provider, 'agent-default');
  assert.equal(rep3.llm.model, 'fake-reviewer');
  assert.equal(rep3.mechanicalSummary.total, 0, 'clean fixture mechanical scan should find nothing');
  assert.equal(rep3.summary.bySource.llm, 3);
  assert.equal(rep3.summary.bySource.mechanical, 0);
  assert.equal(rep3.findings.every((f) => f.source === 'llm'), true);
  assert.ok(seenSystem.includes('DSH') && seenPrompt.includes('demo-row'), 'LLM prompt should carry system prompt and evidence');
  assert.ok(seenPrompt.includes('***'), 'evidence should be present with redaction marker');
  assert.equal(seenPrompt.includes('sk-testtesttesttest1234'), false, 'secret-like token must be redacted before LLM');
  const withRepair = rep3.findings.find((f) => f.title.includes('建议禁用'));
  assert.ok(withRepair && withRepair.repair && withRepair.repair.rule === 'disable-patch-row');
  assert.equal(withRepair.repair.policyConfirmable, false, 'LLM repair must not be auto-confirmable when llm.autoConfirm=false');
  const rejected = rep3.findings.find((f) => f.title.includes('允许根之外'));
  assert.equal(rejected.repair, undefined);
  assert.ok(rejected.repairRejected && rejected.repairRejected.includes('允许目录'), rejected.repairRejected);
  const manual = rep3.findings.find((f) => f.title.includes('摘要路由'));
  assert.equal(manual.repair, undefined);
});

await checkAsync('LLM repair requires explicit confirmation unless llm.autoConfirm=true; then executes & rolls back', async () => {
  const before = fs.readFileSync(homePatch3);
  const pl = await svc3.plan({ auditId: rep3.auditId });
  assert.equal(pl.plan.actions.length, 1, 'only the validated LLM repair should become an action');
  const act = pl.plan.actions[0];
  assert.equal(act.source, 'llm');
  assert.equal(act.policyConfirmable, false);
  const auto1 = await svc3.auto({ execute: true, profile: 'active' });
  assert.equal(auto1.stage, 'awaiting_confirmation', JSON.stringify(auto1).slice(0, 400));
  assert.equal(sha(fs.readFileSync(homePatch3)), sha(before), 'auto must not execute unconfirmed LLM repair');
  await svc3.confirm(pl.plan.planId, { approve: [act.id], by: 'test' });
  const ex = await svc3.execute(pl.plan.planId, {});
  assert.equal(ex.ok, true, JSON.stringify(ex).slice(0, 500));
  const after = fs.readFileSync(homePatch3, 'utf8');
  assert.ok(after.includes('auto-disable broken row demo-row') && after.includes('disabled: true'));
  assert.equal(svc3.env.yaml.load(after).at(-1).id, 'demo-row');
  const rb = await svc3.rollback(pl.plan.planId, {});
  assert.equal(rb.ok, true, JSON.stringify(rb).slice(0, 400));
  assert.equal(sha(fs.readFileSync(homePatch3)), sha(before), 'rollback restores original home patch bytes');

  const svc3b = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: true, autoConfirm: true, minConfidence: 0.8 } }, overrides: { dshHome: home3, homeDir: path.join(tmp3, 'userhome') }, logger: silent, llmCall: fakeLlmFactory() });
  const auto2 = await svc3b.auto({ execute: true, profile: 'active' });
  assert.equal(auto2.stage, 'executed', JSON.stringify(auto2).slice(0, 500));
  assert.ok(fs.readFileSync(homePatch3, 'utf8').includes('auto-disable broken row demo-row'));
  const rb2 = await svc3b.rollback(auto2.planId, {});
  assert.equal(rb2.ok, true);
  assert.equal(sha(fs.readFileSync(homePatch3)), sha(before));
});

await checkAsync('LLM failure degrades to mechanical audit; host caller uses agentDefaultModel + ctx.llm.stream', async () => {
  const svcFail = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: true } }, overrides: { dshHome: home2, homeDir: userHome2 }, logger: silent, llmCall: async () => ({ ok: false, error: 'agent model offline' }) });
  const rep = await svcFail.audit({ profile: 'active' });
  assert.equal(rep.llm.ok, false);
  assert.ok(String(rep.llm.error).includes('agent model offline'));
  assert.ok(rep.mechanicalSummary.total > 0, 'mechanical findings remain available when LLM is down');
  assert.equal(rep.summary.bySource.llm, 0);
  // host caller with fake Cordis ctx
  const chunks = [
    { type: 'text-delta', text: '{"summary":"ok",' },
    { type: 'text-delta', text: '"health":"ok","findings":[]}' },
    { type: 'usage', usage: { inputTokens: 3, outputTokens: 4, totalTokens: 7 } },
    { type: 'finish', reason: { kind: 'stop' } },
  ];
  let gotOptions = null;
  const fakeCtx = {
    get(name) {
      if (name === 'llm') return { stream(options) { gotOptions = options; return (async function* gen() { for (const c of chunks) yield c; })(); } };
      if (name === 'agentDefaultModel') return { currentSelection: () => ({ provider: 'deepseek-account', model: 'deepseek-flash' }) };
      return undefined;
    },
  };
  const caller = createHostLlmCaller(fakeCtx, {});
  const res = await caller({ system: 'SYS', prompt: 'PROMPT', maxTokens: 1234, timeoutMs: 5000 });
  assert.equal(res.ok, true);
  assert.equal(res.provider, 'deepseek-account');
  assert.equal(res.model, 'deepseek-flash');
  assert.equal(res.text, '{"summary":"ok","health":"ok","findings":[]}');
  assert.equal(gotOptions.messages[0].role, 'user');
  assert.equal(gotOptions.messages[0].content[0].text, 'PROMPT');
  assert.equal(gotOptions.maxTokens, 1234);
  assert.equal(parseLlmJson('```json\n{"a":1}\n```').a, 1);
});

/* ==================== v1.3：运行期哨兵、健康分、agent 内容全覆盖、真实 import 冒烟 ==================== */

await checkAsync('runtime analysis: grouped runtime findings, health score and service/LLM evidence integration', async () => {
  const now = Date.now();
  const iso = (msAgo) => new Date(now - msAgo).toISOString();
  const events = [
    { at: iso(5000), kind: 'agent-error', severity: 'high', message: 'turn failed: provider returned 500', signature: runtimeSignature('agent-error', 'turn failed: provider returned 500') },
    { at: iso(4000), kind: 'compaction-error', severity: 'high', message: 'summarization produced no text summary content', signature: runtimeSignature('compaction-error', 'summarization produced no text summary content') },
    { at: iso(3000), kind: 'tool-error', severity: 'medium', tool: 'pwsh', message: 'pwsh: exit 1: command failed', signature: runtimeSignature('tool-error', 'pwsh: exit 1: command failed', 'pwsh') },
    { at: iso(2900), kind: 'tool-error', severity: 'medium', tool: 'pwsh', message: 'pwsh: exit 1: command failed', signature: runtimeSignature('tool-error', 'pwsh: exit 1: command failed', 'pwsh') },
    { at: iso(2800), kind: 'tool-error', severity: 'medium', tool: 'pwsh', message: 'pwsh: exit 1: command failed', signature: runtimeSignature('tool-error', 'pwsh: exit 1: command failed', 'pwsh') },
    { at: iso(2700), kind: 'tool-error', severity: 'medium', tool: 'pwsh', message: 'pwsh: exit 1: command failed', signature: runtimeSignature('tool-error', 'pwsh: exit 1: command failed', 'pwsh') },
    { at: iso(2000), kind: 'request-error', severity: 'medium', message: 'deepseek-account: 429 too many requests', signature: runtimeSignature('request-error', 'deepseek-account: 429 too many requests') },
    { at: iso(25 * 3600 * 1000), kind: 'agent-error', severity: 'high', message: 'old error outside 24h', signature: runtimeSignature('agent-error', 'old error outside 24h') },
  ];
  const an = analyzeRuntimeEvents(events, { windowMinutes: 30, toolErrorThreshold: 3, requestErrorThreshold: 3 });
  const byRule = new Map(an.findings.map((f) => [f.rule, f]));
  assert.ok(byRule.has('runtime-agent-error') && byRule.get('runtime-agent-error').severity === 'high');
  assert.ok(byRule.has('runtime-compaction-error'));
  assert.equal(byRule.get('runtime-tool-error').runtime.count, 4);
  assert.equal(byRule.has('runtime-request-error'), false, 'single request error is below threshold 3');
  const h = computeHealth(an.findings, an.summary);
  assert.ok(h.score < 100 && ['warning', 'critical'].includes(h.status), JSON.stringify(h));

  const rtDir = path.join(tmp, 'runtime-fixture');
  const rtHome = path.join(rtDir, 'dsh');
  const rtProfile = path.join(rtHome, 'profiles', 'demo6');
  fs.mkdirSync(rtProfile, { recursive: true });
  write(path.join(rtProfile, 'package.json'), JSON.stringify({ name: 'demo6', dsh: { profile: { bundles: [] } } }));
  write(path.join(rtHome, 'AGENTS.md'), '# AGENTS fixture\nOnly for runtime evidence test.\n');
  const rtSvc = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: false }, runtime: { enabled: true, windowMinutes: 30 } }, overrides: { dshHome: rtHome, homeDir: path.join(rtDir, 'userhome') }, logger: silent });
  await rtSvc.recordRuntimeEvents(events);
  const rep = await rtSvc.audit({ profile: 'active' });
  assert.ok(rep.runtimeSummary.events >= 7);
  assert.ok(rep.findings.some((f) => f.source === 'runtime' && f.rule === 'runtime-agent-error'));
  assert.ok(rep.findings.some((f) => f.source === 'runtime' && f.rule === 'runtime-tool-error'));
  assert.ok(rep.summary.bySource.runtime >= 3);
  assert.ok(rep.health && rep.health.score < 100);
  assert.ok(rep.stats.agentContentFiles >= 1);

  let promptSeen = '';
  const rtLlmSvc = createService({
    config: { intervalMinutes: 0, watch: false, llm: { enabled: true } }, overrides: { dshHome: rtHome, homeDir: path.join(rtDir, 'userhome') }, logger: silent,
    llmCall: async (req) => { promptSeen = req.prompt; return { ok: true, provider: 'fake', model: 'fake', text: JSON.stringify({ summary: '运行期诊断', health: 'warning', findings: [{ severity: 'high', category: 'other', title: '任务执行中模型 500 与压缩失败', detail: '见运行期证据', evidence: ['runtime-agent-error'], confidence: 0.9, repair: null }] }) }; },
  });
  const repLlm = await rtLlmSvc.audit({ profile: 'active' });
  assert.ok(promptSeen.includes('运行期哨兵事件'), 'LLM evidence should include runtime sentinel block');
  assert.ok(promptSeen.includes('summarization produced no text summary content'), 'runtime error message should reach LLM');
  assert.ok(promptSeen.includes('AGENTS fixture'), 'AGENTS.md content should reach LLM');
  assert.equal(repLlm.llm.ok, true);
  assert.ok(repLlm.findings.some((f) => f.source === 'llm' && f.title.includes('任务执行中')));
});

await checkAsync('runtime sentinel hooks host events (agent/error, request-error waterfall, compaction, tools/result) and flushes', async () => {
  const gDir = path.join(tmp, 'guard-fixture');
  const gHome = path.join(gDir, 'dsh');
  fs.mkdirSync(path.join(gHome, 'profiles', 'demo7'), { recursive: true });
  write(path.join(gHome, 'profiles', 'demo7', 'package.json'), JSON.stringify({ name: 'demo7', dsh: { profile: { bundles: [] } } }));
  const gSvc = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: false }, runtime: { enabled: true, windowMinutes: 30, toolErrorThreshold: 3, requestErrorThreshold: 1 } }, overrides: { dshHome: gHome, homeDir: path.join(gDir, 'userhome') }, logger: silent });
  const handlers = new Map();
  const fakeCtx = { on(name, fn) { handlers.set(name, fn); return () => {}; } };
  const guard = createRuntimeGuard({ ctx: fakeCtx, service: gSvc, intervalMs: 0 });
  assert.ok(guard.listeners >= 6, `expected >=6 listeners, got ${guard.listeners}`);
  handlers.get('agent/error')({ agent: { session: { id: 'session-test-1' } }, turn: 2, step: 3, error: new Error('boom step failed') });
  let nextCalled = false;
  const reqResult = await handlers.get('agent/request-error')({ provider: 'deepseek-account', failure: { message: '429 too many requests' }, retryPolicy: undefined }, () => { nextCalled = true; return Promise.resolve({ action: 'stop' }); });
  assert.equal(nextCalled, true, 'waterfall observer must call next()');
  assert.deepEqual(reqResult, { action: 'stop' });
  handlers.get('tools/result')({ toolName: 'pwsh', sessionId: 'session-test-1' }, { isError: true, message: 'command failed: exit 1' });
  handlers.get('tools/result')({ toolName: 'autofix_audit' }, { isError: true, message: 'self error must be ignored' });
  handlers.get('compaction/summary-error')({ session: { id: 'session-test-1' }, error: new Error('summarization produced no text summary content') }, () => false);
  handlers.get('api-session/error')('session-test-1', 'agent failed outside turn');
  await guard.flush();
  const st = JSON.parse(fs.readFileSync(path.join(gHome, 'dsh-paladin', 'state.json'), 'utf8'));
  const kinds = st.runtimeEvents.map((e) => e.kind);
  for (const k of ['agent-error', 'request-error', 'tool-error', 'compaction-error', 'session-error']) assert.ok(kinds.includes(k), `missing captured kind ${k}; got ${kinds.join(',')}`);
  assert.equal(st.runtimeEvents.some((e) => String(e.message).includes('self error must be ignored')), false, 'autofix_* failures must not recurse');
  const rep = await gSvc.audit({ profile: 'active' });
  const rules = new Set(rep.findings.filter((f) => f.source === 'runtime').map((f) => f.rule));
  for (const rr of ['runtime-agent-error', 'runtime-request-error', 'runtime-compaction-error', 'runtime-session-error']) assert.ok(rules.has(rr), `missing ${rr}; got ${[...rules].join(',')}`);
  assert.equal(rules.has('runtime-tool-error'), false, 'single tool error below threshold 3');
  guard.stop();
});

await checkAsync('coverage: prompt-inject/soul/AGENTS/legacy plugins evidence + deep real-import smoke catches broken ESM link', async () => {
  const cDir = path.join(tmp, 'coverage-fixture');
  const cHome = path.join(cDir, 'dsh');
  const cProfile = path.join(cHome, 'profiles', 'demo5');
  fs.mkdirSync(cProfile, { recursive: true });
  for (const [name, entry] of [['good', 'export function apply() {}\n'], ['badimport', "import { missingThing } from './does-not-exist.js';\nexport function apply() { return missingThing; }\n"]]) {
    const d = path.join(cProfile, 'node_modules', '@vendor', name);
    write(path.join(d, 'package.json'), JSON.stringify({ name: `@vendor/${name}`, version: '1.0.0', type: 'module', main: 'index.js', dsh: { bundle: { patch: './cordis.patch.yml' } } }));
    write(path.join(d, 'index.js'), entry);
    write(path.join(d, 'cordis.patch.yml'), `- insert:\n    - id: row-${name}\n      name: '@vendor/${name}'\n`);
  }
  write(path.join(cProfile, 'package.json'), JSON.stringify({ name: 'demo5', dsh: { profile: { bundles: ['@vendor/good', '@vendor/badimport'] } } }, null, 2));
  write(path.join(cHome, 'prompt-inject.md'), '\uFEFF# Prompt injection fixture\nThis file exists only for coverage tests.\n');
  write(path.join(cHome, 'AGENTS.md'), '# AGENTS fixture\nFollow the fixture rules.\n');
  write(path.join(cHome, 'soul', 'IDENTITY.md'), '# Identity fixture\n');
  write(path.join(cHome, 'plugins', 'legacy-demo', 'package.json'), JSON.stringify({ name: 'legacy-demo', version: '1.0.0', main: './lib/missing.js' }));
  write(path.join(cHome, 'plugins', 'legacy-good', 'package.json'), JSON.stringify({ name: 'legacy-good', version: '1.0.0', main: './index.js' }));
  write(path.join(cHome, 'plugins', 'legacy-good', 'index.js'), 'module.exports = {};\n');
  write(path.join(cHome, 'plugins', 'legacy-bad', 'package.json'), '{ not valid json');
  const cSvc = createService({ config: { intervalMinutes: 0, watch: false, deep: true, llm: { enabled: false } }, overrides: { dshHome: cHome, homeDir: path.join(cDir, 'userhome') }, logger: silent });
  const rep = await cSvc.audit({ profile: 'active', deep: true });
  const rules = new Set(rep.findings.map((f) => f.rule));
  for (const rr of ['agent-content-bom', 'legacy-plugin-entry-missing', 'legacy-plugin-manifest-invalid', 'bundle-import-failed']) assert.ok(rules.has(rr), `missing ${rr}; got ${[...rules].join(',')}`);
  const bad = rep.findings.find((f) => f.rule === 'bundle-import-failed');
  assert.equal(bad.target, 'demo5:@vendor/badimport');
  assert.ok(/does-not-exist|Cannot find module|ERR_MODULE_NOT_FOUND/i.test(bad.detail), bad.detail);
  assert.equal(bad.repair.rule, 'remove-bundle-ref');
  assert.equal(bad.repair.policyConfirmable, false);
  assert.equal(rep.findings.some((f) => f.rule === 'bundle-import-failed' && String(f.target).includes('@vendor/good')), false, 'good ESM plugin must import cleanly');
  assert.ok(rep.stats.importChecked >= 2, `importChecked=${rep.stats.importChecked}`);
  assert.equal(rep.stats.legacyPlugins, 3);
  assert.ok(rep.stats.agentContentFiles >= 2);

  let promptSeen = '';
  const cLlm = createService({
    config: { intervalMinutes: 0, watch: false, llm: { enabled: true } }, overrides: { dshHome: cHome, homeDir: path.join(cDir, 'userhome') }, logger: silent,
    llmCall: async (req) => { promptSeen = req.prompt; return { ok: true, provider: 'fake', model: 'fake', text: '{"summary":"审查完成","health":"ok","findings":[]}' }; },
  });
  await cLlm.audit({ profile: 'active', deep: true });
  for (const needle of ['Prompt injection fixture', 'AGENTS fixture', 'Identity fixture', 'legacy plugins 清单', 'does-not-exist.js']) assert.ok(promptSeen.includes(needle), `LLM evidence missing ${needle}`);
});

await checkAsync('token control: usage accumulates across retry attempts; call budget blocks extra LLM calls but keeps mechanical findings', async () => {
  let calls = 0;
  const svcU = createService({
    config: { intervalMinutes: 0, watch: false, llm: { enabled: true, maxTokens: 8192 } }, overrides: { dshHome: home3, homeDir: path.join(tmp3, 'userhome') }, logger: silent,
    llmCall: async (req) => {
      calls += 1;
      if (req.attempt === 1) return { ok: true, provider: 'p', model: 'm', text: 'this is not json', usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, totalTokens: 15 } };
      return { ok: true, provider: 'p', model: 'm', text: '{"summary":"ok","health":"ok","findings":[]}', usage: { inputTokens: 12, outputTokens: 8, cacheReadTokens: 0, cacheWriteTokens: 0, totalTokens: 20 } };
    },
  });
  const rep = await svcU.audit({ profile: 'active' });
  assert.equal(rep.llm.ok, true);
  assert.equal(rep.llm.attempts, 2);
  assert.equal(calls, 2);
  assert.equal(rep.llm.usage.totalTokens, 35, 'usage must sum both attempts');
  assert.equal(rep.llm.usage.inputTokens, 22);
  assert.equal(rep.llm.usage.outputTokens, 13);

  let calls2 = 0;
  const bDir = path.join(tmp, 'budget-fixture');
  const bHome = path.join(bDir, 'dsh');
  fs.mkdirSync(path.join(bHome, 'profiles', 'demo8'), { recursive: true });
  write(path.join(bHome, 'profiles', 'demo8', 'package.json'), JSON.stringify({ name: 'demo8', dsh: { profile: { bundles: [] } } }));
  const svcB = createService({
    config: { intervalMinutes: 0, watch: false, llm: { enabled: true, maxCallsPerHour: 1, maxCallsPerDay: 5, cacheMinutes: 150 } }, overrides: { dshHome: bHome, homeDir: path.join(bDir, 'userhome') }, logger: silent,
    llmCall: async () => { calls2 += 1; return { ok: true, provider: 'p', model: 'm', text: '{"summary":"ok","health":"ok","findings":[]}', usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 } }; },
  });
  const r1 = await svcB.audit({ profile: 'active' });
  assert.equal(r1.llm.ok, true);
  assert.equal(calls2, 1);
  // 证据变化并制造一个机械问题（prompt AGENTS.md 带 BOM）
  write(path.join(bHome, 'AGENTS.md'), '\uFEFF# budget probe\nchanged evidence for budget test\n');
  const r2 = await svcB.audit({ profile: 'active' });
  assert.equal(calls2, 1, 'over-budget audit must not call the LLM');
  assert.equal(r2.llm.ok, false);
  assert.equal(r2.llm.skipped, true);
  assert.equal(r2.llm.budgetExhausted, true);
  assert.ok(String(r2.llm.reason).includes('预算'), r2.llm.reason);
  assert.ok(r2.findings.some((f) => f.rule === 'agent-content-bom'), 'mechanical findings must still be produced under LLM budget exhaustion');
  const stB = svcB.status();
  assert.equal(stB.llm.callsLastHour, 1);
  assert.equal(stB.llm.maxCallsPerHour, 1);
  // 默认值边界：周期/缓存/预算/证据预算
  const nd = normalizeConfig({}).llm;
  assert.equal(nd.maxCallsPerHour, 3);
  assert.equal(nd.maxCallsPerDay, 20);
  assert.equal(nd.maxEvidenceChars, 24000);
  assert.equal(nd.maxTokens, 4096);
  assert.equal(nd.cacheMinutes, 150);
  assert.equal(nd.maxTokensPerHour, 90000);
  assert.equal(nd.maxTokensPerDay, 300000);
  assert.equal(normalizeConfig({ llm: { maxTokensPerHour: 0 } }).llm.maxTokensPerHour, 0);
  assert.equal(normalizeConfig({}).intervalMinutes, 120);
  assert.equal(normalizeConfig({}).runtime.debounceMs, 8000);
});


await checkAsync('token efficiency: persistent cache across restart, incremental evidence and token budget hard gate', async () => {
  const dDir = path.join(tmp, 'token-efficiency');
  const dHome = path.join(dDir, 'dsh'); const dUser = path.join(dDir, 'userhome');
  fs.mkdirSync(path.join(dHome, 'profiles', 'desktop'), { recursive: true });
  write(path.join(dHome, 'profiles', 'desktop', 'package.json'), JSON.stringify({ name: 'desktop', dsh: { profile: { bundles: [] } } }, null, 2));
  write(path.join(dHome, 'profiles', 'desktop', 'cordis.patch.yml'), '# ' + 'a'.repeat(6000) + '\n- id: demo\n  config:\n    enabled: true\n');
  write(path.join(dHome, 'prompt-inject.md'), '规则行\n'.repeat(3000));
  write(path.join(dHome, 'AGENTS.md'), 'x'.repeat(12000));
  let calls = 0; const prompts = [];
  const llmCall = async (req) => { calls += 1; prompts.push(req.prompt); return { ok: true, provider: 'p', model: 'm', text: '{"summary":"looks ok","health":"ok","findings":[]}', usage: { inputTokens: 100, outputTokens: 20, totalTokens: 120 } }; };
  const cfgD = { intervalMinutes: 0, watch: false, llm: { enabled: true, maxEvidenceChars: 24000, maxCallsPerHour: 20, maxCallsPerDay: 100, maxTokensPerHour: 100000, maxTokensPerDay: 100000, cacheMinutes: 150, maxTokens: 4096 } };
  const sD1 = createService({ config: cfgD, overrides: { dshHome: dHome, homeDir: dUser }, logger: silent, llmCall });
  const r1 = await sD1.audit({ profile: 'active' });
  assert.equal(calls, 1);
  assert.equal(r1.llm.ok, true);
  assert.ok(r1.llm.evidenceChars <= 24000, 'evidence must honor 24k character budget, got ' + r1.llm.evidenceChars);
  assert.ok(r1.llm.fullEvidenceChars <= 24000, 'large fixture should be capped, got ' + r1.llm.fullEvidenceChars);
  assert.equal(sD1.status().llm.tokensLast24h, 120);
  // 模拟重启：新的 service 实例应从磁盘 state.llmCache 命中，零 LLM 调用
  const sD2 = createService({ config: cfgD, overrides: { dshHome: dHome, homeDir: dUser }, logger: silent, llmCall });
  const r2 = await sD2.audit({ profile: 'active' });
  assert.equal(calls, 1, 'persistent disk cache should survive service restart');
  assert.equal(r2.llm.ok, true); assert.equal(r2.llm.cached, true);
  // 只改一处：二轮应走增量块（只发变化块全文 + 未变块标签），而不是 24k 全量
  write(path.join(dHome, 'profiles', 'desktop', 'cordis.patch.yml'), '# token delta probe\n' + '# ' + 'a'.repeat(6000) + '\n- id: demo\n  config:\n    enabled: true\n');
  const r3 = await sD2.audit({ profile: 'active' });
  assert.equal(calls, 2);
  assert.equal(r3.llm.ok, true); assert.equal(r3.llm.cached, false);
  assert.ok(r3.llm.evidenceChars < r1.llm.evidenceChars, `delta evidence should be smaller than full (${r3.llm.evidenceChars} vs ${r1.llm.evidenceChars})`);
  assert.ok(prompts[1].includes('增量审查'), 'second prompt should be incremental');
  assert.ok(prompts[1].includes('token delta probe'), 'changed block content must be sent');
  assert.ok(r3.llm.evidenceSavedChars > 0);
  console.log(`TOKEN_EFF fullEvidence=${r1.llm.fullEvidenceChars} deltaEvidence=${r3.llm.evidenceChars} saved=${r3.llm.evidenceSavedChars}`);
  const stD = JSON.parse(fs.readFileSync(path.join(dHome, 'dsh-paladin', 'state.json'), 'utf8'));
  assert.ok(stD.llmEvidenceHashes && Object.keys(stD.llmEvidenceHashes).length > 0, 'block hashes should persist');
  assert.equal(stD.llmUsage.length, 2);
  assert.equal(sD2.status().llm.tokensLastHour, 240);
  // 真实 token 预算：当小时 token 已超限，即使调用次数还有余额也不得再调 LLM
  const sD3 = createService({ config: { ...cfgD, llm: { ...cfgD.llm, maxTokensPerHour: 100 } }, overrides: { dshHome: dHome, homeDir: dUser }, logger: silent, llmCall });
  write(path.join(dHome, 'profiles', 'desktop', 'cordis.patch.yml'), '# token budget probe 2\n' + '# ' + 'a'.repeat(6000) + '\n- id: demo\n  config:\n    enabled: true\n');
  const r4 = await sD3.audit({ profile: 'active' });
  assert.equal(calls, 2, 'token budget must stop extra LLM call');
  assert.equal(r4.llm.ok, false); assert.equal(r4.llm.budgetExhausted, true);
  assert.ok(String(r4.llm.reason).includes('tokens'));
  assert.ok(r4.findings.length >= 0);
});

// ---------- v1.5: LLM 代理修复 agent-repair（覆盖整个 agent 及其相关文件） ----------
const tmp5 = path.join(tmp, 'agent-repair-fixture');
const home5 = path.join(tmp5, 'dsh');
const userHome5 = path.join(tmp5, 'userhome');
const prompt5 = path.join(home5, 'prompt-inject.md');
write(prompt5, '第一条规则：回答要简短。\n第二条规则：使用中文。\n');
write(path.join(home5, 'soul', 'SOUL.md'), '# SOUL\n旧性格\n');
write(path.join(home5, 'skills', 'demo-skill', 'SKILL.md'), '---\nname: demo-skill\ndescription: old desc\n---\n\n正文\n');
write(path.join(home5, '.agent-presets', 'demo-preset', 'preset.yml'), 'name: demo-preset\n');
write(path.join(home5, '.agent-presets', 'demo-preset', 'agent.cordis.yml'), '[]\n');
const usSkill5 = path.join(userHome5, '.agents', 'skills', 'us-skill', 'SKILL.md');
write(usSkill5, '---\nname: us-skill\ndescription: d\n---\n');
write(path.join(home5, 'profiles', 'demo5', 'package.json'), JSON.stringify({ name: 'demo5', dsh: { profile: { bundles: [] } } }, null, 2));
write(path.join(home5, '.credentials.yaml'), 'token: abc\n');
write(path.join(home5, 'config5.json'), '{"a":1}\n');

let rep5 = null;
let svc5 = null;
const llm5 = async () => ({
  ok: true, provider: 'agent-default', model: 'fake-reviewer', finish: 'stop', usage: { inputTokens: 10, outputTokens: 5 },
  text: JSON.stringify({
    summary: 'agent-repair 审查', health: 'warning', findings: [
      { severity: 'high', category: 'other', title: '提示词语义冲突', detail: '用 agent-repair 修提示词', evidence: [prompt5], confidence: 0.95,
        repair: { rule: 'agent-repair', params: { file: prompt5, edits: [{ find: '第二条规则：使用中文。', replace: '第二条规则：使用简体中文。' }] }, description: 'LLM 代理修复提示词' } },
      { severity: 'low', category: 'other', title: 'find 不唯一必须被拒', detail: 'x', evidence: [prompt5], confidence: 0.9,
        repair: { rule: 'agent-repair', params: { file: prompt5, edits: [{ find: '规则', replace: '规 则' }] } } },
      { severity: 'low', category: 'other', title: '凭据文件必须被拒', detail: 'x', evidence: ['.credentials.yaml'], confidence: 0.9,
        repair: { rule: 'agent-repair', params: { file: path.join(home5, '.credentials.yaml'), edits: [{ find: 'token: abc', replace: 'token: xyz' }] } } },
    ],
  }),
});

await checkAsync('agent-repair: LLM 代理修复接受整个 agent 范围的文本修复，非法 edits 被拒', async () => {
  svc5 = createService({ config: { intervalMinutes: 0, watch: false, llm: { enabled: true, autoConfirm: false, minConfidence: 0.85 } }, overrides: { dshHome: home5, homeDir: userHome5 }, logger: silent, llmCall: llm5 });
  rep5 = await svc5.audit({ profile: 'active' });
  assert.equal(rep5.llm.ok, true, JSON.stringify(rep5.llm).slice(0, 400));
  const ok = rep5.findings.filter((f) => f.repair && f.repair.rule === 'agent-repair');
  assert.equal(ok.length, 1, 'one accepted agent-repair expected, got ' + ok.length);
  assert.equal(ok[0].repair.params.edits[0].replace, '第二条规则：使用简体中文。');
  assert.equal(ok[0].repair.policyConfirmable, false);
  const rej = rep5.findings.filter((f) => f.repairRejected);
  assert.equal(rej.length, 2, JSON.stringify(rej.map((f) => f.repairRejected)));
  assert.ok(rej.some((f) => String(f.repairRejected).includes('唯一命中')));
  assert.ok(rej.some((f) => String(f.repairRejected).includes('凭据')));
  // 覆盖整个 agent 及其相关文件：soul / skills / .agent-presets / ~/.agents 都通过校验
  const env5 = svc5.env; const cfg5 = svc5.config.llm;
  for (const [file, find, rep] of [
    [path.join(home5, 'soul', 'SOUL.md'), '旧性格', '新性格'],
    [path.join(home5, 'skills', 'demo-skill', 'SKILL.md'), 'old desc', 'new desc'],
    [path.join(home5, '.agent-presets', 'demo-preset', 'preset.yml'), 'name: demo-preset', 'name: demo-preset2'],
    [usSkill5, 'description: d', 'description: d2'],
  ]) {
    const vr = validateLlmRepair({ rule: 'agent-repair', params: { file, edits: [{ find, replace: rep }] } }, env5, { confidence: 0.9, cfg: cfg5 });
    assert.equal(vr.ok, true, file + ' ' + JSON.stringify(vr));
  }
  const vrOff = validateLlmRepair({ rule: 'agent-repair', params: { file: prompt5, edits: [{ find: '第一条规则：回答要简短。', replace: 'x' }] } }, env5, { confidence: 0.9, cfg: { ...cfg5, agentRepair: false } });
  assert.equal(vrOff.ok, false);
  assert.ok(String(vrOff.reason).includes('关闭'));
  const vrJson = validateLlmRepair({ rule: 'agent-repair', params: { file: path.join(home5, 'config5.json'), content: '{not json' } }, env5, { confidence: 0.9, cfg: cfg5 });
  assert.equal(vrJson.ok, false);
  assert.ok(String(vrJson.reason).includes('JSON'));
  // 默认值：agentRepair 默认开启
  assert.equal(normalizeConfig({}).llm.agentRepair, true);
  assert.equal(normalizeConfig({}).llm.agentRepairMaxFileBytes, 262144);
  assert.equal(normalizeConfig({}).llm.autoConfirm, true);
  assert.equal(normalizeConfig({ llm: { autoConfirm: false } }).llm.autoConfirm, false);
  // autoConfirm 安全护栏：提示词文件与整文件 content 永不自动确认；只有配置文件的小 edits 可自动确认
  const cfgAuto5 = { ...cfg5, autoConfirm: true, minConfidence: 0.8 };
  const vrPromptAuto = validateLlmRepair({ rule: 'agent-repair', params: { file: prompt5, edits: [{ find: '第一条规则：回答要简短。', replace: '第一条规则：回答要简洁。' }] } }, env5, { confidence: 0.99, cfg: cfgAuto5 });
  assert.equal(vrPromptAuto.ok, true); assert.equal(vrPromptAuto.repair.policyConfirmable, false, '提示词文件不可自动确认');
  const vrContentAuto = validateLlmRepair({ rule: 'agent-repair', params: { file: path.join(home5, 'config5.json'), content: '{"a":2}\n' } }, env5, { confidence: 0.99, cfg: cfgAuto5 });
  assert.equal(vrContentAuto.ok, true); assert.equal(vrContentAuto.repair.policyConfirmable, false, '整文件 content 不可自动确认');
  const cfgFile5 = path.join(home5, 'profiles', 'demo5', 'cordis.patch.yml'); write(cfgFile5, 'mode: a\n');
  const vrCfgAuto = validateLlmRepair({ rule: 'agent-repair', params: { file: cfgFile5, edits: [{ find: 'mode: a', replace: 'mode: b' }] } }, env5, { confidence: 0.9, cfg: cfgAuto5 });
  assert.equal(vrCfgAuto.ok, true); assert.equal(vrCfgAuto.repair.policyConfirmable, true, '配置文件小 edits 可自动确认');
});

await checkAsync('agent-repair: confirm→execute 应用 edits/content 并 rollback 原样恢复', async () => {
  const beforePrompt = fs.readFileSync(prompt5);
  const pl = await svc5.plan({ auditId: rep5.auditId });
  assert.equal(pl.plan.actions.length, 1);
  const a = pl.plan.actions[0];
  assert.equal(a.rule, 'agent-repair'); assert.equal(a.source, 'llm');
  assert.equal(a.risk, 'medium');
  await svc5.confirm(pl.plan.planId, { approve: [a.id], by: 'test' });
  const ex = await svc5.execute(pl.plan.planId, {});
  assert.equal(ex.ok, true, JSON.stringify(ex).slice(0, 500));
  assert.ok(fs.readFileSync(prompt5, 'utf8').includes('第二条规则：使用简体中文。'));
  const rb = await svc5.rollback(pl.plan.planId, {});
  assert.equal(rb.ok, true);
  assert.equal(sha(fs.readFileSync(prompt5)), sha(beforePrompt));

  // content 形态：整文件新内容
  const soul5 = path.join(home5, 'soul', 'SOUL.md');
  const vr = validateLlmRepair({ rule: 'agent-repair', params: { file: soul5, content: '# SOUL\n新性格\n' } }, svc5.env, { confidence: 0.9, cfg: svc5.config.llm });
  assert.equal(vr.ok, true, JSON.stringify(vr));
  const em = await import('../lib/executors.js');
  const a2 = { rule: 'agent-repair', params: vr.repair.params };
  assert.equal(em.preflightAction(a2, svc5.env).ok, true);
  assert.equal(em.performAction(a2, svc5.env).ok, true);
  assert.equal(fs.readFileSync(soul5, 'utf8'), '# SOUL\n新性格\n');
  assert.equal(em.verifyAction(a2, svc5.env).ok, true);
  assert.equal(em.preflightAction(a2, svc5.env).noop, true);
  write(soul5, '# SOUL\n旧性格\n');
});

await checkAsync('v1.6.0: upstream error text classified, no useless retry, failure backoff persisted', async () => {
  assert.equal(normalizeConfig({}).planTtlHours, 48);
  assert.equal(normalizeConfig({}).llm.failureBackoffMinutes, 15);
  assert.equal(normalizeConfig({}).runtime.minIntervalMinutes, 15);
  assert.equal(classifyLlmErrorText('Gateway reported a user or credential error').kind, 'credential');
  assert.equal(classifyLlmErrorText('plain nonsense that is not json'), null);
  const base = Date.now();
  const budget = llmBudgetSnapshot({ llmCallTimes: [base - 3500000, base - 1000000], llmUsage: [] }, { maxCallsPerHour: 2, maxCallsPerDay: 20, maxTokensPerHour: 0, maxTokensPerDay: 0 }, base);
  assert.equal(budget.exhausted, true);
  assert.equal(budget.hourCalls, 2);
  const retryMs = Date.parse(budget.retryAt);
  assert.ok(retryMs > base + 100000 && retryMs < base + 130000, String(budget.retryAt));
  assert.equal(llmFailureBackoffMs({ failureBackoffMinutes: 15 }, 1, 'Gateway reported a user or credential error'), 30 * 60000);
  assert.equal(llmFailureBackoffMs({ failureBackoffMinutes: 15 }, 2, 'invalid json'), 30 * 60000);
  const t = 1000000;
  assert.equal(runtimeAuditDelayMs({ lastRunAt: t - 60000, minIntervalMs: 15 * 60000, debounceMs: 8000, now: t }), 14 * 60000);
  assert.equal(runtimeAuditDelayMs({ lastRunAt: 0, minIntervalMs: 15 * 60000, debounceMs: 8000, now: t }), 8000);

  const tmpErr = path.join(tmp, 'llm-error-fixture');
  const homeErr = path.join(tmpErr, 'dsh');
  const demoErr = path.join(homeErr, 'profiles', 'demo');
  write(path.join(demoErr, 'package.json'), JSON.stringify({ name: 'demo', dsh: { profile: { bundles: [] } } }, null, 2));
  let errCalls = 0;
  const svcErr = createService({
    config: { intervalMinutes: 0, watch: false, llm: { enabled: true, failureBackoffMinutes: 15 } },
    overrides: { dshHome: homeErr, homeDir: path.join(tmpErr, 'user') },
    logger: silent,
    llmCall: async () => {
      errCalls += 1;
      return {
        ok: true, provider: 'magpie', model: 'group/group', finish: 'stop',
        usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
        text: 'Gateway reported a user or credential error',
      };
    },
  });
  const er1 = await svcErr.audit({ profile: 'active' });
  assert.equal(errCalls, 1, 'credential error text must not be retried');
  assert.equal(er1.llm.ok, false);
  assert.equal(er1.llm.failureKind, 'credential');
  assert.ok(String(er1.llm.error).includes('上游返回错误文本'), er1.llm.error);
  assert.ok(!String(er1.llm.error).includes('不是合法 JSON'), er1.llm.error);
  assert.ok(er1.llm.retryAfter);
  const stErr = svcErr.status();
  assert.equal(stErr.llm.callsLastHour, 1);
  assert.equal(stErr.llm.failureStreak, 1);
  assert.ok(String(stErr.llm.lastError).includes('Gateway reported'));
  assert.ok(stErr.llm.backoffUntil);
  const er2 = await svcErr.audit({ profile: 'active' });
  assert.equal(errCalls, 1, 'failure backoff must skip a repeated call');
  assert.equal(er2.llm.skipped, true);
  assert.equal(er2.llm.failureBackoff, true);
  assert.ok(er2.llm.retryAfter);
});

await checkAsync('v1.6.0: reject-only confirm stays rejected; stale awaiting plans expire on next plan', async () => {
  const tmpPlan = path.join(tmp, 'plan-expiry-fixture');
  const homePlan = path.join(tmpPlan, 'dsh');
  const demoPlan = path.join(homePlan, 'profiles', 'demo');
  const badBundle = path.join(demoPlan, 'node_modules', 'bad-bundle');
  write(path.join(badBundle, 'package.json'), JSON.stringify({
    name: 'bad-bundle', version: '1.0.0', type: 'module', main: 'index.js',
    engines: { dsh: '>=9.0.0-0' }, dsh: { bundle: { patch: './cordis.patch.yml' } },
  }, null, 2));
  write(path.join(badBundle, 'index.js'), 'export function apply() {}\n');
  write(path.join(badBundle, 'cordis.patch.yml'), '- insert:\n    - id: bad-row\n      name: bad-bundle\n');
  write(path.join(demoPlan, 'package.json'), JSON.stringify({
    name: 'demo', dependencies: { 'bad-bundle': 'file:./node_modules/bad-bundle' },
    dsh: { profile: { bundles: ['bad-bundle'] } },
  }, null, 2));
  const svcPlan = createService({
    config: { intervalMinutes: 0, watch: false, planTtlHours: 24, llm: { enabled: false } },
    overrides: { dshHome: homePlan, homeDir: path.join(tmpPlan, 'user') },
    logger: silent,
  });
  const p1 = await svcPlan.plan({ profile: 'active' });
  assert.equal(p1.ok, true);
  assert.ok(p1.plan.actions.length >= 1, JSON.stringify(p1.plan).slice(0, 500));
  const a0 = p1.plan.actions.find((a) => a.rule === 'remove-bundle-ref') || p1.plan.actions[0];
  const c1 = await svcPlan.confirm(p1.plan.planId, { reject: p1.plan.actions.map((a) => a.id), by: 'test' });
  assert.equal(c1.ok, true);
  assert.equal(c1.plan.status, 'rejected');
  assert.equal(c1.plan.approved.length, 0, 'reject-only call must not implicitly approve anything');
  assert.ok(c1.plan.rejected.includes(a0.id));
  const p2 = await svcPlan.plan({ profile: 'active' });
  assert.equal(p2.plan.status, 'awaiting_confirmation');
  const stateFile = path.join(homePlan, 'dsh-paladin', 'state.json');
  const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  st.plans[p2.plan.planId].createdAt = '2020-01-01T00:00:00.000Z';
  write(stateFile, JSON.stringify(st, null, 2));
  write(path.join(homePlan, 'dsh-paladin', 'reports', 'clean.json'), JSON.stringify({ auditId: 'clean', findings: [], summary: { total: 0 } }));
  const p3 = await svcPlan.plan({ auditId: 'clean' });
  assert.equal(p3.plan.status, 'nothing_to_fix');
  const stAfter = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  assert.equal(stAfter.plans[p2.plan.planId].status, 'expired');
  assert.equal(stAfter.plans[p1.plan.planId].status, 'rejected');
});


const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed. tmp=${tmp}`);
if (failed.length === 0) {
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
}
process.exit(failed.length === 0 ? 0 : 1);
