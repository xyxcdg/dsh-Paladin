/**
 * 审查器（Audit）：只读扫描 DSH_HOME 下的 profiles、bundle 包、补丁与 JSON 配置，
 * 产出结构化 findings。每个可修复 finding 自带 repair 描述（规则/风险/参数）。
 * 不写任何被审计文件；唯一副作用是 deep 模式会 spawn 只读语法检查子进程。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import {
  shortHash, stripBom, bufferHasBom, readBuffer, errMessage, safeReaddir,
} from './util.js';

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const STATE_SKIP_DIRS = new Set([
  'profiles', 'sessions', 'sessions-qqbot', 'sessions-freedom', 'storages', 'cache', 'logs',
  'session-trash', 'tmp', 'tmp-purge-harness', 'dsh-purge-backups', 'rewind-snapshots',
  'attachments', 'dsh-paladin', 'node_modules', 'electron', 'assets', 'skills', 'skills-archive',
]);
const STATE_SKIP_SUBDIRS = new Set([
  'node_modules', 'logs', 'log', 'backups', 'backup', 'cache', 'tmp', 'sessions', '.git',
  'jobs', 'reports', 'history', 'dsh-paladin',
]);
const BACKUP_SUFFIX_RE = /^(bak|backup|old|known-good|good|last-good)([-._].*)?$/i;

function readJsonInfo(file) {
  const r = readBuffer(file);
  if (!r.ok) return { ok: false, raw: null, error: r.error, bom: false };
  const bom = bufferHasBom(r.buf);
  const text = r.buf.toString('utf8');
  let value; let error = null;
  try { value = JSON.parse(stripBom(text)); } catch (e) { error = errMessage(e); }
  return { ok: !error, value, error, bom, raw: r.buf, size: r.size, mtimeMs: r.mtimeMs };
}

function findValidBackup(file, validate) {
  const dir = path.dirname(file);
  const base = path.basename(file);
  const cands = [];
  let names = [];
  try { names = fs.readdirSync(dir); } catch { return null; }
  for (const name of names) {
    if (name === base || !name.startsWith(`${base}.`)) continue;
    const suffix = name.slice(base.length + 1);
    if (!BACKUP_SUFFIX_RE.test(suffix)) continue;
    const full = path.join(dir, name);
    let st; try { st = fs.statSync(full); } catch { continue; }
    if (!st.isFile() || st.size > 4 * 1024 * 1024) continue;
    let buf; try { buf = fs.readFileSync(full); } catch { continue; }
    let ok = false;
    try { validate(stripBom(buf.toString('utf8'))); ok = true; } catch { /* 无效备份 */ }
    if (ok) cands.push({ path: full, mtimeMs: st.mtimeMs, size: st.size });
  }
  cands.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return cands[0] || null;
}

/** 探针/对照/临时 profile 不算现役：active 模式跳过，显式点名或 all 仍可审查。 */
function isInactiveProfile(name) {
  return /^(adapt-|tmp|temp|test|probe|fixture)/i.test(name) || /(dumpcheck|probe|fixture|snapshot)/i.test(name);
}

function discoverProfiles(profilesDir) {
  const out = [];
  for (const ent of safeReaddir(profilesDir)) {
    if (!ent.isDirectory()) continue;
    const dir = path.join(profilesDir, ent.name);
    if (fs.existsSync(path.join(dir, 'package.json')) || fs.existsSync(path.join(dir, 'cordis.patch.yml'))) {
      out.push({ name: ent.name, dir });
    }
  }
  out.sort((a, b) => (a.name === 'desktop' ? -1 : b.name === 'desktop' ? 1 : a.name.localeCompare(b.name)));
  return out;
}

function dirFromRequire(req, name) {
  for (const spec of [`${name}/package.json`, name]) {
    try {
      const p = req.resolve(spec);
      let d = path.dirname(p);
      for (let i = 0; i < 8; i += 1) {
        if (fs.existsSync(path.join(d, 'package.json'))) return d;
        const parent = path.dirname(d);
        if (parent === d) break;
        d = parent;
      }
    } catch { /* 试下一个 spec */ }
  }
  return null;
}

function resolveBundleDir(env, profileDir, name) {
  const direct = path.join(profileDir, 'node_modules', ...name.split('/'));
  try {
    if (fs.existsSync(path.join(direct, 'package.json'))) {
      let dir = direct;
      try { dir = fs.realpathSync.native(direct); } catch { /* 保持逻辑路径 */ }
      return { dir, via: 'profile' };
    }
    if (fs.existsSync(direct)) return { dir: direct, via: 'profile', incomplete: true };
  } catch { /* 继续尝试宿主解析 */ }
  if (env.dshRoot) {
    try {
      const dir = dirFromRequire(createRequire(path.join(env.dshRoot, 'package.json')), name);
      if (dir) return { dir, via: 'host' };
    } catch { /* ignore */ }
  }
  try {
    const dir = dirFromRequire(createRequire(path.join(profileDir, 'package.json')), name);
    if (dir) return { dir, via: 'profile-require' };
  } catch { /* ignore */ }
  return null;
}

function pickExportTarget(exportsField) {
  if (typeof exportsField === 'string') return exportsField;
  if (!exportsField || typeof exportsField !== 'object') return null;
  const dot = Object.prototype.hasOwnProperty.call(exportsField, '.') ? exportsField['.'] : exportsField;
  if (typeof dot === 'string') return dot;
  if (!dot || typeof dot !== 'object') return null;
  for (const k of ['import', 'default', 'node', 'require']) {
    const v = dot[k];
    if (typeof v === 'string') return v;
    if (v && typeof v === 'object') {
      for (const kk of ['import', 'default', 'require', 'node']) {
        if (typeof v[kk] === 'string') return v[kk];
      }
    }
  }
  return null;
}

function entryCandidates(pkgDir, pkg) {
  const list = [];
  const fromExports = pickExportTarget(pkg && pkg.exports);
  if (fromExports) list.push(path.resolve(pkgDir, fromExports));
  else if (pkg && typeof pkg.main === 'string') list.push(path.resolve(pkgDir, pkg.main));
  else list.push(path.join(pkgDir, 'index.js'));
  return list;
}

export async function runAudit(env, opts = {}) {
  const findings = [];
  const seen = new Set();
  const add = (f) => {
    const key = [f.rule, f.profile || '', f.target || '', f.key || ''].join('|');
    const id = `f-${shortHash(key, 12)}`;
    if (seen.has(id)) return;
    seen.add(id);
    const { key: _drop, ...rest } = f;
    findings.push({ id, severity: 'medium', ...rest });
  };
  const stats = {
    profiles: 0, bundlesTotal: 0, bundlesResolved: 0, thirdParty: 0, bundlesChecked: 0,
    bundlePatches: 0, patchesParsed: 0, patchEntries: 0, stateJsonScanned: 0, syntaxChecked: 0, importChecked: 0,
    presets: 0, skills: 0, skillBrokenLinks: 0, homePatchRows: 0, patchRowsChecked: 0, mcpRowsChecked: 0,
    legacyPlugins: 0, agentContentFiles: 0,
  };
  const ctx = {
    env, opts, add, stats, syntaxTargets: [], warnedYaml: false, warnedSemver: false,
    pkgCache: new Map(), profileRequires: null,
  };

  const scope = opts.scope === 'state' || opts.scope === 'profiles' ? opts.scope : 'all';
  const requestedProfile = opts.profile || 'active';
  const profileFilter = requestedProfile !== 'all' && requestedProfile !== 'active' ? String(requestedProfile) : null;
  let profiles = discoverProfiles(env.profilesDir);
  if (profileFilter && !profiles.some((p) => p.name === profileFilter)) {
    throw new Error(`profile 不存在: ${profileFilter}（可用: ${profiles.map((p) => p.name).join(', ') || '无'}）`);
  }
  if (!profileFilter && requestedProfile === 'active') profiles = profiles.filter((p) => !isInactiveProfile(p.name));

  if (scope === 'all' || scope === 'profiles') {
    for (const p of profiles) {
      if (profileFilter && p.name !== profileFilter) continue;
      stats.profiles += 1;
      analyzeProfile(ctx, p);
    }
    // agent 平面：home 补丁（MCP/行引用）、agent 预设、技能库 —— 与具体 profile 无关，总是审查
    analyzeHomePatch(ctx);
    analyzePresets(ctx);
    analyzeSkills(ctx);
    analyzeLegacyPlugins(ctx);
    analyzeAgentContentFiles(ctx);
  }
  if ((scope === 'all' || scope === 'state') && !profileFilter) {
    analyzeStateJson(ctx);
  }

  if (opts.deep) await runSyntaxChecks(ctx);

  if ((!env.yaml || !env.semver) && scope !== 'state') {
    add({
      rule: 'audit-capability-degraded', severity: 'info', profile: 'host', target: 'host', key: 'libs',
      title: '部分审计能力降级', detail: (env.libWarnings || []).join('；') || '宿主 js-yaml / semver 不可用',
    });
  }

  findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
    || String(a.profile || '').localeCompare(String(b.profile || ''))
    || String(a.rule).localeCompare(String(b.rule))
    || String(a.target).localeCompare(String(b.target)));

  const summary = { total: findings.length, bySeverity: {}, repairable: 0 };
  for (const f of findings) {
    summary.bySeverity[f.severity] = (summary.bySeverity[f.severity] || 0) + 1;
    if (f.repair) summary.repairable += 1;
  }
  return { findings, summary, stats };
}

function analyzeProfile(ctx, p) {
  const { env, add } = ctx;
  const pkgPath = path.join(p.dir, 'package.json');
  const ymlPath = path.join(p.dir, 'cordis.patch.yml');
  const compatPath = path.join(p.dir, 'compatibility.json');

  // ---- compatibility.json（先读，供 engines 判断豁免）
  let compatMap = {};
  const ci = readJsonInfo(compatPath);
  if (ci.raw) {
    if (ci.bom && ci.ok) {
      add({
        rule: 'json-bom', severity: 'low', profile: p.name, target: compatPath, key: 'bom',
        title: 'JSON 文件带 UTF-8 BOM', detail: '带 BOM 的 JSON 在严格解析器中会失败',
        evidence: { bytes: ci.size }, repair: { rule: 'strip-bom', risk: 'low', params: { file: compatPath }, description: '移除 UTF-8 BOM，保留其余字节' },
      });
    }
    if (!ci.ok) {
      const bak = findValidBackup(compatPath, (t) => JSON.parse(t));
      add({
        rule: 'compat-json-invalid', severity: 'medium', profile: p.name, target: compatPath,
        title: 'compatibility.json 解析失败', detail: ci.error, evidence: { error: ci.error, bytes: ci.size },
        repair: bak ? {
          rule: 'restore-json-from-backup', risk: 'medium', params: { file: compatPath, backup: bak.path },
          description: `用有效备份 ${path.basename(bak.path)} 恢复 compatibility.json`,
        } : undefined,
      });
    } else if (ci.value && typeof ci.value === 'object') {
      compatMap = ci.value;
      if (env.hostVersion) {
        const stale = Object.entries(compatMap)
          .filter(([, v]) => Array.isArray(v) && !v.includes(env.hostVersion))
          .map(([k]) => k);
        if (stale.length > 0) {
          add({
            rule: 'compat-exemption-stale', severity: 'info', profile: p.name, target: compatPath, key: 'stale',
            title: '存在不对应本宿主版本的旧兼容豁免',
            detail: `${stale.length} 条豁免不含当前宿主 ${env.hostVersion}；当前无害，可清理（保留含当前宿主的条目，写前备份，可回滚）`,
            evidence: { count: stale.length, sample: stale.slice(0, 8) },
            repair: {
              rule: 'prune-compat-exemption', risk: 'low', policyConfirmable: true,
              params: { file: compatPath, hostVersion: env.hostVersion },
              description: `从 compatibility.json 删除不含 ${env.hostVersion} 的旧豁免条目（其余字段原样保留）`,
            },
          });
        }
      }
    }
  }

  // ---- package.json
  const pj = readJsonInfo(pkgPath);
  if (!pj.raw) {
    add({
      rule: 'profile-package-missing', severity: 'critical', profile: p.name, target: pkgPath,
      title: 'profile 缺少 package.json', detail: pj.error || '文件不存在',
    });
  } else if (!pj.ok) {
    const bak = findValidBackup(pkgPath, (t) => JSON.parse(t));
    add({
      rule: 'profile-json-invalid', severity: 'critical', profile: p.name, target: pkgPath,
      title: 'profile package.json 解析失败（profile 无法正常组装）', detail: pj.error,
      evidence: { error: pj.error, bytes: pj.size, bom: pj.bom },
      repair: bak ? {
        rule: 'restore-json-from-backup', risk: 'medium', params: { file: pkgPath, backup: bak.path },
        description: `用最近可解析的备份 ${path.basename(bak.path)} 恢复 profile package.json（会先备份当前文件）`,
      } : undefined,
    });
  } else {
    if (pj.bom) {
      add({
        rule: 'json-bom', severity: 'low', profile: p.name, target: pkgPath, key: 'bom',
        title: 'profile package.json 带 UTF-8 BOM', detail: '严格 JSON 解析器会拒绝 BOM，可能导致 profile 读取异常',
        evidence: { bytes: pj.size }, repair: { rule: 'strip-bom', risk: 'low', params: { file: pkgPath }, description: '移除 UTF-8 BOM，保留其余字节' },
      });
    }
    analyzeProfilePackage(ctx, p, pkgPath, pj.value, compatMap);
  }

  // ---- cordis.patch.yml
  const raw = readBuffer(ymlPath);
  if (raw.ok) {
    const bom = bufferHasBom(raw.buf);
    const stripped = stripBom(raw.buf.toString('utf8'));
    if (!env.yaml) {
      ctx.warnedYaml = true;
    } else {
      let doc; let ok = true; let err = null;
      try { doc = env.yaml.load(stripped); } catch (e) { ok = false; err = errMessage(e); }
      if (!ok) {
        const bak = findValidBackup(ymlPath, (t) => {
          const d = env.yaml.load(t);
          if (!Array.isArray(d)) throw new Error('备份顶层不是数组');
        });
        add({
          rule: 'patch-yaml-invalid', severity: 'critical', profile: p.name, target: ymlPath,
          title: 'profile 补丁 cordis.patch.yml 解析失败（profile 组装会中断）', detail: err,
          evidence: { error: err, bytes: raw.size },
          repair: bak ? {
            rule: 'restore-patch-from-backup', risk: 'medium', params: { file: ymlPath, backup: bak.path },
            description: `用最近可解析的备份 ${path.basename(bak.path)} 恢复 cordis.patch.yml（会先备份当前文件）`,
          } : undefined,
        });
      } else {
        ctx.stats.patchesParsed += 1;
        if (bom) {
          add({
            rule: 'yaml-bom', severity: 'low', profile: p.name, target: ymlPath, key: 'bom',
            title: 'YAML 补丁带 UTF-8 BOM', detail: '部分 YAML 工具对 BOM 敏感，移除更稳妥',
            evidence: { bytes: raw.size }, repair: { rule: 'strip-bom', risk: 'low', params: { file: ymlPath }, description: '移除 UTF-8 BOM，保留其余内容' },
          });
        }
        if (!Array.isArray(doc)) {
          add({
            rule: 'patch-not-array', severity: 'medium', profile: p.name, target: ymlPath,
            title: 'cordis.patch.yml 顶层不是数组', detail: 'Loader 期望顶层是补丁条目数组', evidence: { type: typeof doc },
          });
        } else {
          ctx.stats.patchEntries += doc.length;
          validatePatchRows(ctx, { file: ymlPath, doc, profile: p.name, source: p.name, kind: 'profile' });
        }
      }
    }
  }
}

/* =================== agent 平面：home 补丁 / 预设 / 技能 =================== */

function flattenRows(list, out = [], inserted = false) {
  for (const item of Array.isArray(list) ? list : []) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    if (Array.isArray(item.insert)) { flattenRows(item.insert, out, true); continue; }
    if (typeof item.id === 'string' || typeof item.name === 'string') {
      // inserted=true 才是真正会被装载的新行；false 是覆盖已有行的 patch（可能只是已删插件留下的无害覆盖）
      out.push({ row: item, inserted });
      if (item.group === true && Array.isArray(item.config)) flattenRows(item.config, out, inserted);
    }
  }
  return out;
}

function packageBaseName(spec) {
  const parts = String(spec).split('/');
  if (spec.startsWith('@')) return parts.slice(0, 2).join('/');
  return parts[0];
}

function profileRequireList(ctx) {
  if (ctx.profileRequires) return ctx.profileRequires;
  const list = [];
  if (ctx.env.dshRoot) { try { list.push(createRequire(path.join(ctx.env.dshRoot, 'package.json'))); } catch { /* ignore */ } }
  for (const p of discoverProfiles(ctx.env.profilesDir)) {
    try { list.push(createRequire(path.join(p.dir, 'package.json'))); } catch { /* ignore */ }
  }
  ctx.profileRequires = list;
  return list;
}

/** 包名/相对路径是否可解析（宿主安装 + 任一 profile 的 node_modules）。结果按包名缓存。 */
function isResolvableName(ctx, name, baseDir) {
  if (typeof name !== 'string' || !name.trim()) return true;
  if (name.startsWith('cordis:')) return true;
  if (name.startsWith('.') || name.startsWith('/') || path.isAbsolute(name)) {
    const p = path.resolve(baseDir || ctx.env.dshHome, name);
    return fs.existsSync(p) || fs.existsSync(`${p}.js`) || fs.existsSync(`${p}.mjs`) || fs.existsSync(`${p}.cjs`);
  }
  const base = packageBaseName(name);
  if (ctx.pkgCache.has(base)) return ctx.pkgCache.get(base);
  let ok = false;
  for (const p of discoverProfiles(ctx.env.profilesDir)) {
    const direct = path.join(p.dir, 'node_modules', ...base.split('/'));
    if (fs.existsSync(direct)) { ok = true; break; }
  }
  if (!ok) {
    for (const req of profileRequireList(ctx)) {
      try { if (dirFromRequire(req, base)) { ok = true; break; } } catch { /* ignore */ }
    }
  }
  ctx.pkgCache.set(base, ok);
  return ok;
}

function commandOnPath(cmd, env) {
  if (typeof cmd !== 'string' || !cmd.trim()) return false;
  if (path.isAbsolute(cmd) || cmd.includes('/') || cmd.includes('\\')) {
    const cands = [cmd, path.resolve(env.dshHome, cmd)];
    return cands.some((c) => { try { return fs.existsSync(c); } catch { return false; } });
  }
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = String(process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean);
  for (const d of dirs) {
    for (const ext of ['', ...exts, ...exts.map((e) => e.toLowerCase())]) {
      try { if (fs.existsSync(path.join(d, cmd + ext))) return true; } catch { /* ignore */ }
    }
  }
  return false;
}

function mcpProblems(row, env, file) {
  const cfg = row && row.config;
  const out = [];
  if (!cfg || typeof cfg !== 'object') return [{ rule: 'mcp-config-missing', severity: 'high', msg: 'MCP 补丁行缺少 config' }];
  if (typeof cfg.serverName !== 'string' || !cfg.serverName.trim()) out.push({ rule: 'mcp-server-name-missing', severity: 'medium', msg: 'MCP 行缺少 config.serverName' });
  const transport = String(cfg.transport || 'stdio').toLowerCase();
  if (transport === 'stdio' || cfg.command) {
    const cmd = cfg.command;
    if (typeof cmd !== 'string' || !cmd.trim()) out.push({ rule: 'mcp-command-missing', severity: 'high', msg: 'stdio MCP 行缺少 config.command' });
    else if (!commandOnPath(cmd, env)) out.push({ rule: 'mcp-command-missing', severity: 'high', msg: `MCP 启动命令在 PATH 与文件系统中都找不到: ${cmd}` });
    for (const a of (Array.isArray(cfg.args) ? cfg.args : [])) {
      if (typeof a !== 'string') continue;
      if (a.startsWith('-')) continue;
      const looksPath = path.isAbsolute(a) || a.includes('/') || a.includes('\\') || /\.(js|cjs|mjs|py|ps1|exe|cmd|bat|json)$/i.test(a);
      if (!looksPath) continue;
      const cands = [path.resolve(path.dirname(file), a), path.resolve(env.dshHome, a)];
      if (typeof cfg.cwd === 'string' && cfg.cwd) cands.push(path.resolve(cfg.cwd, a));
      let exists = false;
      for (const c of cands) { try { if (fs.existsSync(c)) { exists = true; break; } } catch { /* ignore */ } }
      if (!exists) { out.push({ rule: 'mcp-script-missing', severity: 'high', msg: `MCP 启动参数引用的文件不存在: ${a}` }); break; }
    }
  } else if (transport.includes('http') || transport === 'sse' || cfg.url) {
    if (typeof cfg.url !== 'string' || !cfg.url) out.push({ rule: 'mcp-url-missing', severity: 'medium', msg: '远程 MCP 行缺少 config.url' });
    else { try { new URL(cfg.url); } catch { out.push({ rule: 'mcp-url-invalid', severity: 'medium', msg: `MCP url 不合法: ${cfg.url}` }); } }
  }
  return out;
}

function validatePatchRows(ctx, { file, doc, profile, source, kind }) {
  const { env, add, stats } = ctx;
  const rows = flattenRows(doc);
  const mcpNames = new Map();
  // 同一 id 的多条行按 Loader 语义合并且后者覆盖前者：只审查最终生效的那条
  const lastById = new Map();
  for (const ent of rows) {
    const r = ent && ent.row;
    if (r && typeof r.id === 'string' && r.id) lastById.set(r.id, r);
  }
  for (const entry of rows) {
    const row = entry.row;
    if (!row || typeof row !== 'object') continue;
    // patch 文件里只有 insert 下的行是真正被新装载的；覆盖行（无 insert 包裹）可能只是已删插件残留的无害覆盖
    if (kind !== 'preset' && entry.inserted !== true) continue;
    const rowId = typeof row.id === 'string' && row.id ? row.id : null;
    const effective = rowId ? lastById.get(rowId) : row;
    if (rowId && effective !== row) continue; // 被后续同 id 行覆盖，不重复审查旧行
    const effRow = effective || row;
    const disabledy = effRow.disabled === true || (effRow.disabled && typeof effRow.disabled === 'object');
    if (disabledy) continue;
    const label = `${source}:${rowId || row.name || 'row'}`;
    const missingRule = kind === 'home' ? 'home-patch-row-missing-package' : kind === 'preset' ? 'preset-plugin-missing' : 'patch-row-missing-package';

    if (typeof row.name === 'string' && row.name.trim()) {
      if (!isResolvableName(ctx, row.name, path.dirname(file))) {
        const title = kind === 'preset' ? '预设引用了未安装的插件（会变 registered-broken）'
          : kind === 'home' ? 'home 补丁行引用了未安装的插件' : 'profile 补丁行引用了未安装的插件';
        add({
          rule: missingRule, severity: 'high', profile, target: label, key: rowId || row.name, title,
          detail: `${label} → ${row.name} 在任何 profile/node_modules 与宿主安装中都解析不到`,
          evidence: { rowId, name: row.name, file, source },
          repair: rowId ? {
            rule: 'disable-patch-row', risk: 'medium', policyConfirmable: true, params: { file, rowId },
            description: `在 ${path.basename(file)} 末尾追加覆盖行 id=${rowId} disabled: true（保留原行与注释，可回滚）`,
          } : undefined,
        });
      } else {
        stats.patchRowsChecked += 1;
      }
    }

    const cfg = row.config;
    const isMcp = (typeof row.name === 'string' && row.name.includes('dsh-mcp-client')) || (cfg && typeof cfg === 'object' && ('command' in cfg || 'url' in cfg || 'serverName' in cfg) && ('transport' in cfg || 'command' in cfg || 'url' in cfg));
    if (isMcp) {
      stats.mcpRowsChecked += 1;
      for (const prob of mcpProblems(row, env, file)) {
        add({
          rule: prob.rule, severity: prob.severity, profile, target: label, key: `${rowId || row.name}:${prob.rule}`,
          title: 'MCP 连接器配置失效（启动会报错/工具不出现）', detail: prob.msg,
          evidence: { rowId, serverName: cfg && cfg.serverName, file, source },
          repair: rowId ? {
            rule: 'disable-patch-row', risk: 'medium', policyConfirmable: true, params: { file, rowId },
            description: `在 ${path.basename(file)} 末尾追加覆盖行 id=${rowId} disabled: true（保留原行与注释，可回滚）`,
          } : undefined,
        });
      }
      if (cfg && typeof cfg.serverName === 'string' && cfg.serverName.trim()) {
        const sn = cfg.serverName.trim();
        if (mcpNames.has(sn)) {
          add({
            rule: 'mcp-server-duplicate', severity: 'medium', profile, target: label, key: `${sn}:${rowId || row.name}`,
            title: '同一补丁文件内出现重复的 MCP serverName', detail: `serverName="${sn}" 已由 ${mcpNames.get(sn)} 提供，重复注册会产生重名工具/告警`,
            evidence: { serverName: sn, rowId, firstRow: mcpNames.get(sn) },
            repair: rowId ? {
              rule: 'disable-patch-row', risk: 'medium', policyConfirmable: true, params: { file, rowId },
              description: `禁用后出现的重复行 ${rowId}（保留先出现的那个）`,
            } : undefined,
          });
        } else mcpNames.set(sn, rowId || row.name || 'row');
      }
    }
  }
}

function analyzeHomePatch(ctx) {
  const { env, add, stats } = ctx;
  const file = path.join(env.dshHome, 'cordis.patch.yml');
  const raw = readBuffer(file);
  if (!raw.ok) return; // 没有 home 补丁是正常状态
  const bom = bufferHasBom(raw.buf);
  const stripped = stripBom(raw.buf.toString('utf8'));
  if (!env.yaml) { ctx.warnedYaml = true; return; }
  let doc; let ok = true; let err = null;
  try { doc = env.yaml.load(stripped); } catch (e) { ok = false; err = errMessage(e); }
  if (!ok) {
    const bak = findValidBackup(file, (t) => { const d = env.yaml.load(t); if (!Array.isArray(d)) throw new Error('not array'); });
    add({
      rule: 'home-patch-yaml-invalid', severity: 'critical', profile: 'home', target: file, key: 'yaml',
      title: 'home 级 cordis.patch.yml 解析失败（影响所有 profile 的组装）', detail: err,
      evidence: { error: err, bytes: raw.size },
      repair: bak ? {
        rule: 'restore-patch-from-backup', risk: 'medium', policyConfirmable: true, params: { file, backup: bak.path },
        description: `用最近可解析的备份 ${path.basename(bak.path)} 恢复 home 补丁（先备份当前损坏文件）`,
      } : undefined,
    });
    return;
  }
  if (bom) {
    add({
      rule: 'yaml-bom', severity: 'low', profile: 'home', target: file, key: 'bom', title: 'home 补丁 YAML 带 UTF-8 BOM',
      detail: '部分 YAML 工具对 BOM 敏感', evidence: { bytes: raw.size },
      repair: { rule: 'strip-bom', risk: 'low', params: { file }, description: '移除 UTF-8 BOM，保留其余内容' },
    });
  }
  if (!Array.isArray(doc)) {
    add({ rule: 'home-patch-not-array', severity: 'medium', profile: 'home', target: file, key: 'type', title: 'home 补丁顶层不是数组', detail: 'Loader 期望顶层是补丁条目数组' });
    return;
  }
  stats.homePatchRows += doc.length;
  validatePatchRows(ctx, { file, doc, profile: 'home', source: 'home', kind: 'home' });
}

function analyzePresets(ctx) {
  const { env, add, stats } = ctx;
  const root = path.join(env.dshHome, '.agent-presets');
  if (!fs.existsSync(root)) return;
  for (const ent of safeReaddir(root)) {
    if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
    const dir = path.join(root, ent.name);
    let realDir;
    try { realDir = fs.realpathSync.native(dir); } catch {
      add({ rule: 'preset-symlink-broken', severity: 'medium', profile: 'agent', target: dir, key: 'broken', title: '预设目录是悬空符号链接', detail: `${dir} 指向的目录不存在` });
      continue;
    }
    let st; try { st = fs.statSync(realDir); } catch { continue; }
    if (!st.isDirectory()) continue;
    stats.presets += 1;
    const presetYml = path.join(realDir, 'preset.yml');
    const agentYml = path.join(realDir, 'agent.cordis.yml');
    const presetRaw = readBuffer(presetYml);
    if (!presetRaw.ok) {
      add({ rule: 'preset-manifest-missing', severity: 'low', profile: 'agent', target: dir, key: 'no-preset-yml', title: '预设目录缺少 preset.yml（不会注册，可能已停用或未完成）', detail: dir });
      continue;
    }
    if (env.yaml) {
      let doc = null; let reason = null;
      try { doc = env.yaml.load(stripBom(presetRaw.buf.toString('utf8'))); } catch (e) { reason = `preset.yml 解析失败: ${errMessage(e)}`; }
      if (!reason) {
        if (!doc || typeof doc !== 'object' || Array.isArray(doc)) reason = 'preset.yml 顶层不是映射';
        else if (typeof doc.name !== 'string' || !doc.name.trim()) reason = 'preset.yml 缺少 name';
      }
      if (reason) {
        add({
          rule: 'preset-invalid', severity: 'high', profile: 'agent', target: presetYml, key: 'invalid', title: 'agent 预设清单无效（预设注册会报错）', detail: `${ent.name}: ${reason}`,
          evidence: { preset: ent.name, reason, file: presetYml },
          repair: { rule: 'quarantine-preset', risk: 'medium', policyConfirmable: true, params: { file: presetYml }, description: '移除 preset.yml（原件入备份区），使损坏预设不再注册；回滚可恢复' },
        });
        continue;
      }
    }
    const agentRaw = readBuffer(agentYml);
    if (!agentRaw.ok) {
      add({
        rule: 'preset-agent-missing', severity: 'high', profile: 'agent', target: agentYml, key: 'missing', title: 'agent 预设缺少 agent.cordis.yml', detail: `${ent.name} 缺少预设定义文件`,
        evidence: { preset: ent.name, file: agentYml },
        repair: { rule: 'quarantine-preset', risk: 'medium', policyConfirmable: true, params: { file: presetYml }, description: '移除 preset.yml（原件入备份区）使该预设不再注册；回滚可恢复' },
      });
      continue;
    }
    if (!env.yaml) { ctx.warnedYaml = true; continue; }
    const bom = bufferHasBom(agentRaw.buf);
    const text = stripBom(agentRaw.buf.toString('utf8'));
    let doc; let err = null;
    try { doc = env.yaml.load(text); } catch (e) { err = errMessage(e); }
    if (err || !Array.isArray(doc)) {
      add({
        rule: 'preset-agent-yaml-invalid', severity: 'high', profile: 'agent', target: agentYml, key: 'yaml', title: 'agent 预设定义解析失败（预设会注册失败）',
        detail: err || 'agent.cordis.yml 顶层不是数组', evidence: { preset: ent.name, error: err, file: agentYml },
        repair: { rule: 'quarantine-preset', risk: 'medium', policyConfirmable: true, params: { file: presetYml }, description: '移除 preset.yml（原件入备份区）使该预设不再注册；回滚可恢复' },
      });
      continue;
    }
    if (bom) {
      add({
        rule: 'yaml-bom', severity: 'low', profile: 'agent', target: agentYml, key: 'bom', title: '预设定义 YAML 带 UTF-8 BOM', detail: `${ent.name}/agent.cordis.yml`,
        evidence: { bytes: agentRaw.size },
        repair: { rule: 'strip-bom', risk: 'low', params: { file: agentYml }, description: '移除 UTF-8 BOM，保留其余内容' },
      });
    }
    validatePatchRows(ctx, { file: agentYml, doc, profile: 'agent', source: `preset:${ent.name}`, kind: 'preset' });
  }
}

function parseSkillFrontmatter(ctx, text) {
  const m = /^---\s*\r?\n([\s\S]*?)\r?\n---\s*(?:\r?\n|$)/.exec(text);
  if (!m) return { ok: false, reason: '缺少 YAML frontmatter（文件必须以 --- 开头并以 --- 结束头部）' };
  if (!ctx.env.yaml) {
    if (!/^\s*name\s*:\s*\S+/m.test(m[1])) return { ok: false, reason: 'frontmatter 缺少 name' };
    if (!/^\s*description\s*:\s*\S+/m.test(m[1])) return { ok: false, reason: 'frontmatter 缺少 description' };
    return { ok: true, data: null };
  }
  let fm;
  try { fm = ctx.env.yaml.load(m[1]); } catch (e) { return { ok: false, reason: `frontmatter YAML 解析失败: ${errMessage(e)}` }; }
  if (!fm || typeof fm !== 'object' || Array.isArray(fm)) return { ok: false, reason: 'frontmatter 不是映射' };
  if (typeof fm.name !== 'string' || !fm.name.trim()) return { ok: false, reason: 'frontmatter 缺少 name' };
  if (typeof fm.description !== 'string' || !fm.description.trim()) return { ok: false, reason: 'frontmatter 缺少 description' };
  return { ok: true, data: fm };
}

function analyzeSkills(ctx) {
  const { env, add, stats } = ctx;
  const roots = [path.join(env.dshHome, 'skills'), path.join(env.homeDir, '.agents', 'skills'), ...(env.extraSkillDirs || [])];
  const visited = new Set();
  const nameOwners = new Map();
  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    for (const ent of safeReaddir(root)) {
      const full = path.join(root, ent.name);
      let lst; try { lst = fs.lstatSync(full); } catch { continue; }
      let realDir;
      if (lst.isSymbolicLink()) {
        try { realDir = fs.realpathSync.native(full); } catch {
          stats.skillBrokenLinks += 1;
          let target = null; try { target = fs.readlinkSync(full); } catch { /* ignore */ }
          add({
            rule: 'skill-symlink-broken', severity: 'medium', profile: 'agent', target: full, key: 'broken-link',
            title: '技能库中存在悬空符号链接（目标目录已不存在）',
            detail: `${full} 指向的目录不存在（删除技能后遗留的链接），会让技能扫描报错或告警`,
            evidence: { link: full, target },
            repair: { rule: 'remove-broken-symlink', risk: 'medium', policyConfirmable: true, params: { link: full }, description: '移除悬空的技能符号链接（回滚可重建）' },
          });
          continue;
        }
        let st; try { st = fs.statSync(realDir); } catch { continue; }
        if (!st.isDirectory()) continue;
      } else if (lst.isDirectory()) {
        try { realDir = fs.realpathSync.native(full); } catch { continue; }
      } else continue;
      if (visited.has(realDir)) continue;
      visited.add(realDir);
      const skillMd = path.join(realDir, 'SKILL.md');
      const mdRaw = readBuffer(skillMd);
      if (!mdRaw.ok) {
        if (!ent.name.startsWith('.')) {
          add({ rule: 'skill-dir-without-manifest', severity: 'info', profile: 'agent', target: realDir, key: 'no-manifest', title: '技能目录缺少 SKILL.md（不会被发现）', detail: realDir });
        }
        continue;
      }
      stats.skills += 1;
      if (mdRaw.size > 1024 * 1024) continue;
      const text = stripBom(mdRaw.buf.toString('utf8'));
      const parsed = parseSkillFrontmatter(ctx, text);
      if (!parsed.ok) {
        add({
          rule: 'skill-manifest-invalid', severity: 'high', profile: 'agent', target: skillMd, key: 'invalid',
          title: '技能 SKILL.md 清单无效（加载该技能会报错）', detail: `${ent.name}: ${parsed.reason}`,
          evidence: { skill: ent.name, reason: parsed.reason, file: skillMd },
          repair: { rule: 'quarantine-skill', risk: 'medium', policyConfirmable: true, params: { file: skillMd }, description: '隔离损坏的技能清单（移入备份区），让该技能不再进入目录；修好 manifest 后可回滚恢复' },
        });
        continue;
      }
      if (parsed.data && typeof parsed.data.name === 'string') {
        const key = parsed.data.name.trim();
        if (nameOwners.has(key)) {
          add({
            rule: 'skill-name-duplicate', severity: 'medium', profile: 'agent', target: skillMd, key: `dup:${key}`,
            title: '技能名重复（同名技能可能互相覆盖/目录展示歧义）', detail: `name="${key}" 同时出现在 ${nameOwners.get(key)} 与 ${skillMd}；交由人工决定保留哪个`,
            evidence: { name: key, first: nameOwners.get(key), second: skillMd },
          });
        } else nameOwners.set(key, skillMd);
      }
    }
  }
}

function analyzeProfilePackage(ctx, p, pkgPath, pkg, compatMap) {
  const { env, add, opts } = ctx;
  const bundleList = pkg && pkg.dsh && pkg.dsh.profile ? pkg.dsh.profile.bundles : undefined;
  let bundles = [];
  if (bundleList !== undefined && !Array.isArray(bundleList)) {
    add({
      rule: 'bundles-not-array', severity: 'medium', profile: p.name, target: pkgPath, key: 'bundles-type',
      title: 'dsh.profile.bundles 不是数组', detail: 'Loader 无法从该字段读取 bundle 列表，需人工核对',
    });
  } else if (Array.isArray(bundleList)) {
    bundles = bundleList.filter((b) => typeof b === 'string');
    ctx.stats.bundlesTotal += bundles.length;
    const seen = new Set();
    const dups = [];
    const unique = [];
    for (const b of bundles) {
      if (seen.has(b)) dups.push(b); else { seen.add(b); unique.push(b); }
    }
    if (dups.length > 0) {
      add({
        rule: 'duplicate-bundle', severity: 'low', profile: p.name, target: pkgPath, key: 'dup-bundles',
        title: 'dsh.profile.bundles 存在重复条目', detail: `重复: ${[...new Set(dups)].join(', ')}`,
        evidence: { duplicates: [...new Set(dups)] },
        repair: {
          rule: 'dedupe-bundles', risk: 'low', params: { file: pkgPath },
          description: '去除 bundles 重复项，保留首次出现的顺序，其余字段不变',
        },
      });
    }

    for (const name of unique) {
      ctx.stats.bundlesChecked += 1;
      if (!name.startsWith('@deepseek-ai/')) ctx.stats.thirdParty += 1;
      const res = resolveBundleDir(env, p.dir, name);
      if (!res) {
        add({
          rule: 'bundle-missing', severity: 'high', profile: p.name, target: `${p.name}:${name}`,
          title: 'bundle 已列入 profile 但找不到安装包', detail: `${p.name} → ${name}（profile/node_modules 与宿主安装均未解析到 package.json）`,
          evidence: { bundle: name, profile: p.name },
          repair: {
            rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: pkgPath, bundle: name },
            description: `从 ${p.name} 的 dsh.profile.bundles 移除 ${name}（包与依赖声明保留，可回滚或重装恢复）`,
          },
        });
        continue;
      }
      ctx.stats.bundlesResolved += 1;
      const info = readJsonInfo(path.join(res.dir, 'package.json'));
      if (!info.ok) {
        add({
          rule: 'bundle-package-invalid', severity: 'high', profile: p.name, target: `${p.name}:${name}`,
          title: 'bundle 的 package.json 缺失或解析失败', detail: info.error || '未找到 package.json',
          evidence: { bundle: name, dir: res.dir },
          repair: {
            rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: pkgPath, bundle: name },
            description: `停用解析失败的 bundle：从 ${p.name} 的 bundles 移除 ${name}`,
          },
        });
        continue;
      }
      const bp = info.value || {};
      checkEngines(ctx, p, pkgPath, name, bp, compatMap);
      checkEntry(ctx, p, pkgPath, name, bp, res.dir, info);
      checkBundlePatch(ctx, p, pkgPath, name, bp, res.dir);
    }
  }

  // 依赖链接体检：只报告不在 bundles 里的断链（在 bundles 里的已由 bundle-missing 覆盖）
  if (pkg && pkg.dependencies && typeof pkg.dependencies === 'object') {
    const bundleSet = new Set(bundles);
    for (const [dep, spec] of Object.entries(pkg.dependencies)) {
      if (typeof spec !== 'string') continue;
      let target = null;
      if (spec.startsWith('link:')) target = path.resolve(p.dir, spec.slice(5));
      else if (spec.startsWith('file:')) target = path.resolve(p.dir, spec.slice(5));
      if (!target) continue;
      if (fs.existsSync(target)) continue;
      if (bundleSet.has(dep)) continue;
      add({
        rule: 'dependency-path-missing', severity: 'low', profile: p.name, target: `${p.name}:dep:${dep}`, key: 'dep-missing',
        title: '未启用的依赖路径不存在', detail: `${dep} 声明为 ${spec}，目标不存在（不在 bundles 中，当前不影响启动）`,
        evidence: { dependency: dep, spec, target },
      });
    }
  }
}

function checkEngines(ctx, p, pkgPath, name, bp, compatMap) {
  const { env, add } = ctx;
  const range = bp && bp.engines && bp.engines.dsh;
  if (typeof range !== 'string' || !range.trim()) return;
  if (!env.hostVersion || !env.semver) {
    if (!env.semver) ctx.warnedSemver = true;
    return;
  }
  let satisfied = false; let badRange = null;
  try { satisfied = env.semver.satisfies(env.hostVersion, range, { includePrerelease: true }); }
  catch (e) { badRange = errMessage(e); }
  if (satisfied) return;
  const version = (bp && bp.version) || '0.0.0';
  const key = `${name}@${version}`;
  if (!badRange) {
    const ex = compatMap ? compatMap[key] : undefined;
    if (Array.isArray(ex) && ex.includes(env.hostVersion)) {
      add({
        rule: 'compat-exempted', severity: 'info', profile: p.name, target: key, key: 'exempt',
        title: '插件版本范围不含当前宿主，但已登记兼容豁免',
        detail: `${name} engines.dsh="${range}"，宿主 ${env.hostVersion}；compatibility.json 中 ${key} 含当前版本`,
        evidence: { bundle: name, version, engine: range, host: env.hostVersion },
      });
      return;
    }
  }
  add({
    rule: 'engine-mismatch', severity: 'medium', profile: p.name, target: `${p.name}:${key}`,
    title: badRange ? '插件 engines.dsh 不是合法 semver 范围' : '插件声明的 DSH 版本范围不含当前宿主',
    detail: badRange ? `${name} engines.dsh="${range}" 解析失败: ${badRange}`
      : `${name} engines.dsh="${range}"，当前宿主 ${env.hostVersion}，且 compatibility.json 无豁免`,
    evidence: { bundle: name, version, engine: range, host: env.hostVersion },
    repair: {
      rule: 'remove-bundle-ref', risk: 'medium', params: { file: pkgPath, bundle: name },
      description: `保守处置：从 ${p.name} 的 bundles 移除 ${name} 以维持稳定（包保留，可回滚）`,
    },
  });
}

function checkEntry(ctx, p, pkgPath, name, bp, pkgDir) {
  const { add } = ctx;
  const explicit = pickExportTarget(bp && bp.exports) || (bp && typeof bp.main === 'string' ? bp.main : null);
  const cands = entryCandidates(pkgDir, bp);
  const first = cands[0];
  if (!first) return;
  let exists = false;
  try { exists = fs.statSync(first).isFile(); } catch { /* missing */ }
  if (!exists) {
    if (explicit) {
      add({
        rule: 'bundle-entry-missing', severity: 'high', profile: p.name, target: `${p.name}:${name}`,
        title: '插件入口文件不存在', detail: `${name} 声明的入口 ${path.relative(pkgDir, first)} 不存在`,
        evidence: { bundle: name, dir: pkgDir, entry: first },
        repair: {
          rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: pkgPath, bundle: name },
          description: `停用入口缺失的插件：从 ${p.name} 的 bundles 移除 ${name}`,
        },
      });
    } else {
      add({
        rule: 'bundle-entry-undeclared', severity: 'info', profile: p.name, target: `${p.name}:${name}`,
        title: '插件未声明入口且默认 index.js 不存在', detail: `${name} 可能只通过 exports 子路径加载，仅供参考`,
        evidence: { bundle: name, dir: pkgDir },
      });
    }
    return;
  }
  if (/\.(js|cjs|mjs)$/i.test(first)) {
    ctx.syntaxTargets.push({ profile: p.name, pkgPath, bundle: name, dir: pkgDir, file: first });
  }
}

function checkBundlePatch(ctx, p, pkgPath, name, bp, pkgDir) {
  const { env, add } = ctx;
  const rel = bp && bp.dsh && bp.dsh.bundle && bp.dsh.bundle.patch;
  if (typeof rel !== 'string') return;
  const patchPath = path.resolve(pkgDir, rel);
  const raw = readBuffer(patchPath);
  if (!raw.ok) {
    add({
      rule: 'bundle-patch-missing', severity: 'high', profile: p.name, target: `${p.name}:${name}`,
      title: 'bundle 声明的 cordis 补丁文件不存在', detail: `${name} dsh.bundle.patch="${rel}" → ${patchPath}`,
      evidence: { bundle: name, dir: pkgDir, patch: patchPath },
      repair: {
        rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: pkgPath, bundle: name },
        description: `停用补丁缺失的插件：从 ${p.name} 的 bundles 移除 ${name}`,
      },
    });
    return;
  }
  const bom = bufferHasBom(raw.buf);
  const stripped = stripBom(raw.buf.toString('utf8'));
  if (!env.yaml) { ctx.warnedYaml = true; return; }
  let ok = true; let err = null;
  try { env.yaml.load(stripped); } catch (e) { ok = false; err = errMessage(e); }
  if (bom && ok) {
    add({
      rule: 'yaml-bom', severity: 'low', profile: p.name, target: patchPath, key: 'bom',
      title: '插件补丁 YAML 带 UTF-8 BOM', detail: `${name} 的 bundle 补丁含 BOM`,
      evidence: { bundle: name }, repair: { rule: 'strip-bom', risk: 'low', params: { file: patchPath }, description: '移除 UTF-8 BOM，保留其余内容' },
    });
  }
  if (!ok) {
    add({
      rule: 'bundle-patch-invalid', severity: 'medium', profile: p.name, target: `${p.name}:${name}`,
      title: 'bundle 自带的 cordis 补丁 YAML 解析失败', detail: `${name} → ${rel}: ${err}`,
      evidence: { bundle: name, patch: patchPath, error: err },
      repair: {
        rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: pkgPath, bundle: name },
        description: `停用补丁无效的插件：从 ${p.name} 的 bundles 移除 ${name}`,
      },
    });
  } else {
    ctx.stats.bundlePatches += 1;
  }
}

function analyzeStateJson(ctx) {
  const { env, add } = ctx;
  const root = env.dshHome;
  let count = 0;
  const maxFiles = 600;

  const visit = (dir, depth) => {
    if (count >= maxFiles) return;
    for (const ent of safeReaddir(dir)) {
      if (count >= maxFiles) return;
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (depth >= 2 || STATE_SKIP_SUBDIRS.has(ent.name)) continue;
        visit(full, depth + 1);
        continue;
      }
      if (!ent.isFile() || !ent.name.toLowerCase().endsWith('.json')) continue;
      let st; try { st = fs.statSync(full); } catch { continue; }
      if (!st.isFile() || st.size > 2 * 1024 * 1024) continue;
      count += 1;
      const info = readJsonInfo(full);
      if (info.ok && info.bom) {
        add({
          rule: 'json-bom', severity: 'low', target: full, key: 'bom',
          title: 'JSON 配置/状态文件带 UTF-8 BOM', detail: '带 BOM 会让部分 JSON 解析器失败或静默回落默认值；去掉 BOM 后解析正常',
          evidence: { bytes: info.size }, repair: { rule: 'strip-bom', risk: 'low', params: { file: full }, description: '移除 UTF-8 BOM，保留其余字节' },
        });
      } else if (!info.ok && info.raw) {
        let bak = null;
        if (/(config|tuning|settings|preferences|package)\.json$/i.test(ent.name)) {
          bak = findValidBackup(full, (t) => JSON.parse(t));
        }
        add({
          rule: 'json-invalid', severity: 'medium', target: full, key: 'invalid',
          title: 'JSON 文件解析失败', detail: info.error || 'parse error',
          evidence: { error: info.error, bytes: info.size },
          repair: bak ? {
            rule: 'restore-json-from-backup', risk: 'medium', params: { file: full, backup: bak.path },
            description: `用有效备份 ${path.basename(bak.path)} 恢复该配置（会先备份当前文件）`,
          } : undefined,
        });
      }
    }
  };

  for (const ent of safeReaddir(root)) {
    if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
    if (STATE_SKIP_DIRS.has(ent.name)) continue;
    visit(path.join(root, ent.name), 0);
  }
  ctx.stats.stateJsonScanned = count;
}

/** 旧版 ~/.dsh/plugins 清单体检：package.json 合法性与 main 入口存在性。 */
function analyzeLegacyPlugins(ctx) {
  const { env, add, stats } = ctx;
  const root = path.join(env.dshHome, 'plugins');
  for (const ent of safeReaddir(root)) {
    const dir = path.join(root, ent.name);
    let isDir = false;
    try { isDir = fs.statSync(dir).isDirectory(); } catch { continue; }
    if (!isDir) continue;
    const pj = readJsonInfo(path.join(dir, 'package.json'));
    if (!pj.raw) continue;
    stats.legacyPlugins += 1;
    if (!pj.ok) {
      add({
        rule: 'legacy-plugin-manifest-invalid', severity: 'medium', profile: 'legacy', target: path.join(dir, 'package.json'),
        title: '旧版 plugins 目录中的插件 package.json 解析失败', detail: pj.error || '无效 JSON',
        evidence: { dir: ent.name, error: pj.error },
      });
      continue;
    }
    const main = pj.value && typeof pj.value.main === 'string' ? pj.value.main : '';
    if (main && !fs.existsSync(path.resolve(dir, main))) {
      add({
        rule: 'legacy-plugin-entry-missing', severity: 'medium', profile: 'legacy', target: path.join(dir, 'package.json'),
        title: '旧版插件入口文件缺失', detail: `${ent.name} 的 main=${main} 指向的文件不存在`,
        evidence: { dir: ent.name, main },
      });
    }
  }
}

/** 其余 agent 内容文件：prompt-inject.md / AGENTS.md / CLAUDE.md（BOM 检查 + 统计）。 */
/** 文本损坏判据：NUL 字节 = 写入中断/二进制混入；≥3 处 U+FFFD = 编码损坏。 */
function textDamage(text) {
  const nul = text.includes('\u0000');
  const replacement = (text.match(/\uFFFD/g) || []).length;
  return { nul, replacement, damaged: nul || replacement >= 3, empty: text.trim().length === 0 };
}

/**
 * agent 平面内容文件体检：提示词注入、人格、记忆。
 * 这类文件损坏时宿主不会报错、插件也不会崩，只会让 agent 行为悄悄变样（例如注入层被整段跳过），
 * 所以必须独立检测，并在有可用备份时给可回滚的恢复动作。
 */
function analyzeAgentContentFiles(ctx) {
  const { env, add, stats } = ctx;
  const candidates = [
    path.join(env.dshHome, 'prompt-inject.md'),
    path.join(env.dshHome, 'AGENTS.md'),
    path.join(env.dshHome, 'CLAUDE.md'),
    path.join(env.homeDir, '.agents', 'AGENTS.md'),
    path.join(env.dshHome, 'memories', 'MEMORY.md'),
    path.join(env.dshHome, 'memories', 'USER.md'),
  ];
  const soulDir = path.join(env.dshHome, 'soul');
  for (const ent of safeReaddir(soulDir)) {
    if (ent.isFile() && /\.md$/i.test(ent.name)) candidates.push(path.join(soulDir, ent.name));
  }
  for (const file of candidates) {
    const r = readBuffer(file);
    if (!r.ok) continue;
    stats.agentContentFiles += 1;
    const bom = bufferHasBom(r.buf);
    const text = stripBom(r.buf.toString('utf8'));
    const dmg = textDamage(text);
    const mustHaveContent = /(prompt-inject|AGENTS|CLAUDE)\.md$/i.test(file);
    if (dmg.damaged || (mustHaveContent && dmg.empty)) {
      const reason = dmg.nul ? '含 NUL 字节（写入中断或二进制混入）'
        : dmg.replacement >= 3 ? `含 ${dmg.replacement} 处 U+FFFD 替换字符（编码损坏）`
          : '内容为空（注入层会被静默跳过）';
      const backup = findValidBackup(file, (t) => {
        const d = textDamage(t);
        if (d.damaged) throw new Error('backup damaged');
        if (!t.trim()) throw new Error('backup empty');
      });
      add({
        rule: 'agent-content-damaged', severity: dmg.nul ? 'high' : 'medium', profile: 'agent', target: file, key: 'damage',
        title: `agent 内容文件损坏：${path.basename(file)}`,
        detail: `${path.basename(file)} ${reason}；${backup
          ? `找到可用备份 ${path.basename(backup.path)}（${new Date(backup.mtimeMs).toISOString()}），可整体恢复`
          : '未找到可用备份，需人工修复（不会自动改动内容）'}`,
        evidence: { bytes: r.size, nul: dmg.nul, replacement: dmg.replacement, backup: backup ? backup.path : null },
        ...(backup ? {
          repair: {
            rule: 'restore-text-from-backup', risk: 'medium', policyConfirmable: true,
            params: { file, backup: backup.path },
            description: `用 ${path.basename(backup.path)} 覆盖恢复 ${path.basename(file)}（写前自动备份现状，可回滚）`,
          },
        } : {}),
      });
      continue;
    }
    if (bom) {
      add({
        rule: 'agent-content-bom', severity: 'low', profile: 'agent', target: file,
        title: 'agent 内容文件带 UTF-8 BOM', detail: `${path.basename(file)} 以 UTF-8 BOM 开头；部分解析/注入路径对 BOM 敏感`,
        evidence: { bytes: r.size },
        repair: { rule: 'strip-bom', risk: 'low', policyConfirmable: true, params: { file }, description: `移除 ${path.basename(file)} 的 UTF-8 BOM，保留其余内容` },
      });
    }
  }
}

function syntaxCheckFile(file) {
  return new Promise((resolve) => {
    let done = false;
    let stderr = '';
    let child;
    const finish = (r) => { if (!done) { done = true; resolve(r); } };
    try {
      child = spawn(process.execPath, ['--check', file], {
        env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
        windowsHide: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
    } catch (e) { finish({ ok: false, error: errMessage(e) }); return; }
    child.stderr.on('data', (d) => { if (stderr.length < 4000) stderr += String(d); });
    child.on('error', (e) => finish({ ok: false, error: errMessage(e) }));
    child.on('close', (code) => finish(code === 0 ? { ok: true } : { ok: false, error: stderr.trim().slice(0, 500) || `exit ${code}` }));
    const timer = setTimeout(() => { try { child.kill(); } catch { /* ignore */ } finish({ ok: false, error: 'timeout' }); }, 10000);
    if (timer.unref) timer.unref();
    child.on('close', () => clearTimeout(timer));
  });
}

/** 宿主是否真的提供某个包（宿主 node_modules 下有该包的 package.json）。 */
export function hostHasPackage(hostRoot, spec) {
  if (!hostRoot || !spec) return false;
  try { return fs.existsSync(path.join(hostRoot, 'node_modules', spec, 'package.json')); } catch { return false; }
}

/**
 * 真实 import 冒烟：用宿主同款 Node（ELECTRON_RUN_AS_NODE）实际加载入口。
 * 关键：第三方插件 import 宿主内置包（@deepseek-ai/*）在宿主进程里是可解析的，孤立子进程默认不行。
 * 必须按宿主行为加一层「宿主 node_modules 兜底解析」，否则每个用到 dsh-tools 的插件都会被误报成 import 失败。
 */
export function importCheckFile(file, hostRoot = '') {
  return new Promise((resolve) => {
    let done = false;
    let stderr = '';
    let child;
    const finish = (r) => { if (!done) { done = true; resolve(r); } };
    const code = [
      "import path from 'node:path';",
      "import { createRequire, registerHooks } from 'node:module';",
      "import { pathToFileURL } from 'node:url';",
      "const target = process.argv[1];",
      "const hostRoot = process.argv[2] || '';",
      "let req = null;",
      "if (hostRoot) { try { req = createRequire(path.join(hostRoot, 'package.json')); } catch { req = null; } }",
      "if (req && typeof registerHooks === 'function') {",
      "  registerHooks({ resolve(spec, ctx, next) {",
      "    try { return next(spec, ctx); } catch (e) {",
      "      const bare = !!spec && !spec.startsWith('.') && !spec.startsWith('/') && !/^[a-zA-Z]:/.test(spec) && !spec.startsWith('file:') && !spec.startsWith('node:');",
      "      if (bare) { try { return { url: pathToFileURL(req.resolve(spec)).href, shortCircuit: true }; } catch { /* 宿主也没有就原样失败 */ } }",
      "      throw e;",
      "    }",
      "  } });",
      "}",
      "import(pathToFileURL(target).href).then(() => process.exit(0)).catch((e) => { console.error((e && e.stack) || String(e)); process.exit(3); });",
    ].join('\n');
    try {
      child = spawn(process.execPath, ['--input-type=module', '-e', code, file, hostRoot || ''], {
        cwd: path.dirname(file),
        env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
        windowsHide: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
    } catch (e) { finish({ ok: false, error: errMessage(e) }); return; }
    child.stderr.on('data', (d) => { if (stderr.length < 4000) stderr += String(d); });
    child.on('error', (e) => finish({ ok: false, error: errMessage(e) }));
    child.on('close', (code2) => finish(code2 === 0 ? { ok: true } : { ok: false, error: stderr.trim().slice(0, 500) || `exit ${code2}` }));
    const timer = setTimeout(() => { try { child.kill(); } catch { /* ignore */ } finish({ ok: false, error: 'import timeout' }); }, 8000);
    if (timer.unref) timer.unref();
    child.on('close', () => clearTimeout(timer));
  });
}

async function runSyntaxChecks(ctx) {
  const { add, opts } = ctx;
  const targets = ctx.syntaxTargets.slice(0, opts.deepMaxFiles || 40);
  for (const t of targets) {
    ctx.stats.syntaxChecked += 1;
    const r = await syntaxCheckFile(t.file);
    if (!r.ok) {
      add({
        rule: 'bundle-syntax-error', severity: 'high', profile: t.profile, target: `${t.profile}:${t.bundle}`,
        title: '第三方插件入口语法检查失败', detail: `${t.bundle} → ${path.basename(t.file)}: ${r.error}`,
        evidence: { bundle: t.bundle, file: t.file, error: r.error },
        repair: {
          rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: true, params: { file: t.pkgPath, bundle: t.bundle },
          description: `停用入口语法错误的插件：从 ${t.profile} 的 bundles 移除 ${t.bundle}（包保留）`,
        },
      });
      continue;
    }
    if (opts.deepImport === false) continue;
    ctx.stats.importChecked += 1;
    const ir = await importCheckFile(t.file, ctx.env.dshRoot || '');
    if (ir.ok) continue;
    const missing = /Cannot find (?:package|module) '([^']+)'/.exec(ir.error || '');
    const spec = missing ? missing[1] : '';
    const bare = !!spec && !spec.startsWith('.') && !spec.startsWith('/') && !/^[a-zA-Z]:/.test(spec);
    const nodeModules = path.join(path.dirname(t.pkgPath), 'node_modules');
    const hostProvides = bare ? hostHasPackage(ctx.env.dshRoot, spec) : false;
    if (bare && hostProvides) {
      // 包在宿主里有、插件目录解析不到：给 profile 建一条指向宿主同名包的目录链接（可逆，不改插件代码）
      add({
        rule: 'bundle-host-dep-missing', severity: 'high', profile: t.profile, target: `${t.profile}:${t.bundle}`,
        title: '插件依赖的宿主内置包在 profile 里解析不到（加载会失败）',
        detail: `${t.bundle} 需要 ${spec}；宿主 node_modules 有该包，但 profile 的 node_modules 解析不到。修复=建目录链接指向宿主同名包，不修改任何插件文件，可回滚`,
        evidence: { bundle: t.bundle, file: t.file, missing: spec, nodeModules, error: ir.error },
        repair: {
          rule: 'link-host-package', risk: 'low', policyConfirmable: true,
          params: { link: path.join(nodeModules, spec), pkg: spec, hostRoot: ctx.env.dshRoot },
          description: `在 ${t.profile}/node_modules 建链接 ${spec} → 宿主同名包（不改插件代码，可回滚）`,
        },
      });
      continue;
    }
    add({
      rule: 'bundle-import-failed', severity: 'high', profile: t.profile, target: `${t.profile}:${t.bundle}`,
      title: '第三方插件入口真实 import 失败（已按宿主规则兜底解析，仍失败）',
      detail: `${t.bundle} → ${path.basename(t.file)}: ${ir.error}${bare && !hostProvides ? `（宿主也没有 ${spec}，需重装/升级该插件）` : ''}`,
      evidence: { bundle: t.bundle, file: t.file, error: ir.error, missing: spec || null },
      repair: {
        rule: 'remove-bundle-ref', risk: 'medium', policyConfirmable: false, params: { file: t.pkgPath, bundle: t.bundle },
        description: `确属损坏时停用：从 ${t.profile} 的 bundles 移除 ${t.bundle}（包保留，可回滚）`,
      },
    });
  }
}
