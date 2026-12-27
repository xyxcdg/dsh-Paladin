/**
 * 编排层：审查 → 分析 → 确认 → 执行 → 复核 → 回滚。
 * 状态与备份全部落在 <DSH_HOME>/dsh-paladin/，不碰 DSH 内部数据库。
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  atomicWrite, compactStamp, errMessage, nowIso, parseJsonTolerant, readBuffer, resolveDshHome,
  resolveDshRoot, loadHostLibs, sha256, shortHash, stripBom,
} from './util.js';
import { runAudit, SEVERITY_ORDER } from './scanner.js';
import { buildEvidence, reviewWithLlm } from './llm-review.js';
import { analyzeRuntimeEvents, computeHealth } from './runtime-guard.js';
import {
  RULE_META, preflightAction, performAction, verifyAction, validateActionObject, removeSymlink,
} from './executors.js';

export const DEFAULT_LLM = {
  enabled: true, provider: '', model: '',
  maxTokens: 4096, timeoutMs: 120000, temperature: 0.1,
  maxEvidenceChars: 24000, autoConfirm: true, minConfidence: 0.8,
  cacheMinutes: 150, includeLogs: false,
  maxCallsPerHour: 3, maxCallsPerDay: 20,
  maxTokensPerHour: 90000, maxTokensPerDay: 300000,
  failureBackoffMinutes: 15,
  agentRepair: true, agentRepairMaxFileBytes: 262144,
};

export const DEFAULT_CONFIG = {
  // 能力/成本平衡：配置/技能/插件变更由 watch 2.5s 防抖即时触发；无变化时 2 小时周期 + 150 分钟证据缓存直接复用结论；执行后只做机械复核，不额外烧 LLM
  intervalMinutes: 120,
  autoConfirmLow: true,
  autoConfirmContainment: true,
  watch: true,
  // watch 触发审计的最小间隔（分钟）：DSH 自身高频写会话/缓存/技能失败记录会让变更事件成串，节流后仍保证间隔内的变更有一次合并审计
  watchMinIntervalMinutes: 10,
  // 额外的噪声匹配片段（命中即跳过 watch 触发，如某个自定义目录名）
  watchIgnore: [],
  debounceMs: 3000,
  deep: false,
  startupDelaySeconds: 45,
  maxPlanActions: 80,
  planTtlHours: 48,
  historyLimit: 200,
  llm: DEFAULT_LLM,
  runtime: { enabled: true, windowMinutes: 30, toolErrorThreshold: 3, requestErrorThreshold: 3, debounceMs: 8000, minIntervalMinutes: 15 },
};

export function normalizeRuntimeConfig(raw) {
  const c = raw && typeof raw === 'object' ? raw : {};
  const num = (v, def, min, max) => { const n = Number(v); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def; };
  return {
    enabled: c.enabled === undefined ? true : c.enabled === true,
    windowMinutes: Math.floor(num(c.windowMinutes, 30, 1, 1440)),
    toolErrorThreshold: Math.floor(num(c.toolErrorThreshold, 3, 1, 100)),
    requestErrorThreshold: Math.floor(num(c.requestErrorThreshold, 3, 1, 100)),
    debounceMs: Math.floor(num(c.debounceMs, 8000, 500, 120000)),
    minIntervalMinutes: Math.floor(num(c.minIntervalMinutes, 15, 0, 1440)),
  };
}

const RULE_PRIORITY = { 'strip-bom': 0, 'dedupe-bundles': 1, 'link-host-package': 2, 'prune-compat-exemption': 3, 'restore-text-from-backup': 4, 'remove-bundle-ref': 5, 'restore-json-from-backup': 6, 'restore-patch-from-backup': 7, 'quarantine-skill': 8, 'quarantine-preset': 9, 'remove-broken-symlink': 10, 'disable-patch-row': 11, 'agent-repair': 12 };

export function normalizeConfig(raw) {
  const c = raw && typeof raw === 'object' ? raw : {};
  const num = (v, def, min, max) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
  };
  return {
    intervalMinutes: num(c.intervalMinutes, DEFAULT_CONFIG.intervalMinutes, 0, 1440),
    autoConfirmLow: c.autoConfirmLow === undefined ? DEFAULT_CONFIG.autoConfirmLow : c.autoConfirmLow === true,
    autoConfirmContainment: c.autoConfirmContainment === undefined ? DEFAULT_CONFIG.autoConfirmContainment : c.autoConfirmContainment === true,
    watch: c.watch === undefined ? DEFAULT_CONFIG.watch : c.watch === true,
    watchMinIntervalMinutes: num(c.watchMinIntervalMinutes, DEFAULT_CONFIG.watchMinIntervalMinutes, 0, 1440),
    watchIgnore: Array.isArray(c.watchIgnore) ? c.watchIgnore.filter((s) => typeof s === 'string' && s) : DEFAULT_CONFIG.watchIgnore,
    debounceMs: Math.floor(num(c.debounceMs, DEFAULT_CONFIG.debounceMs, 300, 60000)),
    deep: c.deep === true,
    startupDelaySeconds: num(c.startupDelaySeconds, DEFAULT_CONFIG.startupDelaySeconds, 0, 3600),
    maxPlanActions: Math.floor(num(c.maxPlanActions, DEFAULT_CONFIG.maxPlanActions, 1, 300)),
    planTtlHours: num(c.planTtlHours, DEFAULT_CONFIG.planTtlHours, 0, 720),
    historyLimit: Math.floor(num(c.historyLimit, DEFAULT_CONFIG.historyLimit, 20, 1000)),
    llm: normalizeLlmConfig(c.llm),
    runtime: normalizeRuntimeConfig(c.runtime),
  };
}

export function normalizeLlmConfig(raw) {
  const c = raw && typeof raw === 'object' ? raw : {};
  const num = (v, def, min, max) => { const n = Number(v); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def; };
  return {
    enabled: c.enabled === undefined ? DEFAULT_LLM.enabled : c.enabled === true,
    provider: typeof c.provider === 'string' ? c.provider.trim() : '',
    model: typeof c.model === 'string' ? c.model.trim() : '',
    maxTokens: Math.floor(num(c.maxTokens, DEFAULT_LLM.maxTokens, 512, 32768)),
    timeoutMs: Math.floor(num(c.timeoutMs, DEFAULT_LLM.timeoutMs, 5000, 600000)),
    temperature: num(c.temperature, DEFAULT_LLM.temperature, 0, 2),
    maxEvidenceChars: Math.floor(num(c.maxEvidenceChars, DEFAULT_LLM.maxEvidenceChars, 8000, 400000)),
    autoConfirm: c.autoConfirm === undefined ? DEFAULT_LLM.autoConfirm : c.autoConfirm === true,
    minConfidence: num(c.minConfidence, DEFAULT_LLM.minConfidence, 0, 1),
    cacheMinutes: num(c.cacheMinutes, DEFAULT_LLM.cacheMinutes, 0, 1440),
    includeLogs: c.includeLogs === true,
    maxCallsPerHour: Math.floor(num(c.maxCallsPerHour, DEFAULT_LLM.maxCallsPerHour, 1, 240)),
    maxCallsPerDay: Math.floor(num(c.maxCallsPerDay, DEFAULT_LLM.maxCallsPerDay, 1, 2000)),
    maxTokensPerHour: Math.floor(num(c.maxTokensPerHour, DEFAULT_LLM.maxTokensPerHour, 0, 5000000)),
    maxTokensPerDay: Math.floor(num(c.maxTokensPerDay, DEFAULT_LLM.maxTokensPerDay, 0, 20000000)),
    failureBackoffMinutes: Math.floor(num(c.failureBackoffMinutes, DEFAULT_LLM.failureBackoffMinutes, 0, 360)),
    agentRepair: c.agentRepair === undefined ? DEFAULT_LLM.agentRepair : c.agentRepair === true,
    agentRepairMaxFileBytes: Math.floor(num(c.agentRepairMaxFileBytes, DEFAULT_LLM.agentRepairMaxFileBytes, 1024, 2000000)),
  };
}

/**
 * 计算 LLM 预算快照与最早可重试时间。
 * 失败调用同样计入 calls/tokens；这里只读 state，不产生副作用。
 */
export function llmBudgetSnapshot(st, llmCfg, now = Date.now()) {
  const calls = Array.isArray(st && st.llmCallTimes) ? st.llmCallTimes.filter(Number.isFinite).sort((a, b) => a - b) : [];
  const usage = Array.isArray(st && st.llmUsage) ? st.llmUsage.filter((u) => u && Number.isFinite(u.at)) : [];
  const hourCalls = calls.filter((t) => now - t < 3600000);
  const dayCalls = calls.filter((t) => now - t < 86400000);
  const usageHour = usage.filter((u) => now - u.at < 3600000).sort((a, b) => a.at - b.at);
  const usageDay = usage.filter((u) => now - u.at < 86400000).sort((a, b) => a.at - b.at);
  const tokensHour = usageHour.reduce((s, u) => s + (Number(u.totalTokens) || 0), 0);
  const tokensDay = usageDay.reduce((s, u) => s + (Number(u.totalTokens) || 0), 0);
  const maxHour = Math.max(1, Number(llmCfg.maxCallsPerHour) || 1);
  const maxDay = Math.max(1, Number(llmCfg.maxCallsPerDay) || 1);
  const maxTokHour = Number(llmCfg.maxTokensPerHour) || 0;
  const maxTokDay = Number(llmCfg.maxTokensPerDay) || 0;
  const overCallsHour = hourCalls.length >= maxHour;
  const overCallsDay = dayCalls.length >= maxDay;
  const overTokHour = maxTokHour > 0 && tokensHour >= maxTokHour;
  const overTokDay = maxTokDay > 0 && tokensDay >= maxTokDay;
  const exhausted = overCallsHour || overCallsDay || overTokHour || overTokDay;
  let retryAtMs = 0;
  const later = (t) => { if (Number.isFinite(t) && t > retryAtMs) retryAtMs = t; };
  if (overCallsHour) later(hourCalls[hourCalls.length - maxHour] + 3600000);
  if (overCallsDay) later(dayCalls[dayCalls.length - maxDay] + 86400000);
  if (overTokHour) {
    let sum = tokensHour;
    for (const u of usageHour) {
      sum -= Number(u.totalTokens) || 0;
      later(u.at + 3600000);
      if (sum < maxTokHour) break;
    }
  }
  if (overTokDay) {
    let sum = tokensDay;
    for (const u of usageDay) {
      sum -= Number(u.totalTokens) || 0;
      later(u.at + 86400000);
      if (sum < maxTokDay) break;
    }
  }
  return {
    exhausted, hourCalls: hourCalls.length, dayCalls: dayCalls.length,
    tokensHour, tokensDay, maxHour, maxDay, maxTokHour, maxTokDay,
    retryAt: exhausted && retryAtMs > 0 ? new Date(retryAtMs + 1000).toISOString() : null,
  };
}

/** LLM 失败后按连续失败次数做指数退避；凭据/鉴权/额度错误至少冷却 30 分钟。 */
export function llmFailureBackoffMs(llmCfg, streak, errText) {
  const baseMin = Number(llmCfg && llmCfg.failureBackoffMinutes);
  if (!Number.isFinite(baseMin) || baseMin <= 0) return 0;
  const text = String(errText || '');
  const severe = /credential|auth|unauthori[sz]ed|forbidden|api[\s_-]*key|quota|billing|balance|401|403|429/i.test(text);
  const base = Math.max(baseMin, severe ? 30 : baseMin);
  const n = Math.max(1, Math.min(6, Number(streak) || 1));
  return Math.round(Math.min(360, base * Math.pow(2, n - 1)) * 60000);
}

function buildLlmOkMeta(result, { cached = false, didCall = false, evidenceChars = 0, fullEvidenceChars = 0 } = {}) {
  const llmFindings = Array.isArray(result && result.findings) ? result.findings : [];
  const used = didCall ? evidenceChars : ((result && result.evidenceChars) || evidenceChars || fullEvidenceChars);
  return {
    enabled: true, ok: true, provider: result.provider, model: result.model, summary: result.summary, health: result.health,
    findings: llmFindings.length,
    repairable: llmFindings.filter((f) => f.repair).length,
    rejectedRepairs: llmFindings.filter((f) => f.repairRejected).length,
    durationMs: result.durationMs, attempts: result.attempts, cached: !!cached,
    evidenceChars: used, fullEvidenceChars,
    evidenceSavedChars: Math.max(0, fullEvidenceChars - used),
    usage: result.usage || null,
  };
}

function sleepMs(ms) { try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* ignore */ } }

function acquireDirLock(baseDir) {
  const lockDir = path.join(baseDir, '.lock');
  fs.mkdirSync(baseDir, { recursive: true });
  const start = Date.now();
  for (;;) {
    try {
      fs.mkdirSync(lockDir);
      try { fs.writeFileSync(path.join(lockDir, 'owner.json'), JSON.stringify({ pid: process.pid, at: nowIso() })); } catch { /* ignore */ }
      return () => { try { fs.rmSync(lockDir, { recursive: true, force: true }); } catch { /* ignore */ } };
    } catch (e) {
      if (e && e.code !== 'EEXIST') throw e;
      try {
        const age = Date.now() - fs.statSync(lockDir).mtimeMs;
        if (age > 120000) { fs.rmSync(lockDir, { recursive: true, force: true }); continue; }
      } catch { /* lock 刚被释放，重试 */ }
      if (Date.now() - start > 8000) throw new Error('autofix 状态锁被占用（超过 8 秒）');
      sleepMs(60);
    }
  }
}

function emptyState() {
  return { version: 2, createdAt: nowIso(), plans: {}, audits: {}, executions: [], backups: {}, runtimeEvents: [], latestAuditId: null, lastAutoRun: null };
}

function truncateStr(s, n = 300) { const t = String(s ?? ''); return t.length > n ? `${t.slice(0, n)}…` : t; }

/** 把 buildEvidence 的整段文本按块切开（每块以 "===== 标签 =====" 开头）。 */
function splitEvidenceText(text) {
  const raw = String(text || '');
  if (!raw) return [];
  const segs = raw.split(String.fromCharCode(10, 10) + '===== ');
  return segs.map((s, i) => (i === 0 ? (s.startsWith('===== ') ? s : '===== ' + s) : '===== ' + s));
}
function evidenceBlockLabel(block) {
  const first = String(block || '').split('\n', 1)[0];
  return first.replace(/^=====\s*/, '').replace(/\s*=====$/, '').trim().slice(0, 120) || 'block';
}
/** 块级增量证据：只把变化块的全文重发，未变块只留标签（省 90%+ 的重复 input）。首次无快照则全量。 */
function buildDeltaEvidence(fullText, prevHashes) {
  const blocks = splitEvidenceText(fullText);
  const hashes = {};
  const changedBlocks = [];
  const unchanged = [];
  let changed = 0;
  for (const b of blocks) {
    const label = evidenceBlockLabel(b);
    const h = shortHash(b, 16);
    hashes[label] = h;
    if (prevHashes && prevHashes[label] === h) unchanged.push(label);
    else { changed += 1; changedBlocks.push(b); }
  }
  if (!prevHashes) return { text: fullText, hashes, changed: blocks.length, total: blocks.length, delta: false };
  if (changed === 0) return { text: '', hashes, changed: 0, total: blocks.length, delta: true };
  let text = `【增量证据】本次仅 ${changed}/${blocks.length} 块发生变化，只发送变化块全文（未变块省略）。`;
  text += changedBlocks.join('\n\n');
  if (unchanged.length) text += `\n\n===== 未变块（与上次成功审查时相同，已省略） =====\n${unchanged.join('\n')}`;
  return { text, hashes, changed, total: blocks.length, delta: true };
}

export function createService({ config, logger, overrides, llmCall } = {}) {
  const cfg = normalizeConfig(config);
  const llmCaller = typeof llmCall === 'function' ? llmCall : null;
  const dshHome = (overrides && overrides.dshHome) || cfg.dshHome || resolveDshHome();
  const dshRootInfo = resolveDshRoot();
  const libs = loadHostLibs(dshRootInfo.root);
  const env = {
    dshHome,
    homeDir: (overrides && overrides.homeDir) || cfg.homeDir || os.homedir(),
    extraSkillDirs: Array.isArray(cfg.extraSkillDirs) ? cfg.extraSkillDirs.filter((d) => typeof d === 'string' && d) : [],
    profilesDir: path.join(dshHome, 'profiles'),
    dshRoot: dshRootInfo.root,
    hostVersion: (overrides && overrides.hostVersion) || dshRootInfo.version,
    yaml: (overrides && overrides.yaml !== undefined) ? overrides.yaml : libs.yaml,
    semver: (overrides && overrides.semver !== undefined) ? overrides.semver : libs.semver,
    libWarnings: libs.warnings,
  };
  const baseDir = path.join(dshHome, 'dsh-paladin');
  const reportsDir = path.join(baseDir, 'reports');
  const backupsDir = path.join(baseDir, 'backups');
  const logsDir = path.join(baseDir, 'logs');
  const stateFile = path.join(baseDir, 'state.json');
  const historyFile = path.join(logsDir, 'history.jsonl');

  const log = (level, msg, extra) => {
    try {
      const l = logger || console;
      const fn = typeof l[level] === 'function' ? l[level] : (typeof l.info === 'function' ? l.info : null);
      if (fn) fn.call(l, `[dsh-paladin] ${msg}`, extra === undefined ? '' : extra);
    } catch { /* 日志失败不影响主流程 */ }
  };

  function loadState() {
    const r = readBuffer(stateFile);
    if (!r.ok) return emptyState();
    try {
      const v = JSON.parse(stripBom(r.buf.toString('utf8')));
      if (!v || typeof v !== 'object') return emptyState();
      for (const k of ['plans', 'audits', 'backups']) if (!v[k] || typeof v[k] !== 'object') v[k] = {};
      if (!Array.isArray(v.executions)) v.executions = [];
      if (!Array.isArray(v.runtimeEvents)) v.runtimeEvents = [];
      if (!Array.isArray(v.llmCallTimes)) v.llmCallTimes = [];
      return v;
    } catch (e) {
      try {
        const corrupt = `${stateFile}.corrupt-${compactStamp()}`;
        fs.copyFileSync(stateFile, corrupt);
        log('warn', `state.json 损坏，已另存 ${corrupt} 并重建状态`, errMessage(e));
      } catch { /* ignore */ }
      return emptyState();
    }
  }

  function saveState(st) {
    const planKeys = Object.keys(st.plans).sort((a, b) => String(st.plans[a].createdAt).localeCompare(String(st.plans[b].createdAt)));
    while (planKeys.length > 80) delete st.plans[planKeys.shift()];
    const auditKeys = Object.keys(st.audits);
    if (auditKeys.length > 40) {
      auditKeys.sort((a, b) => String(st.audits[a].createdAt).localeCompare(String(st.audits[b].createdAt)));
      while (auditKeys.length > 40) delete st.audits[auditKeys.shift()];
    }
    if (st.executions.length > cfg.historyLimit) st.executions = st.executions.slice(-cfg.historyLimit);
    if (Array.isArray(st.runtimeEvents)) {
      const cutoff = Date.now() - 24 * 3600 * 1000;
      st.runtimeEvents = st.runtimeEvents.filter((e) => e && Number.isFinite(Date.parse(e.at || '')) && Date.parse(e.at) >= cutoff).slice(-300);
    }
    atomicWrite(stateFile, JSON.stringify(st, null, 2));
  }

  function appendHistory(entry) {
    try {
      fs.mkdirSync(logsDir, { recursive: true });
      fs.appendFileSync(historyFile, `${JSON.stringify({ at: nowIso(), ...entry })}\n`);
    } catch { /* ignore */ }
  }

  let autoBusy = false;
  let lastLlmCache = null;
  let lastSelfWriteAt = 0;
  let tail = Promise.resolve();
  function serialize(fn) {
    const run = tail.then(fn, fn);
    tail = run.then(() => undefined, () => undefined);
    return run;
  }

  function mutate(fn) {
    return serialize(async () => {
      const unlock = acquireDirLock(baseDir);
      try {
        const st = loadState();
        const result = await fn(st);
        saveState(st);
        return result;
      } finally { unlock(); }
    });
  }

  function saveReport(report) {
    fs.mkdirSync(reportsDir, { recursive: true });
    atomicWrite(path.join(reportsDir, `${report.auditId}.json`), JSON.stringify(report, null, 2));
  }

  function readReport(auditId) {
    if (!auditId) return null;
    const r = readBuffer(path.join(reportsDir, `${String(auditId).replace(/[^A-Za-z0-9_.-]/g, '_')}.json`));
    if (!r.ok) return null;
    try { return JSON.parse(stripBom(r.buf.toString('utf8'))); } catch { return null; }
  }

  async function audit(opts = {}) {
    const started = Date.now();
    const profile = opts.profile || 'active';
    const scope = opts.scope || 'all';
    const deep = opts.deep === undefined ? cfg.deep : opts.deep === true;
    const res = await runAudit(env, { profile, scope, deep });
    // 运行期探测：最近 24h 由事件哨兵记录的任务执行期故障
    const runtimeEvents = loadState().runtimeEvents || [];
    const rt = analyzeRuntimeEvents(runtimeEvents, cfg.runtime.enabled === false ? { ...cfg.runtime, enabled: false } : cfg.runtime);
    const preFindings = [...res.findings, ...rt.findings];
    let findings = preFindings;
    let llmMeta = { enabled: cfg.llm.enabled, ok: false };
    const llmEnabled = opts.llm === undefined ? cfg.llm.enabled : opts.llm === true;

    if (llmEnabled && scope !== 'state') {
      if (!llmCaller) {
        llmMeta = { enabled: true, ok: false, error: '宿主 LLM 调用器未注入（模型由 agent 提供）' };
      } else {
        try {
          const auditOptions = { profile, scope, deep };
          const fullEvidence = buildEvidence(env, { ...res, findings: preFindings, runtime: { summary: rt.summary, recent: rt.recent }, options: auditOptions }, cfg.llm);
          const key = shortHash([env.hostVersion, cfg.llm.provider, cfg.llm.model, cfg.llm.maxEvidenceChars, cfg.llm.maxTokens, cfg.llm.autoConfirm, cfg.llm.minConfidence, cfg.llm.agentRepair, cfg.llm.agentRepairMaxFileBytes, cfg.llm.includeLogs, fullEvidence].join('\n'), 20);
          const now = Date.now();
          const stNow = loadState();
          // 先看缓存：缓存命中不消耗调用次数/token，也不应被预算或失败冷却拦住。
          const inMemHit = lastLlmCache && lastLlmCache.key === key && now - lastLlmCache.at < cfg.llm.cacheMinutes * 60000;
          const diskHit = stNow.llmCache && stNow.llmCache.key === key && now - stNow.llmCache.at < cfg.llm.cacheMinutes * 60000;
          if (inMemHit || diskHit) {
            const cached = inMemHit ? { ...lastLlmCache.result, cached: true } : { ...stNow.llmCache.result, cached: true };
            if (diskHit && !inMemHit) lastLlmCache = { key, at: now, result: { ...stNow.llmCache.result, cached: false } };
            const llmFindings = Array.isArray(cached.findings) ? cached.findings : [];
            findings = [...preFindings, ...llmFindings];
            llmMeta = buildLlmOkMeta(cached, { cached: true, didCall: false, fullEvidenceChars: fullEvidence.length });
          } else {
            const backoffUntil = Number(stNow.llmBackoffUntil) || 0;
            if (cfg.llm.failureBackoffMinutes > 0 && backoffUntil > now) {
              llmMeta = {
                enabled: true, ok: false, skipped: true, failureBackoff: true,
                failureStreak: Number(stNow.llmFailureStreak) || 0,
                error: stNow.llmLastError || undefined,
                failureKind: stNow.llmLastErrorKind || null,
                retryAfter: new Date(backoffUntil).toISOString(),
                reason: `LLM 上游失败后冷却中（约 ${Math.max(1, Math.ceil((backoffUntil - now) / 60000))} 分钟后重试）：${stNow.llmLastError || '未知错误'}；本次仅输出机械与运行期证据`,
              };
            } else {
              const budget = llmBudgetSnapshot(stNow, cfg.llm, now);
              if (budget.exhausted) {
                // 预算闸：只限制 LLM，机械/运行期证据与确定性止损不受影响（调用次数 + 真实 token 双硬闸）
                llmMeta = {
                  enabled: true, ok: false, skipped: true, budgetExhausted: true,
                  reason: `LLM 预算已用尽（近1小时 ${budget.hourCalls}/${budget.maxHour} 次 ${budget.tokensHour}/${budget.maxTokHour} tokens，近24小时 ${budget.dayCalls}/${budget.maxDay} 次 ${budget.tokensDay}/${budget.maxTokDay} tokens）${budget.retryAt ? `；最早 ${budget.retryAt} 可恢复` : ''}；本次仅输出机械与运行期证据`,
                  callsLastHour: budget.hourCalls, callsLast24h: budget.dayCalls, tokensLastHour: budget.tokensHour, tokensLast24h: budget.tokensDay,
                  retryAfter: budget.retryAt,
                };
              } else {
                const prevHashes = stNow.llmEvidenceHashes && typeof stNow.llmEvidenceHashes === 'object' ? stNow.llmEvidenceHashes : null;
                const evPack = buildDeltaEvidence(fullEvidence, prevHashes);
                let evidenceUsed = fullEvidence;
                if (prevHashes && evPack.changed > 0) {
                  const prevRes = stNow.llmCache && stNow.llmCache.result ? stNow.llmCache.result : null;
                  const prevTitles = prevRes && Array.isArray(prevRes.findings) ? prevRes.findings.map((f) => f.title).filter(Boolean).join('；') : '';
                  const prevNote = prevRes ? `【上次审查】摘要：${truncateStr(prevRes.summary || '（无）', 300)}；已报告标题：${truncateStr(prevTitles || '（无）', 300)}。` : '【上次审查】无摘要。';
                  evidenceUsed = `【增量审查】本次只发送变化块全文（${evPack.changed}/${evPack.total} 块有变化；未变块仅列标签并省略正文）。${prevNote}请只报告新增问题或由变化块直接导致的问题；无新问题 findings=[]。\n\n${evPack.text}`;
                }
                let llmRes = null;
                let nextBackoffUntil = 0;
                let nextStreak = Number(stNow.llmFailureStreak) || 0;
                try {
                  llmRes = await reviewWithLlm({ llmCall: llmCaller, env, report: { findings: preFindings, summary: res.summary, runtime: { summary: rt.summary, recent: rt.recent }, options: auditOptions }, cfg: cfg.llm, evidence: evidenceUsed });
                } catch (e) {
                  llmRes = { ok: false, error: `LLM 审查异常: ${errMessage(e)}` };
                }
                try {
                  const u = llmRes && llmRes.usage ? llmRes.usage : {};
                  const usedTotal = Number(u.totalTokens) || ((Number(u.inputTokens) || 0) + (Number(u.outputTokens) || 0));
                  await mutate((st) => {
                    if (!Array.isArray(st.llmCallTimes)) st.llmCallTimes = [];
                    st.llmCallTimes.push(now);
                    st.llmCallTimes = st.llmCallTimes.filter((t) => Number.isFinite(t) && now - t < 86400000).slice(-500);
                    if (!Array.isArray(st.llmUsage)) st.llmUsage = [];
                    st.llmUsage.push({ at: now, inputTokens: Number(u.inputTokens) || 0, outputTokens: Number(u.outputTokens) || 0, totalTokens: usedTotal });
                    st.llmUsage = st.llmUsage.filter((x) => x && Number.isFinite(x.at) && now - x.at < 86400000).slice(-500);
                    if (llmRes && llmRes.ok) {
                      st.llmCache = { key, at: now, result: { ...llmRes, cached: false } };
                      st.llmEvidenceHashes = evPack.hashes;
                      st.llmFailureStreak = 0; st.llmBackoffUntil = 0; st.llmLastError = null; st.llmLastErrorAt = null; st.llmLastErrorKind = null;
                    } else {
                      nextStreak = (Number(st.llmFailureStreak) || 0) + 1;
                      st.llmFailureStreak = nextStreak;
                      st.llmLastError = String((llmRes && llmRes.error) || 'LLM 审查失败').slice(0, 500);
                      st.llmLastErrorKind = (llmRes && llmRes.failureKind) || null;
                      st.llmLastErrorAt = nowIso();
                      const cd = llmFailureBackoffMs(cfg.llm, nextStreak, st.llmLastError);
                      nextBackoffUntil = cd > 0 ? Date.now() + cd : 0;
                      st.llmBackoffUntil = nextBackoffUntil;
                    }
                  });
                } catch { /* 计数失败不影响审查 */ }
                if (llmRes && llmRes.ok) {
                  lastLlmCache = { key, at: now, result: { ...llmRes, cached: false } };
                  const llmFindings = Array.isArray(llmRes.findings) ? llmRes.findings : [];
                  findings = [...preFindings, ...llmFindings];
                  llmMeta = buildLlmOkMeta(llmRes, { cached: false, didCall: true, evidenceChars: evidenceUsed.length, fullEvidenceChars: fullEvidence.length });
                } else {
                  llmMeta = {
                    enabled: true, ok: false,
                    error: (llmRes && llmRes.error) || 'LLM 审查失败',
                    failureKind: (llmRes && llmRes.failureKind) || null,
                    provider: llmRes && llmRes.provider, model: llmRes && llmRes.model,
                    durationMs: llmRes && llmRes.durationMs, attempts: llmRes && llmRes.attempts,
                    rawPreview: (llmRes && llmRes.rawPreview) || '',
                  };
                  if (nextBackoffUntil > 0) {
                    llmMeta.failureStreak = nextStreak;
                    llmMeta.retryAfter = new Date(nextBackoffUntil).toISOString();
                    llmMeta.cooldownMs = Math.max(0, nextBackoffUntil - Date.now());
                  }
                }
              }
            }
          }
        } catch (e) {
          llmMeta = { enabled: true, ok: false, error: `LLM 审查异常: ${errMessage(e)}` };
        }
      }
    } else if (scope === 'state') {
      llmMeta = { enabled: llmEnabled, ok: false, skipped: true, reason: 'scope=state 不做语义审查' };
    } else {
      llmMeta = { enabled: false, ok: false, reason: 'disabled' };
    }

    const sourceRank = (s) => (s === 'runtime' ? 0 : s === 'llm' ? 1 : 2);
    findings = [...findings].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
      || sourceRank(a.source) - sourceRank(b.source));
    const summary = { total: findings.length, bySeverity: {}, repairable: 0, bySource: { runtime: 0, mechanical: 0, llm: 0 } };
    for (const f of findings) {
      summary.bySeverity[f.severity] = (summary.bySeverity[f.severity] || 0) + 1;
      if (f.repair) summary.repairable += 1;
      const src = f.source === 'llm' ? 'llm' : f.source === 'runtime' ? 'runtime' : 'mechanical';
      summary.bySource[src] += 1;
    }
    const health = computeHealth(findings, rt.summary);
    const createdAt = nowIso();
    const auditId = `au-${compactStamp()}-${shortHash(`${createdAt}:${profile}:${Math.random()}`, 4)}`;
    const report = {
      auditId, createdAt, durationMs: Date.now() - started,
      host: { version: env.hostVersion, root: env.dshRoot, dshHome }, options: { profile, scope, deep },
      findings, summary, mechanicalSummary: res.summary, runtimeSummary: rt.summary, runtime: { summary: rt.summary, recent: rt.recent },
      health, stats: res.stats, llm: llmMeta,
    };
    saveReport(report);
    await mutate((st) => {
      st.audits[auditId] = {
        auditId, createdAt, profile, scope, deep, summary, stats: res.stats, health, runtimeSummary: rt.summary,
        llm: {
          ok: llmMeta.ok, provider: llmMeta.provider || null, model: llmMeta.model || null,
          findings: llmMeta.findings || 0, health: llmMeta.health || null,
          error: llmMeta.error ? truncateStr(llmMeta.error, 240) : undefined,
          cached: !!llmMeta.cached, skipped: !!llmMeta.skipped,
          budgetExhausted: !!llmMeta.budgetExhausted, failureBackoff: !!llmMeta.failureBackoff,
          failureKind: llmMeta.failureKind || undefined, retryAfter: llmMeta.retryAfter || undefined,
        },
      };
      st.latestAuditId = auditId;
    });
    return report;
  }

  function makePlanFromReport(report, opts = {}) {
    const actions = [];
    const used = new Set();
    const findings = Array.isArray(report.findings) ? report.findings : [];
    for (const f of findings) {
      const rp = f.repair;
      if (!rp || typeof rp !== 'object') continue;
      const risk = rp.risk || (RULE_META[rp.rule] && RULE_META[rp.rule].risk) || 'medium';
      const deterministicContainment = ['restore-json-from-backup', 'restore-patch-from-backup', 'quarantine-skill', 'quarantine-preset', 'disable-patch-row', 'remove-broken-symlink'].includes(rp.rule);
      const isLlm = rp.source === 'llm' || f.source === 'llm';
      // LLM 提出的修复一律按 llm.autoConfirm 策略决定是否可自动确认；即使规则属于确定性止损也不走机械自动确认
      const policyConfirmable = isLlm ? rp.policyConfirmable === true : (risk === 'low' || deterministicContainment || rp.policyConfirmable === true);
      const canonical = `${rp.rule}|${JSON.stringify(rp.params || {})}`;
      const id = `a-${shortHash(canonical, 12)}`;
      if (used.has(id)) continue;
      used.add(id);
      actions.push({
        id, rule: rp.rule, risk, policyConfirmable, source: isLlm ? 'llm' : 'mechanical', confidence: isLlm && Number.isFinite(f.confidence) ? f.confidence : undefined,
        title: (RULE_META[rp.rule] && RULE_META[rp.rule].title) || rp.description || rp.rule,
        target: f.target, profile: f.profile || null, findingId: f.id,
        description: rp.description || '', params: rp.params || {},
      });
    }
    actions.sort((a, b) => (RULE_PRIORITY[a.rule] ?? 9) - (RULE_PRIORITY[b.rule] ?? 9)
      || String(a.profile || '').localeCompare(String(b.profile || ''))
      || String(a.target).localeCompare(String(b.target)));
    const max = cfg.maxPlanActions;
    return { actions: actions.slice(0, max), truncated: Math.max(0, actions.length - max) };
  }

  async function plan(opts = {}) {
    let report = null;
    if (opts.auditId) report = readReport(opts.auditId);
    if (!report) report = await audit({ profile: opts.profile || 'active', scope: opts.scope || 'all', deep: opts.deep });
    const { actions, truncated } = makePlanFromReport(report, opts);
    const createdAt = nowIso();
    const planId = `p-${compactStamp()}-${shortHash(`${createdAt}:${Math.random()}`, 4)}`;
    const autoConfirmLow = opts.autoConfirmLow === undefined ? cfg.autoConfirmLow : opts.autoConfirmLow === true;
    const newPlan = {
      planId, createdAt, auditId: report.auditId, profile: (report.options && report.options.profile) || opts.profile || 'active',
      hostVersion: env.hostVersion, autoConfirmLow, status: actions.length ? 'awaiting_confirmation' : 'nothing_to_fix',
      actions, truncated, approved: [], rejected: [], results: {}, confirmedAt: null, confirmedBy: null, executedAt: null, rolledBackAt: null,
    };
    const sig = actions.map((a) => a.id).sort().join(',');
    let chosen = newPlan;
    let reused = false;
    let expired = 0;
    const ttlMs = Number(cfg.planTtlHours) > 0 ? Number(cfg.planTtlHours) * 3600000 : 0;
    await mutate((st) => {
      if (actions.length > 0) {
        // 同一批待办不重复建计划（watcher 可能因其它文件变动反复触发审查）
        for (const old of Object.values(st.plans)) {
          if (!old || !Array.isArray(old.actions)) continue;
          if (!['awaiting_confirmation', 'partially_approved', 'approved'].includes(old.status)) continue;
          if (old.actions.map((a) => a.id).sort().join(',') === sig) { chosen = old; reused = true; return; }
        }
      }
      // 过期未确认计划不无限堆积：没有已批准动作的旧计划超时标 expired（原文与历史保留，仍可审计）
      if (ttlMs > 0) {
        const nowMs = Date.now();
        for (const old of Object.values(st.plans)) {
          if (!old || old.status !== 'awaiting_confirmation') continue;
          if (Array.isArray(old.approved) && old.approved.length > 0) continue;
          const t = Date.parse(old.createdAt || '');
          if (Number.isFinite(t) && nowMs - t > ttlMs) {
            old.status = 'expired'; old.expiredAt = nowIso(); expired += 1;
          }
        }
      }
      st.plans[planId] = newPlan;
    });
    log('info', reused ? `plan ${chosen.planId}: reused (${actions.length} action(s))` : `plan ${planId}: ${actions.length} action(s) from audit ${report.auditId}${expired ? `; expired ${expired} stale plan(s)` : ''}`);
    return { ok: true, reused, plan: chosen, audit: { auditId: report.auditId, summary: report.summary, stats: report.stats } };
  }

  function planSummary(p) {
    return {
      planId: p.planId, status: p.status, profile: p.profile, createdAt: p.createdAt, auditId: p.auditId,
      counts: {
        total: p.actions.length,
        approved: p.approved.length,
        rejected: p.rejected.length,
        pending: p.actions.filter((a) => !p.approved.includes(a.id) && !p.rejected.includes(a.id)).length,
        byRisk: p.actions.reduce((m, a) => ({ ...m, [a.risk]: (m[a.risk] || 0) + 1 }), {}),
      },
      truncated: p.truncated || 0, confirmedAt: p.confirmedAt, confirmedBy: p.confirmedBy, executedAt: p.executedAt, rolledBackAt: p.rolledBackAt, expiredAt: p.expiredAt || null,
    };
  }

  async function confirm(planId, opts = {}) {
    return mutate((st) => {
      const p = st.plans[planId];
      if (!p) return { ok: false, error: `计划不存在: ${planId}` };
      if (p.status === 'rolled_back') return { ok: false, error: '计划已回滚，不能再次确认；请重新生成计划' };
      const ids = new Set(p.actions.map((a) => a.id));
      const unknown = [];
      const pick = (arr) => {
        const out = [];
        for (const id of Array.isArray(arr) ? arr : []) {
          if (ids.has(id)) out.push(id); else unknown.push(id);
        }
        return out;
      };
      const rejectIn = pick(opts.reject);
      // 只给 reject 时不能隐式“默认全部批准”；all=false 也必须显式生效。
      const hasReject = Array.isArray(opts.reject) && opts.reject.length > 0;
      let approveIn;
      if (opts.approve !== undefined) approveIn = pick(opts.approve);
      else if (opts.all === true) approveIn = p.actions.map((a) => a.id);
      else if (opts.all === false || hasReject) approveIn = [];
      else approveIn = p.actions.map((a) => a.id);
      const rejected = new Set([...p.rejected, ...rejectIn]);
      const approved = new Set([...p.approved, ...approveIn]);
      for (const id of rejectIn) approved.delete(id);
      for (const id of approveIn) rejected.delete(id);
      p.approved = [...approved].filter((id) => ids.has(id) && !rejected.has(id));
      p.rejected = [...rejected].filter((id) => ids.has(id) && !approved.has(id));
      const pending = p.actions.filter((a) => !p.approved.includes(a.id) && !p.rejected.includes(a.id));
      if (p.approved.length === p.actions.length && p.actions.length > 0) p.status = 'approved';
      else if (p.approved.length > 0) p.status = 'partially_approved';
      else if (pending.length === 0 && p.rejected.length > 0) p.status = 'rejected';
      else p.status = 'awaiting_confirmation';
      p.confirmedAt = nowIso();
      p.confirmedBy = opts.by || 'tool';
      appendHistory({ type: 'confirm', planId, approved: p.approved.length, rejected: p.rejected.length, by: p.confirmedBy });
      return { ok: true, unknown, plan: p };
    });
  }

  async function execute(planId, opts = {}) {
    const dryRun = opts.dryRun === true;
    const result = await mutate(async (st) => {
      const p = st.plans[planId];
      if (!p) return { notFound: true };
      if (p.status === 'rolled_back') return { error: '计划已回滚；请重新生成计划' };
      if (p.approved.length === 0) return { needsConfirmation: true, pending: p.actions.length };
      const approvedActions = p.actions.filter((a) => p.approved.includes(a.id));
      if (dryRun) {
        const preview = approvedActions.map((a) => {
          const v = validateActionObject(a);
          if (!v.ok) return { id: a.id, rule: a.rule, risk: a.risk, status: 'invalid', message: v.reason };
          const pf = preflightAction(a, env);
          return { id: a.id, rule: a.rule, risk: a.risk, target: a.target, status: pf.ok ? (pf.noop ? 'noop' : 'would_apply') : 'preflight_failed', message: pf.message || pf.reason || '' };
        });
        return { dryRun: true, planId, preview };
      }
      const backupFiles = [];
      let skippedDone = 0;
      let idx = 0;
      for (const a of approvedActions) {
        idx += 1;
        const prev = p.results[a.id];
        if (prev && (prev.status === 'success' || prev.status === 'noop')) { skippedDone += 1; continue; }
        const v = validateActionObject(a);
        if (!v.ok) { p.results[a.id] = { status: 'invalid', message: v.reason, at: nowIso() }; continue; }
        const pf = preflightAction(a, env);
        if (!pf.ok) { p.results[a.id] = { status: 'preflight_failed', message: pf.reason, at: nowIso() }; continue; }
        if (pf.noop) { p.results[a.id] = { status: 'noop', message: pf.message || '当前状态无需处理', at: nowIso() }; continue; }
        // 备份当前文件（符号链接记录 linkTarget，不跟随目标）
        const file = a.params.file || a.params.link;
        let lst = null;
        try { lst = fs.lstatSync(file); } catch { /* 文件可能不存在 */ }
        const isLink = !!(lst && lst.isSymbolicLink());
        let linkTarget = null;
        if (isLink) { try { linkTarget = fs.readlinkSync(file); } catch { /* ignore */ } }
        const cur = isLink ? { ok: false } : readBuffer(file);
        const bdir = path.join(backupsDir, planId);
        fs.mkdirSync(bdir, { recursive: true });
        const safeName = `${String(idx).padStart(2, '0')}-${path.basename(file).replace(/[^A-Za-z0-9_.-]/g, '_')}.bak`;
        const backupPath = path.join(bdir, safeName);
        if (cur.ok) { fs.writeFileSync(backupPath, cur.buf); } else { try { fs.unlinkSync(backupPath); } catch { /* ignore */ } }
        const rec = {
          actionId: a.id, rule: a.rule, file, backup: cur.ok ? backupPath : null,
          beforeExists: cur.ok || isLink, beforeSha: cur.ok ? sha256(cur.buf) : null,
          beforeIsSymlink: isLink, linkTarget, afterSha: null, afterLink: null, afterExists: null, at: nowIso(),
        };
        backupFiles.push(rec);
        let r;
        try { r = performAction(a, env); } catch (e) { r = { ok: false, message: `执行异常: ${errMessage(e)}` }; }
        if (!r.ok) {
          p.results[a.id] = { status: 'failed', message: r.message, at: nowIso(), beforeSha: rec.beforeSha };
          continue;
        }
        // 写后若实际未变化（例如 perform 判断已无重复），验证按规则可能通过或 noop
        let vr;
        try { vr = verifyAction(a, env); } catch (e) { vr = { ok: false, message: `验证异常: ${errMessage(e)}` }; }
        let now = { ok: false }; let nowLink = null;
        try {
          const nl = fs.lstatSync(file);
          if (nl.isSymbolicLink()) nowLink = fs.readlinkSync(file); else now = readBuffer(file);
        } catch { /* 动作可能移除了文件/链接 */ }
        if (vr.ok) {
          rec.afterSha = now.ok ? sha256(now.buf) : null;
          rec.afterLink = nowLink;
          rec.afterExists = now.ok || !!nowLink;
          const changed = rec.afterExists !== rec.beforeExists
            || rec.afterSha !== rec.beforeSha
            || (nowLink || null) !== (rec.beforeIsSymlink ? rec.linkTarget : null);
          p.results[a.id] = { status: changed ? 'success' : 'noop', message: `${r.message}；${vr.message}`, at: nowIso(), beforeSha: rec.beforeSha, afterSha: rec.afterSha };
        } else {
          // 自动回滚该动作
          let rolled = false;
          try {
            if (rec.beforeIsSymlink && rec.linkTarget) {
              try { removeSymlink(file); } catch { /* ignore */ }
              fs.symlinkSync(rec.linkTarget, file, 'junction');
              rolled = true;
            } else if (rec.backup && fs.existsSync(rec.backup)) {
              atomicWrite(file, fs.readFileSync(rec.backup));
              rolled = true;
            }
          } catch { /* ignore */ }
          p.results[a.id] = { status: rolled ? 'auto_rolled_back' : 'verify_failed', message: `${vr.message}${rolled ? '；已自动还原备份' : ''}`, at: nowIso(), beforeSha: rec.beforeSha };
        }
      }
      const b = st.backups[planId] || { planId, createdAt: nowIso(), files: [], rolledBackAt: null };
      // 同一文件可能被多个动作修改：只记录真正成功的改动，回滚时按倒序恢复各动作的前态
      // （beforeExists=false 表示执行前文件不存在，也要保留，用于回滚时删除新文件）
      const succeededRecords = backupFiles.filter((r) => p.results[r.actionId] && p.results[r.actionId].status === 'success');
      b.files = b.files.concat(succeededRecords);
      b.rolledBackAt = null;
      if (b.files.length > 0) st.backups[planId] = b;

      const statuses = p.actions.filter((a) => p.approved.includes(a.id)).map((a) => (p.results[a.id] && p.results[a.id].status) || 'missing');
      const okCount = statuses.filter((s) => s === 'success' || s === 'noop').length;
      const badCount = statuses.filter((s) => s !== 'success' && s !== 'noop').length;
      const allApprovedDone = approvedActions.every((a) => p.results[a.id] && (p.results[a.id].status === 'success' || p.results[a.id].status === 'noop'));
      if (allApprovedDone && p.approved.length === p.actions.length) p.status = 'executed';
      else if (allApprovedDone && p.approved.length < p.actions.length) p.status = 'partially_executed';
      else if (okCount > 0) p.status = 'partially_executed';
      else p.status = 'failed';
      p.executedAt = nowIso();
      return { ok: badCount === 0, executed: idx - skippedDone, okCount, badCount, skippedDone, plan: p, pendingUnapproved: p.actions.filter((a) => !p.approved.includes(a.id)).length };
    });
    if (result.notFound) return { ok: false, error: `计划不存在: ${planId}` };
    if (result.error || result.needsConfirmation || result.dryRun) {
      if (result.needsConfirmation) return { ok: false, needsConfirmation: true, planId, pending: result.pending, message: '计划尚未确认：先调用 autofix_confirm 确认动作（低风险策略确认由 autoConfirmLow 控制）' };
      return result.error ? { ok: false, error: result.error } : result;
    }
    const p = result.plan;
    lastSelfWriteAt = Date.now();
    const postAudit = await audit({ profile: p.profile || 'active', scope: 'all', deep: false, llm: false });
    const summary = {
      ok: result.ok, planId, status: p.status, executed: result.executed, okCount: result.okCount, badCount: result.badCount,
      skippedDone: result.skippedDone, pendingUnapproved: result.pendingUnapproved,
      results: p.actions.map((a) => ({ id: a.id, rule: a.rule, risk: a.risk, target: a.target, status: p.results[a.id] ? p.results[a.id].status : 'not_run', message: p.results[a.id] ? truncateStr(p.results[a.id].message, 220) : '' })),
      postAudit: { auditId: postAudit.auditId, summary: postAudit.summary },
    };
    await mutate((st) => {
      if (st.plans[planId]) {
        for (const a of st.plans[planId].actions) {
          if (p.results[a.id]) st.plans[planId].results[a.id] = p.results[a.id];
        }
        st.plans[planId].status = p.status;
        st.plans[planId].executedAt = p.executedAt;
      }
      if (st.backups[planId] === undefined && p.status !== 'failed') { /* backups written below if any */ }
      st.audits[postAudit.auditId] = { auditId: postAudit.auditId, createdAt: postAudit.createdAt, profile: postAudit.options.profile, scope: 'all', deep: false, summary: postAudit.summary, stats: postAudit.stats };
      st.latestAuditId = postAudit.auditId;
      st.executions.push({ type: 'execute', at: nowIso(), planId, status: p.status, executed: result.executed, okCount: result.okCount, badCount: result.badCount, postAudit: postAudit.summary });
    });
    appendHistory({ type: 'execute', planId, status: p.status, executed: result.executed, okCount: result.okCount, badCount: result.badCount });
    log('info', `execute ${planId}: ${p.status} (${result.okCount} ok / ${result.badCount} bad)`);
    return summary;
  }

  async function rollback(planId, opts = {}) {
    const result = await mutate(async (st) => {
      const p = st.plans[planId];
      if (!p) return { notFound: true };
      const b = st.backups[planId];
      if (!b || !Array.isArray(b.files) || b.files.length === 0) return { error: '该计划没有可回滚的备份（可能未执行或全部为 noop）' };
      const out = [];
      // 同一文件多个动作：倒序恢复，确保最终回到最初备份
      for (const rec of [...b.files].reverse()) {
        try {
          let curStat = null;
          try { curStat = fs.lstatSync(rec.file); } catch { /* absent */ }
          let curBuf = null; let curLink = null;
          if (curStat) {
            if (curStat.isSymbolicLink()) curLink = fs.readlinkSync(rec.file);
            else { const rb = readBuffer(rec.file); if (rb.ok) curBuf = rb.buf; }
          }
          const curSha = curBuf ? sha256(curBuf) : null;
          // 与动作执行后的终态比对：文件内容（sha 或不存在）与链接（目标或不存在）都要一致
          const conflict = curSha !== (rec.afterSha || null) || (curLink || null) !== (rec.afterLink || null);
          if (conflict && opts.force !== true) {
            out.push({ actionId: rec.actionId, file: rec.file, status: 'conflict', message: '文件在执行后又被改动，拒绝覆盖（确认后用 force:true）' });
            continue;
          }
          if (!rec.beforeExists) {
            if (curStat) { if (curStat.isSymbolicLink()) removeSymlink(rec.file); else fs.unlinkSync(rec.file); }
            out.push({ actionId: rec.actionId, file: rec.file, status: 'success', message: '已恢复为执行前的“文件不存在”状态' });
            continue;
          }
          if (rec.beforeIsSymlink) {
            if (curStat) { if (curStat.isSymbolicLink()) removeSymlink(rec.file); else fs.unlinkSync(rec.file); }
            fs.symlinkSync(rec.linkTarget, rec.file, 'junction');
            const targetNow = fs.readlinkSync(rec.file);
            if (targetNow !== rec.linkTarget) { out.push({ actionId: rec.actionId, file: rec.file, status: 'failed', message: '恢复后符号链接目标不符' }); continue; }
            out.push({ actionId: rec.actionId, file: rec.file, status: 'success', message: '已恢复执行前的符号链接/junction' });
            continue;
          }
          if (!rec.backup || !fs.existsSync(rec.backup)) { out.push({ actionId: rec.actionId, file: rec.file, status: 'missing_backup', message: '备份文件缺失' }); continue; }
          if (curStat && curStat.isSymbolicLink()) removeSymlink(rec.file);
          atomicWrite(rec.file, fs.readFileSync(rec.backup));
          const after = readBuffer(rec.file);
          if (!after.ok || sha256(after.buf) !== rec.beforeSha) { out.push({ actionId: rec.actionId, file: rec.file, status: 'failed', message: '恢复后哈希与备份不符' }); continue; }
          out.push({ actionId: rec.actionId, file: rec.file, status: 'success', message: '已恢复执行前内容并校验 SHA256' });
        } catch (e) {
          out.push({ actionId: rec.actionId, file: rec.file, status: 'failed', message: errMessage(e) });
        }
      }
      const anySuccess = out.some((r) => r.status === 'success');
      const anyFail = out.some((r) => r.status !== 'success');
      if (anySuccess) { b.rolledBackAt = nowIso(); p.rolledBackAt = nowIso(); p.status = anyFail ? 'partially_rolled_back' : 'rolled_back'; }
      st.executions.push({ type: 'rollback', at: nowIso(), planId, rolled: out.filter((r) => r.status === 'success').length, conflicts: out.filter((r) => r.status === 'conflict').length });
      return { ok: !anyFail, planId, status: p.status, rolled: out.filter((r) => r.status === 'success').length, results: out };
    });
    if (result.notFound) return { ok: false, error: `计划不存在: ${planId}` };
    if (result.error) return { ok: false, error: result.error };
    appendHistory({ type: 'rollback', planId, ok: result.ok, rolled: result.rolled });
    // 复核
    let postAudit = null;
    try {
      const st = loadState();
      const profile = st.plans[planId] ? st.plans[planId].profile : 'active';
      lastSelfWriteAt = Date.now();
      const rep = await audit({ profile: profile || 'active', scope: 'all', deep: false, llm: false });
      postAudit = { auditId: rep.auditId, summary: rep.summary };
    } catch { /* 回滚结果已确定 */ }
    return { ...result, postAudit };
  }

  async function auto(opts = {}) {
    if (autoBusy) return { ok: true, stage: 'busy_skipped', message: '已有自动修复流程在运行，本次跳过' };
    autoBusy = true;
    try {
      const profile = opts.profile || 'active';
      const deep = opts.deep === undefined ? cfg.deep : opts.deep === true;
      const autoConfirmLow = opts.autoConfirmLow === undefined ? cfg.autoConfirmLow : opts.autoConfirmLow === true;
      const autoConfirmContainment = opts.autoConfirmContainment === undefined ? cfg.autoConfirmContainment : opts.autoConfirmContainment === true;
      const shouldExecute = opts.execute !== false;
      const a = await audit({ profile, deep });
      const llmBrief = a.llm ? {
        ok: a.llm.ok === true, skipped: !!a.llm.skipped, budgetExhausted: !!a.llm.budgetExhausted,
        failureBackoff: !!a.llm.failureBackoff, error: a.llm.error ? String(a.llm.error).slice(0, 240) : null,
        retryAfter: a.llm.retryAfter || null,
      } : null;
      const pl = await plan({ auditId: a.auditId, autoConfirmLow });
      const p = pl.plan;
      const base = { auditId: a.auditId, auditSummary: a.summary, stats: a.stats, llm: llmBrief, planId: p.planId, actions: p.actions.length };
      if (p.actions.length === 0) {
        await mutate((st) => { st.lastAutoRun = { at: nowIso(), auditId: a.auditId, planId: p.planId, stage: 'nothing_to_fix', summary: a.summary, llm: llmBrief }; });
        return { ok: true, stage: 'nothing_to_fix', ...base, plan: planSummary(p) };
      }
      const notRejected = (x) => !Array.isArray(p.rejected) || !p.rejected.includes(x.id);
      const lowIds = p.actions.filter((x) => x.risk === 'low' && x.policyConfirmable === true && notRejected(x)).map((x) => x.id);
      const containIds = p.actions.filter((x) => x.risk !== 'low' && x.policyConfirmable === true && notRejected(x)).map((x) => x.id);
      const autoIds = [...(autoConfirmLow ? lowIds : []), ...(autoConfirmContainment ? containIds : [])];
      if (autoIds.length > 0) {
        await confirm(p.planId, { approve: autoIds, by: 'policy:autoConfirm' });
      }
      const fresh = loadState().plans[p.planId];
      if (!shouldExecute) {
        await mutate((st) => { st.lastAutoRun = { at: nowIso(), auditId: a.auditId, planId: p.planId, stage: 'planned', actions: p.actions.length, llm: llmBrief }; });
        return { ok: true, stage: 'planned', ...base, plan: planSummary(fresh), planDetail: fresh };
      }
      if (!fresh || fresh.approved.length === 0) {
        await mutate((st) => { st.lastAutoRun = { at: nowIso(), auditId: a.auditId, planId: p.planId, stage: 'awaiting_confirmation', actions: p.actions.length, llm: llmBrief }; });
        return { ok: true, stage: 'awaiting_confirmation', ...base, plan: planSummary(fresh || p), message: `${p.actions.length} 项修复等待确认（不满足自动确认策略的动作需显式确认）` };
      }
      const ex = await execute(p.planId, {});
      const pending = fresh.actions.filter((x) => !fresh.approved.includes(x.id)).map((x) => ({ id: x.id, rule: x.rule, risk: x.risk, title: x.title, target: x.target }));
      const stage = ex.ok ? (pending.length > 0 ? 'executed_with_pending_confirmation' : 'executed') : 'execution_failed';
      await mutate((st) => { st.lastAutoRun = { at: nowIso(), auditId: a.auditId, planId: p.planId, stage, actions: p.actions.length, okCount: ex.okCount, badCount: ex.badCount, pending: pending.length, llm: llmBrief }; });
      return { ...ex, stage, ...base, planId: p.planId, plan: planSummary(loadState().plans[p.planId] || fresh), pendingConfirmation: pending };
    } finally { autoBusy = false; }
  }

  function status(opts = {}) {
    const st = loadState();
    const now = Date.now();
    const limit = Math.min(50, Math.max(1, Number(opts.limit) || 8));
    const plans = Object.values(st.plans).map(planSummary).sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
    const pending = plans.filter((p) => ['awaiting_confirmation', 'partially_approved', 'approved', 'partially_executed'].includes(p.status));
    const awaiting = plans.filter((p) => p.status === 'awaiting_confirmation').length;
    const latestAudit = st.latestAuditId ? (st.audits[st.latestAuditId] || null) : null;
    const budget = llmBudgetSnapshot(st, cfg.llm, now);
    const backoffUntil = Number(st.llmBackoffUntil) || 0;
    const inBackoff = cfg.llm.failureBackoffMinutes > 0 && backoffUntil > now;
    return {
      ok: true,
      plugin: { name: 'dsh-paladin', version: '1.7.0' },
      host: { version: env.hostVersion, dshHome, dshRoot: env.dshRoot, pid: process.pid },
      config: cfg,
      paths: { baseDir, stateFile, reportsDir, backupsDir, historyFile },
      latestAudit,
      health: (latestAudit && latestAudit.health) || null,
      runtime: { enabled: cfg.runtime.enabled, storedEvents: Array.isArray(st.runtimeEvents) ? st.runtimeEvents.length : 0, last24h: Array.isArray(st.runtimeEvents) ? st.runtimeEvents.filter((e) => Date.now() - Date.parse(e.at || '') <= 24 * 3600 * 1000).length : 0, config: cfg.runtime },
      llm: {
        enabled: cfg.llm.enabled, provider: cfg.llm.provider || '(agent default)', model: cfg.llm.model || '(agent default)',
        autoConfirm: cfg.llm.autoConfirm, minConfidence: cfg.llm.minConfidence, hostCallerInjected: typeof llmCaller === 'function',
        agentRepair: cfg.llm.agentRepair, agentRepairMaxFileBytes: cfg.llm.agentRepairMaxFileBytes,
        cacheMinutes: cfg.llm.cacheMinutes, maxEvidenceChars: cfg.llm.maxEvidenceChars, maxTokens: cfg.llm.maxTokens,
        maxCallsPerHour: cfg.llm.maxCallsPerHour, maxCallsPerDay: cfg.llm.maxCallsPerDay,
        maxTokensPerHour: cfg.llm.maxTokensPerHour, maxTokensPerDay: cfg.llm.maxTokensPerDay,
        callsLastHour: budget.hourCalls, callsLast24h: budget.dayCalls,
        tokensLastHour: budget.tokensHour, tokensLast24h: budget.tokensDay,
        budgetExhausted: budget.exhausted && !inBackoff,
        failureBackoffMinutes: cfg.llm.failureBackoffMinutes,
        failureStreak: Number(st.llmFailureStreak) || 0,
        lastError: st.llmLastError || null, lastErrorAt: st.llmLastErrorAt || null, lastErrorKind: st.llmLastErrorKind || null,
        backoffUntil: inBackoff ? new Date(backoffUntil).toISOString() : null,
        retryAt: inBackoff ? new Date(backoffUntil).toISOString() : (budget.exhausted ? budget.retryAt : null),
        evidenceChangedAt: st.llmCache && st.llmCache.at ? new Date(st.llmCache.at).toISOString() : null,
      },
      plans: { total: plans.length, pendingConfirmation: pending.length, awaitingConfirmation: awaiting, recent: plans.slice(0, limit) },
      lastAutoRun: st.lastAutoRun || null,
      recentExecutions: st.executions.slice(-limit).reverse(),
      backups: Object.values(st.backups).slice(-limit).map((b) => ({ planId: b.planId, createdAt: b.createdAt, files: b.files.length, rolledBackAt: b.rolledBackAt || null })),
    };
  }

  /** 运行时事件哨兵写入（批量）：保存最近 24h 事件供运行期分析与 LLM 诊断。 */
  async function recordRuntimeEvents(events) {
    const batch = (Array.isArray(events) ? events : [events]).filter((e) => e && typeof e === 'object' && e.kind);
    if (batch.length === 0) return { ok: true, stored: 0 };
    return mutate((st) => {
      if (!Array.isArray(st.runtimeEvents)) st.runtimeEvents = [];
      for (const e of batch) st.runtimeEvents.push({ at: e.at || nowIso(), kind: String(e.kind), severity: e.severity || 'medium', message: String(e.message || '').slice(0, 700), signature: e.signature, tool: e.tool || undefined, sessionId: e.sessionId || undefined, turn: e.turn, step: e.step });
      if (st.runtimeEvents.length > 300) st.runtimeEvents = st.runtimeEvents.slice(-300);
      return { ok: true, stored: st.runtimeEvents.length };
    });
  }

  function getPlan(planId) { return loadState().plans[planId] || null; }
  function getConfig() { return cfg; }
  function getPaths() { return { baseDir, stateFile, reportsDir, backupsDir, logsDir, dshHome }; }
  function getLastSelfWriteAt() { return lastSelfWriteAt; }

  return { env, config: cfg, log, audit, plan, confirm, execute, rollback, auto, status, readReport, getPlan, planSummary, getConfig, getPaths, recordRuntimeEvents, getLastSelfWriteAt };
}
