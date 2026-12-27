/**
 * 运行期哨兵：监听宿主执行任务时的事件（agent/error、api-session/error、request-error、compaction 错误、tools/result 失败），
 * 汇总为运行期证据供 LLM 诊断；同时向 service 提供纯函数分析（分组/计数/运行期 findings/健康分）。
 */
import { shortHash } from './util.js';

function errText(e) {
  if (e === undefined || e === null) return '';
  if (typeof e === 'string') return e;
  if (typeof e === 'object') {
    const m = e.message || e.error || e.reason || e.code;
    if (typeof m === 'string' && m) return m;
    try { return JSON.stringify(e); } catch { return String(e); }
  }
  return String(e);
}

export function runtimeSignature(kind, message, tool) {
  let s = String(message || '').toLowerCase()
    .replace(/\d{4}-\d\d-\d\d[t ]?[\d:.+-]*z?/g, '<ts>')
    .replace(/session-[0-9a-f-]{8,}/g, '<session>')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '<uuid>')
    .replace(/\b\d+\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
  return `${kind}|${tool || ''}|${s}`;
}

/**
 * 运行期事件触发的自动审计最小间隔：首个事件等防抖；两次运行期审计之间至少 minIntervalMs。
 * 运行期故障可以高频持续（例如每几十秒一次压缩失败），无节流会把每个新事件都喂给 LLM。
 */
export function runtimeAuditDelayMs({ lastRunAt = 0, minIntervalMs = 0, debounceMs = 0, now = Date.now() } = {}) {
  const min = Math.max(0, Number(minIntervalMs) || 0);
  const debounce = Math.max(0, Number(debounceMs) || 0);
  const last = Number(lastRunAt) || 0;
  const since = last > 0 ? now - last : min;
  return Math.max(debounce, Math.max(0, min - since));
}

/**
 * watch 触发的自动审计合并延迟（毫秒）：距上次审计不足 minIntervalMs 时返回需等待的毫秒数，
 * 否则返回 0（表示可立即进入 debounce 后的审计）。用于压住 DSH 自身高频写入造成的审计风暴。
 */
export function watchAuditDelayMs({ lastRunAt = 0, minIntervalMs = 0, now = Date.now() } = {}) {
  const min = Math.max(0, Number(minIntervalMs) || 0);
  const last = Number(lastRunAt) || 0;
  if (min <= 0 || last <= 0) return 0;
  const since = now - last;
  return since < min ? Math.max(0, min - since) : 0;
}

/** 把原始事件流聚合为运行期 findings（确定性的"是否发生了故障"证据，诊断仍交给 LLM）。 */
export function analyzeRuntimeEvents(events, cfg = {}) {
  const list = Array.isArray(events) ? events : [];
  const windowMinutes = Number(cfg.windowMinutes) > 0 ? Number(cfg.windowMinutes) : 30;
  const now = Date.now();
  const recent = [];
  for (const e of list) {
    if (!e || typeof e !== 'object') continue;
    const t = Date.parse(e.at || '');
    if (!Number.isFinite(t)) continue;
    if (now - t > windowMinutes * 60000) continue;
    if (t - now > 5 * 60000) continue;
    recent.push(e);
  }
  const byKind = {};
  const groups = new Map();
  for (const e of recent) {
    byKind[e.kind] = (byKind[e.kind] || 0) + 1;
    const sig = e.signature || runtimeSignature(e.kind, e.message, e.tool);
    if (!groups.has(sig)) groups.set(sig, { sig, kind: e.kind, tool: e.tool || null, severity: e.severity || 'medium', messages: [], sessionIds: new Set(), count: 0, firstAt: e.at, lastAt: e.at });
    const g = groups.get(sig);
    g.count += 1;
    if (g.messages.length < 5) g.messages.push(String(e.message || '').slice(0, 500));
    if (e.sessionId) g.sessionIds.add(e.sessionId);
    if (Date.parse(e.at) < Date.parse(g.firstAt)) g.firstAt = e.at;
    if (Date.parse(e.at) > Date.parse(g.lastAt)) g.lastAt = e.at;
    if (e.severity === 'high') g.severity = 'high';
  }
  const findings = [];
  const thresholds = { 'tool-error': Number(cfg.toolErrorThreshold) > 0 ? Number(cfg.toolErrorThreshold) : 3, 'request-error': Number(cfg.requestErrorThreshold) > 0 ? Number(cfg.requestErrorThreshold) : 3 };
  const labels = {
    'agent-error': '任务执行中 Agent 步骤/回合报错', 'session-error': 'Agent 在回合之外失败', 'request-error': '模型请求失败（重试/熔断路径）',
    'compaction-error': '上下文压缩失败', 'tool-error': '工具调用失败', 'subagent-error': '子代理运行失败',
  };
  for (const g of groups.values()) {
    const threshold = thresholds[g.kind] || 1;
    if (g.count < threshold) continue;
    if (cfg.enabled === false) continue;
    const severity = g.kind === 'tool-error' ? (g.count >= threshold * 2 ? 'high' : 'medium') : (g.kind === 'request-error' ? (g.count >= threshold * 2 ? 'high' : 'medium') : 'high');
    const id = `rt-${shortHash(g.sig, 10)}`;
    const title = `${labels[g.kind] || `运行期异常(${g.kind})`} ×${g.count}${g.tool ? `（工具 ${g.tool}）` : ''}`;
    const detail = `最近 ${windowMinutes} 分钟内出现 ${g.count} 次同类运行期事件（${g.kind}${g.tool ? `，tool=${g.tool}` : ''}），涉及 ${g.sessionIds.size || 1} 个会话；最近一条：${g.messages[g.messages.length - 1] || '(无消息)'}。这是任务执行过程中的真实失败证据，需由 LLM 结合配置判断根因；若与某个插件/技能/模型路由相关，先隔离再验证。`;
    findings.push({
      id, rule: `runtime-${g.kind}`, severity, profile: 'runtime', source: 'runtime', target: g.tool ? `runtime:${g.kind}:${g.tool}` : `runtime:${g.kind}`,
      title, detail, confidence: 0.99,
      evidence: g.messages.slice(-3).map((m) => `${g.kind}: ${m}`),
      runtime: { signature: g.sig, kind: g.kind, tool: g.tool, count: g.count, firstAt: g.firstAt, lastAt: g.lastAt, sessionIds: [...g.sessionIds].slice(0, 5) },
    });
  }
  return {
    windowMinutes, events: recent.length, stored: list.length, byKind, groups: groups.size,
    findings, summary: { events: recent.length, groups: groups.size, findings: findings.length, byKind },
    recent: recent.slice(-40).map((e) => ({ at: e.at, kind: e.kind, severity: e.severity, tool: e.tool || undefined, sessionId: e.sessionId || undefined, message: String(e.message || '').slice(0, 300) })),
  };
}

export function computeHealth(findings, runtimeStats) {
  let score = 100;
  const by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of Array.isArray(findings) ? findings : []) {
    const s = by[f.severity] !== undefined ? f.severity : 'info';
    by[s] += 1;
    score -= s === 'critical' ? 30 : s === 'high' ? 14 : s === 'medium' ? 6 : s === 'low' ? 2 : 0;
  }
  const rtEvents = runtimeStats && runtimeStats.events ? runtimeStats.events : 0;
  score -= Math.min(20, rtEvents);
  score = Math.max(0, Math.min(100, Math.round(score)));
  const status = score >= 85 ? 'ok' : score >= 60 ? 'warning' : 'critical';
  return { score, status, findingsBySeverity: by, runtimeEvents: rtEvents };
}

/**
 * 安装宿主事件监听。flush 把缓冲事件写入 service（批量落盘）。
 * 返回 { stop, flush, seen }；可注入 intervalMs=0 由测试手动 flush。
 */
export function createRuntimeGuard({ ctx, service, onEvent, intervalMs = 1500 } = {}) {
  const offs = [];
  const buffer = [];
  const recent = [];
  let timer = null;
  let stopped = false;
  const seen = [];
  const log = (m) => { try { service.log('warn', `runtime guard: ${m}`); } catch { /* ignore */ } };
  const take = () => { const b = buffer.splice(0, buffer.length); seen.push(...b.map((x) => x.kind)); if (seen.length > 200) seen.splice(0, seen.length - 200); return b; };
  const flush = () => {
    const batch = take();
    if (batch.length === 0) return Promise.resolve();
    try {
      const p = service.recordRuntimeEvents(batch);
      if (p && typeof p.catch === 'function') return p.catch((e) => log(`flush failed: ${errText(e)}`));
      return Promise.resolve();
    } catch (e) { log(`flush failed: ${errText(e)}`); return Promise.resolve(); }
  };
  if (intervalMs > 0) {
    timer = setInterval(() => { flush().then(() => { if (buffer.length === 0 && typeof onEvent === 'function') { /* 由 onEvent 的通知节流，此处不重复触发 */ } }); }, intervalMs);
    if (timer.unref) timer.unref();
  }
  const record = (kind, severity, message, extra = {}) => {
    if (stopped) return;
    const msg = String(message || '').replace(/\s+/g, ' ').trim().slice(0, 700) || '(empty error message)';
    const ev = { at: new Date().toISOString(), kind, severity, message: msg, signature: runtimeSignature(kind, msg, extra.tool), ...extra };
    buffer.push(ev);
    if (buffer.length > 120) buffer.splice(0, buffer.length - 120);
    recent.push(ev);
    if (recent.length > 150) recent.splice(0, recent.length - 150);
    if (typeof onEvent === 'function') { try { onEvent(ev, recent); } catch { /* ignore */ } }
  };
  const on = (name, fn) => {
    if (!ctx || typeof ctx.on !== 'function') return;
    try {
      const d = ctx.on(name, fn);
      if (typeof d === 'function') offs.push(d);
      else if (d && typeof d.dispose === 'function') offs.push(() => d.dispose());
    } catch (e) { log(`listen ${name} failed: ${errText(e)}`); }
  };

  on('agent/error', (payload) => {
    try {
      const a = payload && payload.agent;
      const sid = (a && a.session && a.session.id) || (a && a.sessionId) || null;
      record('agent-error', 'high', errText(payload && payload.error), { sessionId: sid || undefined, turn: payload && payload.turn, step: payload && payload.step });
    } catch { /* ignore */ }
  });
  on('api-session/error', (sessionId, message) => {
    try { record('session-error', 'high', errText(message), { sessionId: sessionId || undefined }); } catch { /* ignore */ }
  });
  // [DSH 0.4.0 兼容] agent/request-error 已移除，改由 agent/request-finish 在每次尝试结束时派发（含成功）；
  // 旧宿主仍可能只发 request-error，两个事件都挂，按各自 payload 形状取错。
  const onRequestFailure = (payload, next) => {
    try {
      const reason = payload && payload.reason;
      const failed = reason ? (reason.kind === 'error' || reason.kind === 'aborted') : true;
      if (failed) {
        const fail = (reason && reason.failure) || (payload && payload.failure) || null;
        const msg = fail ? (fail.message || [fail.code, fail.type].filter(Boolean).join(' ') || errText(fail)) : 'model request failed';
        const a = payload && payload.agent;
        const cfg = payload && payload.config;
        const provider = (cfg && cfg.provider) || (payload && payload.provider);
        record('request-error', payload && payload.retryPolicy ? 'medium' : 'high', `${provider ? `${provider}: ` : ''}${msg}`, {
          sessionId: (a && a.session && a.session.id) || undefined, turn: payload && payload.turn, step: payload && payload.step,
        });
      }
    } catch { /* ignore */ }
    return typeof next === 'function' ? next() : undefined;
  };
  on('agent/request-finish', onRequestFailure);
  on('agent/request-error', onRequestFailure);
  on('compaction/summary-error', (payload, next) => {
    try {
      record('compaction-error', 'high', errText(payload && payload.error), { sessionId: (payload && payload.session && payload.session.id) || undefined });
    } catch { /* ignore */ }
    return next();
  });
  on('tools/result', (exec, result) => {
    try {
      const tool = (exec && (exec.toolName || exec.name || (exec.tool && exec.tool.name))) || (result && result.toolName) || '';
      if (/^autofix_/.test(String(tool))) return; // 避免自身工具失败触发递归
      const bad = !!(result && (result.isError === true || result.ok === false || result.error || result.status === 'error' || result.status === 'failed'));
      if (!bad) return;
      const a = exec && exec.agent;
      const sid = (a && a.session && a.session.id) || (exec && exec.sessionId) || undefined;
      record('tool-error', 'medium', `${tool || 'tool'}: ${errText(result.error || result.message || result.output || result.content || result)}`, { tool: tool || undefined, sessionId: sid });
    } catch { /* ignore */ }
  });
  on('subagent/end', (info) => {
    try {
      const bad = info && (info.error || info.status === 'failed' || info.stopReason === 'error' || info.outcome === 'failed');
      if (bad) record('subagent-error', 'medium', errText(info.error || info.stopReason || info.status || info), { sessionId: (info && (info.sessionId || info.parentSessionId)) || undefined });
    } catch { /* ignore */ }
  });

  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (timer) { clearInterval(timer); timer = null; }
    flush();
    while (offs.length) { try { const d = offs.pop(); d(); } catch { /* ignore */ } }
  };
  return { stop, flush, seen, listeners: offs.length };
}
