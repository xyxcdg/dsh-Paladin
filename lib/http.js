/**
 * 纯后端 HTTP API（同源 /dsh-autofix/api/*）：给外部脚本/计划任务/其他 agent 调用。
 * 写操作要求自定义头 X-Dsh-Autofix: 1（挡住任意网页跨站表单）；
 * 路由是否另需 DSH 会话鉴权由宿主 webServer 决定。
 */
import { compactFinding, compactPlan } from './tools.js';

function sendJson(res, status, payload) {
  try {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify(payload));
  } catch { /* response gone */ }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk.toString();
      if (raw.length > 65536) { reject(new Error('body too large')); req.destroy(); }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (e) { reject(new Error(`invalid JSON body: ${e.message}`)); }
    });
    req.on('error', reject);
  });
}

export function createHandler(service) {
  const PREFIX = '/dsh-autofix';
  return async function handle(req, res) {
    let pathname = '/';
    try { pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname; } catch { pathname = req.url || '/'; }
    const route = pathname === PREFIX ? '/' : pathname.startsWith(`${PREFIX}/`) ? pathname.slice(PREFIX.length) : pathname;
    try {
      if (req.method === 'GET' && (route === '/' || route === '/api/' || route === '/api/status')) {
        sendJson(res, 200, service.status({}));
        return;
      }
      if (req.method !== 'POST') { sendJson(res, 404, { ok: false, error: `未知路由: ${req.method} ${route}` }); return; }
      if (req.headers['x-dsh-autofix'] !== '1') {
        sendJson(res, 403, { ok: false, error: '缺少 X-Dsh-Autofix: 1 请求头（防跨站写入）' });
        return;
      }
      const body = await readBody(req);
      if (route === '/api/audit') {
        const r = await service.audit({ profile: body.profile || 'active', scope: body.scope || 'all', deep: body.deep === true });
        const limit = Math.min(300, Math.max(1, Number(body.limit) || 60));
        sendJson(res, 200, { ok: true, auditId: r.auditId, summary: r.summary, mechanicalSummary: r.mechanicalSummary, runtimeSummary: r.runtimeSummary, health: r.health, llm: r.llm, stats: r.stats, createdAt: r.createdAt, findings: r.findings.slice(0, limit).map(compactFinding), truncated: Math.max(0, r.findings.length - limit) });
        return;
      }
      if (route === '/api/plan') {
        const r = await service.plan({ auditId: body.auditId, profile: body.profile || 'active', deep: body.deep === true });
        sendJson(res, 200, { ok: true, plan: compactPlan(r.plan), audit: r.audit });
        return;
      }
      if (route === '/api/confirm') {
        const r = await service.confirm(String(body.planId || ''), { approve: body.approve, reject: body.reject, all: body.all, by: 'http:confirm' });
        sendJson(res, 200, r.ok ? { ok: true, plan: compactPlan(r.plan), unknown: r.unknown } : r);
        return;
      }
      if (route === '/api/execute') {
        sendJson(res, 200, await service.execute(String(body.planId || ''), { dryRun: body.dryRun === true }));
        return;
      }
      if (route === '/api/rollback') {
        sendJson(res, 200, await service.rollback(String(body.planId || ''), { force: body.force === true }));
        return;
      }
      if (route === '/api/auto') {
        const r = await service.auto({ profile: body.profile || 'active', deep: body.deep === true, execute: body.execute !== false, autoConfirmLow: body.autoConfirmLow });
        sendJson(res, 200, r);
        return;
      }
      sendJson(res, 404, { ok: false, error: `未知路由: POST ${route}` });
    } catch (e) {
      sendJson(res, 500, { ok: false, error: String((e && e.message) || e) });
    }
  };
}
