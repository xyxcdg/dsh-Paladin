/**
 * dsh-paladin — DSH 纯后端自动修复插件入口。
 * 只注册宿主侧能力：6 个工具 + /dsh-autofix HTTP API + 周期/文件变更驱动的自动修复。
 * 没有 client 半，不注册任何前端 slot。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createService, normalizeConfig } from './lib/service.js';
import { createHostLlmCaller } from './lib/llm-review.js';
import { createRuntimeGuard, analyzeRuntimeEvents, runtimeAuditDelayMs } from './lib/runtime-guard.js';
import { watchAuditDelayMs } from './lib/runtime-guard.js';
import { toolDefinitions } from './lib/tools.js';
import { createHandler } from './lib/http.js';
import { isVolatileWatchName } from './lib/util.js';

export const name = 'dsh-paladin';
export const VERSION = '1.6.2';

function resilientMount(ctx, kind, build) {
  const warn = (tag, e) => { try { console.warn(`[dsh-paladin] [${kind}] ${tag}: ${String((e && e.message) || e)}`); } catch { /* ignore */ } };
  try {
    if (!ctx || typeof ctx.inject !== 'function') { warn('ctx.inject 不可用，跳过', null); return; }
    ctx.inject([kind], (scope) => {
      try {
        if (!scope || typeof scope.effect !== 'function') { warn('scope.effect 不可用，直接执行', null); try { build(scope); } catch (e) { warn('直接执行失败', e); } return; }
        scope.effect(() => {
          try { return build(scope); } catch (e) { warn('effect 内失败（已降级）', e); return undefined; }
        });
      } catch (e) { warn('mount 失败', e); }
    });
  } catch (e) { warn('inject 失败', e); }
}

export function apply(ctx, config = {}) {
  let service;
  try {
    // LLM 审查由 agent 自己的模型提供：走宿主 ctx.llm.stream + agentDefaultModel.currentSelection()
    const normalized = normalizeConfig(config);
    const llmCall = createHostLlmCaller(ctx, normalized.llm);
    service = createService({ config, logger: ctx && ctx.logger, llmCall });
  } catch (e) {
    try { console.warn(`[dsh-paladin] service init failed: ${String((e && e.message) || e)}`); } catch { /* ignore */ }
    return;
  }

  // 1) Agent tools
  resilientMount(ctx, 'tools', (scope) => {
    for (const def of toolDefinitions(service)) {
      scope.effect(() => scope.tools.register(def));
    }
    service.log('info', 'tools registered: autofix_audit/plan/confirm/execute/rollback/status');
  });

  // 2) Backend HTTP API
  resilientMount(ctx, 'webServer', (scope) => {
    scope.effect(() => scope.webServer.register({
      kind: 'prefix',
      path: '/dsh-autofix',
      handler: (req, res) => {
        const h = createHandler(service);
        Promise.resolve(h(req, res)).catch((e) => {
          try { res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify({ ok: false, error: String((e && e.message) || e) })); } catch { /* ignore */ }
        });
      },
    }));
  });

  // 3) Automation: periodic + filesystem-event driven (plugins/skills/presets/MCP added or removed → re-audit)
  try {
    const cfg = service.config;
    if (typeof ctx.effect === 'function') {
      ctx.effect(() => {
        let stopped = false;
        let initial = null;
        let interval = null;
        let debounce = null;
        let running = false;
        let queued = false;
        let runtimeDebounce = null;
        let lastRuntimeAuditAt = 0;
        let deferred = null;
        let lastAuditAt = 0;
        let runtimeGuard = null;
        const watchers = [];

        const tick = async (tag) => {
          if (stopped) return;
          if (running) { queued = true; return; }
          running = true;
          try {
            do {
              queued = false;
              try {
                const r = await service.auto({ execute: true });
                service.log('info', `auto(${tag}): ${r.stage} audit=${r.auditId || '-'} plan=${r.planId || '-'}`);
              } catch (e) {
                service.log('warn', `auto(${tag}) 失败: ${String((e && e.message) || e)}`);
              }
            } while (queued && !stopped);
            lastAuditAt = Date.now();
          } finally { running = false; }
        };

        const scheduleWatch = (reason) => {
          if (stopped) return;
          // 自己刚改过文件（执行修复/回滚）时，watcher 事件是自写回声：跳过，避免立刻再烧一次 LLM；下一周期或人工/真实变更再审
          try {
            const lastSelf = typeof service.getLastSelfWriteAt === 'function' ? service.getLastSelfWriteAt() : 0;
            if (lastSelf && Date.now() - lastSelf < 90000) {
              service.log('info', `ignore change (${String(reason).slice(0, 120)}) caused by self write`);
              return;
            }
          } catch { /* ignore */ }
          // watch 触发节流：DSH 自身高频写入（会话缓存/日志/技能失败记录等）会让变更事件成串，
          // 保证 watch 触发的审计最多每 watchMinIntervalMinutes 一次；间隔内的变更合并成一次延后审计（不丢弃）。
          const minMs = Math.max(0, Number(cfg.watchMinIntervalMinutes) || 0) * 60000;
          const waitMs = watchAuditDelayMs({ lastRunAt: lastAuditAt, minIntervalMs: minMs, now: Date.now() });
          if (waitMs > 0) {
            if (debounce) { clearTimeout(debounce); debounce = null; }
            if (!deferred) {
              deferred = setTimeout(() => {
                deferred = null;
                lastAuditAt = Date.now();
                service.log('info', `deferred watch audit (${String(reason).slice(0, 80)}) → tick`);
                tick('watch');
              }, waitMs);
              if (deferred.unref) deferred.unref();
              service.log('info', `watch throttle: merge change (${String(reason).slice(0, 80)}) → audit in ${Math.round(waitMs / 1000)}s`);
            }
            return;
          }
          if (debounce) clearTimeout(debounce);
          debounce = setTimeout(() => {
            debounce = null;
            service.log('info', `change detected (${String(reason).slice(0, 160)}) → schedule auto audit`);
            tick('watch');
          }, cfg.debounceMs);
          if (debounce.unref) debounce.unref();
        };

        if (cfg.intervalMinutes > 0) {
          if (cfg.startupDelaySeconds >= 0) {
            initial = setTimeout(() => { tick('startup'); }, Math.max(1000, cfg.startupDelaySeconds * 1000));
            if (initial.unref) initial.unref();
          }
          interval = setInterval(() => { tick('timer'); }, cfg.intervalMinutes * 60000);
          if (interval.unref) interval.unref();
        }

        if (cfg.watch) {
          const D = service.env.dshHome;
          const HOME = service.env.homeDir;
          const ignoreWatchName = (name) => {
            const s = String(name || '');
            if (!s) return false;
            if (isVolatileWatchName(s)) return true; // 噪声文件不作为配置变更触发审计
            for (const pat of cfg.watchIgnore || []) { if (pat && s.includes(pat)) return true; }
            return false;
          };
          const watchPath = (p, opts = {}) => {
            try {
              if (!fs.existsSync(p)) return;
              const w = fs.watch(p, { persistent: false, ...opts }, (event, filename) => {
                const name = String(filename || '');
                if (ignoreWatchName(name)) return; // 噪声文件不作为配置变更触发审计
                scheduleWatch(`${path.basename(p)}${name ? `/${name}` : ''}`);
              });
              w.on('error', () => { /* 忽略单目录 watcher 错误 */ });
              watchers.push(w);
            } catch { /* 某些目录不可 watch，忽略 */ }
          };

          // 根目录：只关心 home 补丁与几个目录条目变化
          try {
            const w = fs.watch(D, { persistent: false }, (event, filename) => {
              const f = String(filename || '');
              if (f === 'cordis.patch.yml' || f === 'profiles' || f === 'skills' || f === '.agent-presets' || f === 'prompt-inject.md' || f === 'AGENTS.md' || f === 'CLAUDE.md' || f === 'plugins' || f === 'memories' || f === 'soul' || f.startsWith('cordis.patch.yml.')) {
                scheduleWatch(`home/${f}`);
                if (f === 'profiles') watchProfileDirs();
              }
            });
            w.on('error', () => {});
            watchers.push(w);
          } catch { /* ignore */ }

          const watchedProfiles = new Set();
          function watchProfileDirs() {
            const root = path.join(D, 'profiles');
            let entries = [];
            try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return; }
            for (const ent of entries) {
              if (!ent.isDirectory()) continue;
              const dir = path.join(root, ent.name);
              if (watchedProfiles.has(dir)) continue;
              watchedProfiles.add(dir);
              watchPath(dir); // package.json / cordis.patch.yml / compatibility.json 变更
              watchPath(path.join(dir, 'node_modules')); // 安装/删除 bundle 时 node_modules 条目变化
            }
          }
          watchProfileDirs();

          // agent 预设、技能库：递归监听（目录小，变化直接重审）
          watchPath(path.join(D, '.agent-presets'), { recursive: true });
          watchPath(path.join(D, 'skills'), { recursive: true });
          watchPath(path.join(HOME, '.agents', 'skills'), { recursive: true });
          for (const extra of service.env.extraSkillDirs || []) watchPath(extra, { recursive: true });
        }

        // 运行期哨兵：监听任务执行事件（agent/error、request-error、compaction/summary-error、tools/result…）
        try {
          if (cfg.runtime && cfg.runtime.enabled !== false) {
            runtimeGuard = createRuntimeGuard({
              ctx, service, intervalMs: 1200,
              onEvent: (_ev, recentEvents) => {
                if (stopped) return;
                // 只有跨过运行期阈值（或高严重度单次故障）才触发 LLM 诊断，避免孤立工具失败也烧模型调用
                let analysis;
                try { analysis = analyzeRuntimeEvents(recentEvents || [_ev], cfg.runtime); } catch { analysis = null; }
                if (!analysis || analysis.findings.length === 0) return;
                if (!runtimeDebounce) {
                  const runtimeMinMs = Math.max(0, Number(cfg.runtime.minIntervalMinutes) || 0) * 60000;
                  const delayMs = runtimeAuditDelayMs({
                    lastRunAt: lastRuntimeAuditAt, minIntervalMs: runtimeMinMs,
                    debounceMs: Math.max(1000, cfg.runtime.debounceMs || 6000), now: Date.now(),
                  });
                  runtimeDebounce = setTimeout(() => {
                    runtimeDebounce = null;
                    lastRuntimeAuditAt = Date.now();
                    service.log('info', 'runtime threshold crossed → schedule LLM diagnosis');
                    tick('runtime');
                  }, delayMs);
                  if (runtimeDebounce.unref) runtimeDebounce.unref();
                }
              },
            });
            service.log('info', `runtime guard installed: listeners=${runtimeGuard.listeners}`);
          }
        } catch (e) {
          service.log('warn', `runtime guard install failed: ${String((e && e.message) || e)}`);
        }

        return () => {
          stopped = true;
          if (initial) clearTimeout(initial);
          if (interval) clearInterval(interval);
          if (debounce) clearTimeout(debounce);
          if (deferred) clearTimeout(deferred);
          if (runtimeDebounce) clearTimeout(runtimeDebounce);
          if (runtimeGuard) { try { runtimeGuard.stop(); } catch { /* ignore */ } }
          for (const w of watchers) { try { w.close(); } catch { /* ignore */ } }
          watchers.length = 0;
        };
      });
    }
  } catch (e) {
    try { console.warn(`[dsh-paladin] scheduler setup failed: ${String((e && e.message) || e)}`); } catch { /* ignore */ }
  }
}

export default { name, apply };
