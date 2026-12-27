/**
 * v1.6.2 回归：watch 触发审计的噪声过滤与最小间隔节流。
 * 只测纯函数（isVolatileWatchName / watchAuditDelayMs / normalizeConfig 默认值），
 * 不启动宿主、不写任何真实 profile 数据。
 */
import assert from 'node:assert';
import { isVolatileWatchName } from '../lib/util.js';
import { watchAuditDelayMs } from '../lib/runtime-guard.js';
import { normalizeConfig } from '../lib/service.js';

let passed = 0;
const check = (name, fn) => {
  try { fn(); passed += 1; console.log(`PASS ${name}`); }
  catch (e) { console.error(`FAIL ${name}: ${e && e.message}`); process.exitCode = 1; }
};

check('volatile: 技能失败记录/日志/临时/锁/进程号 一律跳过', () => {
  for (const n of ['.failures.json', 'fail-log-guide/.failures.json', 'fail-log-guide\\.failures.json',
    'x.log', 'a\\b\\run.jsonl', 'state.tmp', 'x.lock', '1.pid']) {
    assert.equal(isVolatileWatchName(n), true, `should ignore: ${n}`);
  }
});

check('volatile: logs/ 与 node_modules/ 子路径跳过', () => {
  assert.equal(isVolatileWatchName('logs/app.log'), true);
  assert.equal(isVolatileWatchName('a\\logs\\b.txt'), true);
  assert.equal(isVolatileWatchName('node_modules/pkg/index.js'), true);
});

check('volatile: 真正的配置/技能入口不跳过', () => {
  for (const n of ['cordis.patch.yml', 'package.json', 'SKILL.md', 'compatibility.json',
    'skills/foo/SKILL.md', '.agent-presets/x.yml', 'prompt-inject.md', '']) {
    assert.equal(isVolatileWatchName(n), false, `should keep: ${n}`);
  }
});

check('watchAuditDelayMs: 未到最小间隔返回剩余等待；到点/首次返回 0', () => {
  const now = 1_000_000_000;
  const min = 10 * 60 * 1000;
  assert.equal(watchAuditDelayMs({ lastRunAt: 0, minIntervalMs: min, now }), 0, 'first run no wait');
  assert.equal(watchAuditDelayMs({ lastRunAt: now - 30_000, minIntervalMs: min, now }), min - 30_000);
  assert.equal(watchAuditDelayMs({ lastRunAt: now - 11 * 60 * 1000, minIntervalMs: min, now }), 0);
  assert.equal(watchAuditDelayMs({ lastRunAt: now - 1000, minIntervalMs: 0, now }), 0, '0 disables throttle');
});

check('normalizeConfig: watchMinIntervalMinutes 默认 10、可配、非法回落', () => {
  assert.equal(normalizeConfig({}).watchMinIntervalMinutes, 10);
  assert.equal(normalizeConfig({ watchMinIntervalMinutes: 3 }).watchMinIntervalMinutes, 3);
  assert.equal(normalizeConfig({ watchMinIntervalMinutes: 0 }).watchMinIntervalMinutes, 0);
  assert.equal(normalizeConfig({ watchMinIntervalMinutes: 'bogus' }).watchMinIntervalMinutes, 10);
  assert.deepEqual(normalizeConfig({}).watchIgnore, []);
  assert.deepEqual(normalizeConfig({ watchIgnore: ['tmpdir', 5, ''] }).watchIgnore, ['tmpdir']);
});

check('normalizeConfig: LLM 预算默认值仍受硬闸（未放宽默认）', () => {
  const llm = normalizeConfig({}).llm;
  assert.equal(llm.maxCallsPerDay, 20);
  assert.equal(llm.maxTokensPerDay, 300000);
});

console.log(`\n${passed} watch-fix checks passed.`);
