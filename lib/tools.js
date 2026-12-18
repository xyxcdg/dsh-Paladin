/**
 * Agent 工具面：6 个工具覆盖 审查 → 分析 → 确认 → 执行 → 回滚 → 状态。
 * 输出统一为 JSON 字符串，失败不抛到宿主。
 */
const TEXT_OUTPUT = {
  schema: { type: 'string' },
  render: (args, value) => [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }],
};

function asText(v) { return typeof v === 'string' ? v : JSON.stringify(v, null, 2); }
function guarded(fn) {
  return Promise.resolve().then(fn).then(asText, (e) => asText({ ok: false, error: `工具内部异常：${String((e && e.message) || e)}` }));
}
function compactFinding(f) {
  const o = { id: f.id, rule: f.rule, severity: f.severity, source: f.source || 'mechanical', profile: f.profile || null, target: f.target, title: f.title, detail: String(f.detail || '').slice(0, 420), repairable: !!f.repair };
  if (Number.isFinite(f.confidence)) o.confidence = f.confidence;
  if (Array.isArray(f.evidence) && (f.source === 'llm' || f.source === 'runtime')) o.evidence = f.evidence.slice(0, 4);
  if (f.runtime) o.runtime = f.runtime;
  if (f.repairRejected) o.repairRejected = f.repairRejected;
  if (f.repair) o.repair = { rule: f.repair.rule, risk: f.repair.risk, description: f.repair.description, policyConfirmable: f.repair.policyConfirmable === true };
  return o;
}
function compactPlan(plan) {
  return {
    planId: plan.planId, status: plan.status, profile: plan.profile, createdAt: plan.createdAt, auditId: plan.auditId,
    counts: {
      total: plan.actions.length, approved: plan.approved.length, rejected: plan.rejected.length,
      pending: plan.actions.filter((a) => !plan.approved.includes(a.id) && !plan.rejected.includes(a.id)).length,
    },
    truncated: plan.truncated || 0,
    actions: plan.actions.map((a) => ({
      id: a.id, rule: a.rule, risk: a.risk, source: a.source || 'mechanical', policyConfirmable: a.policyConfirmable === true,
      ...(Number.isFinite(a.confidence) ? { confidence: a.confidence } : {}),
      title: a.title, profile: a.profile, target: a.target, description: a.description,
      status: plan.results && plan.results[a.id] ? plan.results[a.id].status : (plan.approved.includes(a.id) ? 'approved' : plan.rejected.includes(a.id) ? 'rejected' : 'pending'),
      message: plan.results && plan.results[a.id] ? String(plan.results[a.id].message || '').slice(0, 240) : undefined,
    })),
    confirmedAt: plan.confirmedAt, confirmedBy: plan.confirmedBy, executedAt: plan.executedAt, rolledBackAt: plan.rolledBackAt,
  };
}

export function toolDefinitions(service) {
  return [
    {
      name: 'autofix_audit',
      description:
        '自动修复·审查（LLM 驱动）：先采集只读证据（profile、第三方插件 bundle、cordis.patch.yml、home 补丁、MCP 连接器、agent 预设、技能库 SKILL.md、JSON 配置），再交给 agent 自己的默认 LLM 模型（宿主 ctx.llm.stream，模型由 agent 提供）做语义审查；机械规则仅作证据采集与执行安全校验。返回 auditId、LLM 总体判断、分级 findings（source=llm/mechanical）与可修复项；不改任何被审计文件。',
      parameters: {
        type: 'object',
        properties: {
          profile: { type: 'string', description: 'profile 名（desktop/headless/web/freedom…）；active=全部现役 profile（默认，自动跳过 adapt-*/dumpcheck 等探针）；all=连同探针全部审查。' },
          scope: { type: 'string', enum: ['all', 'profiles', 'state'], description: 'all=插件+状态JSON（默认）；profiles=只看 profile 与 bundle；state=只看 DSH_HOME 下插件 JSON 配置。' },
          deep: { type: 'boolean', description: 'true 时额外对第三方插件入口跑 node --check 语法检查（较慢）。' },
          limit: { type: 'number', description: '最多返回多少条 finding，默认 60，最大 300。' },
        },
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => {
          const report = await service.audit({ profile: args.profile || 'active', scope: args.scope || 'all', deep: args.deep === true });
          const limit = Math.min(300, Math.max(1, Number(args.limit) || 60));
          return {
            ok: true, auditId: report.auditId, createdAt: report.createdAt, durationMs: report.durationMs, host: report.host,
            summary: report.summary, mechanicalSummary: report.mechanicalSummary, runtimeSummary: report.runtimeSummary, health: report.health, stats: report.stats, llm: report.llm,
            findings: report.findings.slice(0, limit).map(compactFinding),
            returned: Math.min(limit, report.findings.length),
            truncated: Math.max(0, report.findings.length - limit),
            reportFile: `${service.getPaths().reportsDir}\\${report.auditId}.json`,
          };
        });
      },
    },
    {
      name: 'autofix_plan',
      description:
        '自动修复·分析：把审查发现分析成按风险分级的修复动作清单——low=确定性低风险（去 BOM、去重）；medium 分两类：①确定性止损（停用缺失/损坏的 bundle、隔离损坏技能/预设清单、禁用引用缺失包的补丁行/MCP 行、清理悬空技能链接、从有效备份恢复损坏 YAML/JSON）可由 autoConfirmContainment 策略自动确认；②软风险（engines.dsh 不符）必须显式确认；③LLM 代理修复（agent-repair）可对整个 agent 及其相关文件（提示词/soul/记忆/技能/预设/profile 配置等）做文本编辑（edits/content）；llm.autoConfirm=true 时按置信度策略自动确认，但自动确认仅限配置文件（.yml/.yaml/.json）的 1~3 条小 edits，提示词/人格/技能等语义文件与整文件 content 重写必须显式确认。生成待确认计划并返回 planId；不修改任何文件。',
      parameters: {
        type: 'object',
        properties: {
          auditId: { type: 'string', description: '基于哪次 autofix_audit 的 auditId 生成方案；省略则重新审查。' },
          profile: { type: 'string', description: '没有 auditId 时指定审查的 profile（或 active/all）。' },
          deep: { type: 'boolean', description: '没有 auditId 时是否开启深度语法检查。' },
        },
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => {
          let r;
          if (args.auditId) r = await service.plan({ auditId: args.auditId });
          else r = await service.plan({ auditId: args.auditId, profile: args.profile || 'active', deep: args.deep === true });
          return { ok: true, plan: compactPlan(r.plan), audit: r.audit };
        });
      },
    },
    {
      name: 'autofix_confirm',
      description:
        '自动修复·确认：对待确认计划逐项确认（approve=动作 id 数组）或拒绝（reject）；approve 省略时默认确认全部。只有确认过的动作才会被 autofix_execute 执行。删除/停用第三方 bundle 属于 medium 风险，必须在确认阶段明确列出。',
      parameters: {
        type: 'object',
        properties: {
          planId: { type: 'string', description: 'autofix_plan 返回的 planId。' },
          approve: { type: 'array', items: { type: 'string' }, description: '要确认的动作 id 列表；省略则全部确认。' },
          reject: { type: 'array', items: { type: 'string' }, description: '要拒绝的动作 id 列表。' },
          all: { type: 'boolean', description: 'approve 省略时是否默认全部确认，默认 true。' },
        },
        required: ['planId'],
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => {
          const r = await service.confirm(String(args.planId || ''), { approve: args.approve, reject: args.reject, all: args.all, by: 'tool:autofix_confirm' });
          if (!r.ok) return r;
          return { ok: true, unknown: r.unknown, plan: compactPlan(r.plan) };
        });
      },
    },
    {
      name: 'autofix_execute',
      description:
        '自动修复·执行：只执行计划中已确认且尚未完成的动作。每个动作执行前重新校验当前磁盘状态，先备份原文件到 DSH_HOME/dsh-paladin/backups/<planId>/，原子写入后验证；验证失败自动还原该动作。返回逐项状态与执行后复核摘要。dryRun=true 只校验并预演，不写盘。',
      parameters: {
        type: 'object',
        properties: {
          planId: { type: 'string', description: 'autofix_confirm 确认过的 planId。' },
          dryRun: { type: 'boolean', description: 'true 只预演不写盘（默认 false）。' },
        },
        required: ['planId'],
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => service.execute(String(args.planId || ''), { dryRun: args.dryRun === true }));
      },
    },
    {
      name: 'autofix_rollback',
      description:
        '自动修复·回滚：用执行时的备份恢复该计划改过的全部文件，并校验恢复后的 SHA256。若文件在执行后又被改动，会返回 conflict 并拒绝覆盖；确认无碍后可带 force=true 强制回滚。',
      parameters: {
        type: 'object',
        properties: {
          planId: { type: 'string', description: '已执行过的 planId。' },
          force: { type: 'boolean', description: '冲突时仍强制恢复（默认 false）。' },
        },
        required: ['planId'],
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => service.rollback(String(args.planId || ''), { force: args.force === true }));
      },
    },
    {
      name: 'autofix_status',
      description: '自动修复·状态：查看当前宿主版本、配置（周期/自动确认低风险/深度）、最近审查摘要、待确认与最近计划、最近执行记录和可回滚备份。',
      parameters: {
        type: 'object',
        properties: { limit: { type: 'number', description: '最近计划/执行/备份各返回多少条，默认 8。' } },
        additionalProperties: false,
      },
      output: TEXT_OUTPUT,
      async execute(args = {}) {
        return guarded(async () => service.status({ limit: args.limit }));
      },
    },
  ];
}

export { compactFinding, compactPlan };
