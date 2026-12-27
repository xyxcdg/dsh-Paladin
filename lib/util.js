/**
 * 基础工具：哈希、原子写、宿主路径与宿主库（js-yaml / semver）探测。
 * 只依赖 Node 内置模块；宿主库缺省时优雅降级，不影响插件激活。
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function shortHash(value, n = 12) {
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, n);
}

export function pad2(n) { return String(n).padStart(2, '0'); }

export function compactStamp(d = new Date()) {
  return `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}-${pad2(d.getHours())}${pad2(d.getMinutes())}${pad2(d.getSeconds())}`;
}

export function nowIso() { return new Date().toISOString(); }

export function stripBom(text) {
  return typeof text === 'string' && text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
}

export function bufferHasBom(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 3 && buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF;
}

export function parseJsonTolerant(text) {
  return JSON.parse(stripBom(text));
}

export function errMessage(e) {
  return String((e && e.message) || e || 'unknown error');
}

export function readBuffer(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return { ok: false, error: 'not a regular file' };
    return { ok: true, buf: fs.readFileSync(file), size: st.size, mtimeMs: st.mtimeMs };
  } catch (e) {
    return { ok: false, error: errMessage(e) };
  }
}

/** 同目录临时文件 + rename，避免半截文件。Windows 下 rename 覆盖失败时回退为直接写。 */
export function atomicWrite(file, data) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.autofix-tmp-${process.pid}-${Date.now()}`);
  fs.writeFileSync(tmp, data);
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.writeFileSync(file, data); } finally { try { fs.unlinkSync(tmp); } catch { /* ignore */ } }
  }
}

export function safeReadJson(file) {
  const r = readBuffer(file);
  if (!r.ok) return { ok: false, error: r.error };
  try {
    return { ok: true, value: parseJsonTolerant(r.buf.toString('utf8')), raw: r.buf, mtimeMs: r.mtimeMs };
  } catch (e) {
    return { ok: false, error: errMessage(e), raw: r.buf };
  }
}

export function resolveDshHome(override) {
  return override || process.env.DSH_AUTOFIX_HOME || process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
}

/** 找到正在运行的 DSH 安装根（含 package.json 的 @deepseek-ai/dsh 目录）。 */
export function resolveDshRoot() {
  const cands = [];
  const env = process.env || {};
  if (env.DSH_AUTOFIX_DSH_ROOT) cands.push(env.DSH_AUTOFIX_DSH_ROOT);
  if (env.DSH_INSTALL_DIR) cands.push(env.DSH_INSTALL_DIR);
  const exeDir = path.dirname(process.execPath || '');
  if (process.execPath) {
    for (const rel of ['resources/app.asar/dsh', 'resources/app/dsh', 'resources/app.asar/dist/dsh', 'resources/app/dist/dsh']) {
      cands.push(path.join(exeDir, rel));
    }
  }
  if (env.DSH_DESKTOP_INSTALL) {
    for (const rel of ['resources/app.asar/dsh', 'resources/app/dsh']) cands.push(path.join(env.DSH_DESKTOP_INSTALL, rel));
  }
  if (env.DSH_PRIMARY_RUNTIME) cands.push(path.join(env.DSH_PRIMARY_RUNTIME, 'dependencies'));
  for (const c of cands) {
    try {
      const pkgFile = path.join(c, 'package.json');
      if (!fs.existsSync(pkgFile)) continue;
      const pkg = JSON.parse(stripBom(fs.readFileSync(pkgFile, 'utf8')));
      if (pkg && typeof pkg.name === 'string' && pkg.name.startsWith('@deepseek-ai/dsh')) return { root: c, version: pkg.version || null };
    } catch { /* 试下一个候选 */ }
  }
  return { root: null, version: env.DSH_CLIENT_VERSION || null };
}

const hostLibCache = new Map();

/**
 * 从 DSH 安装锚点解析宿主自带的 js-yaml / semver。
 * !!js 标签按 Loader 方言作为普通字符串保留，不做求值。
 */
export function loadHostLibs(dshRoot) {
  const key = dshRoot || '<none>';
  if (hostLibCache.has(key)) return hostLibCache.get(key);
  const out = { yaml: null, semver: null, warnings: [] };
  if (!dshRoot) {
    out.warnings.push('未定位到 DSH 安装根，YAML 与 semver 检查降级');
    hostLibCache.set(key, out);
    return out;
  }
  let req = null;
  try { req = createRequire(path.join(dshRoot, 'package.json')); }
  catch (e) { out.warnings.push(`createRequire 失败: ${errMessage(e)}`); }
  if (req) {
    try {
      const y = req('js-yaml');
      if (typeof y.load === 'function' && typeof y.Type === 'function' && y.DEFAULT_SCHEMA) {
        const jsTag = new y.Type('tag:yaml.org,2002:js', {
          kind: 'scalar',
          resolve: () => true,
          construct: (data) => ({ __dshJsExpression: String(data) }),
        });
        const schema = y.DEFAULT_SCHEMA.extend([jsTag]);
        out.yaml = { load: (text) => y.load(stripBom(text), { schema }) };
      } else {
        out.warnings.push('js-yaml 版本不兼容（缺 load/Type/DEFAULT_SCHEMA）');
      }
    } catch (e) {
      out.warnings.push(`js-yaml 不可用: ${errMessage(e)}`);
    }
    try {
      const s = req('semver');
      if (typeof s.satisfies === 'function') out.semver = s;
      else out.warnings.push('semver 不可用（缺 satisfies）');
    } catch (e) {
      out.warnings.push(`semver 不可用: ${errMessage(e)}`);
    }
  }
  hostLibCache.set(key, out);
  return out;
}

export function safeReaddir(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }); }
  catch { return []; }
}

// 高频噪声文件名：写一次不代表配置变更（技能失败记录/日志/临时/锁/进程号，以及任意 logs、node_modules 子路径）
const VOLATILE_WATCH_RX = /(?:^|[\\/])(?:\.failures\.json|\.DS_Store|Thumbs\.db|[^\\/]*\.(?:log|tmp|lock|jsonl|pid))$|(?:^|[\\/])(?:logs|node_modules)[\\/]/i;

export function isVolatileWatchName(name) {
  const s = String(name || '');
  if (!s) return false;
  return VOLATILE_WATCH_RX.test(s);
}
