'use strict';
/*
 * JS 原型链污染靶场 —— 单文件 Node.js 服务，零 npm 依赖。
 *
 * 设计要点（先读这段再看代码）：
 * 1. 自己写一个递归 merge，模拟 lodash.merge / jQuery.extend 的经典漏洞：
 *    遍历 source 的 key，看到对象就递归合并进 target[key]。
 *    当 key 是 __proto__ 时，target['__proto__'] 就是 Object.prototype，
 *    递归进去等于给所有对象注入属性 —— 这就是污染的根源。
 * 2. 三个 merge 版本对照：
 *      /api/merge          —— 漏洞版，什么都不拦
 *      /api/merge-filtered —— 只拦 __proto__，不拦 constructor（L3 绕这里）
 *      /api/merge-safe     —— Object.create(null) + 白名单（修复版）
 * 3. 污染是进程全局的，所以必须提供 /reset 清场；否则关卡之间串味。
 * 4. 命令执行那条（L4）是教学用的简化模型：配置对象从原型链继承属性。
 *    真实世界里对应 EJS 的 outputFunctionName、lodash template 等场景，
 *    手册里会讲清映射关系。
 */

const http = require('http');
const fs = require('fs');
const { execSync } = require('child_process');

const PORT = 3000;

// Object.prototype 上天生就有的属性，reset 时不能删
const BUILTINS = new Set([
  'constructor', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable',
  'toLocaleString', 'toString', 'valueOf',
  '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__',
  '__proto__',
]);

function flag(n) {
  try {
    return fs.readFileSync(`/flags/l${n}.flag`, 'utf8').trim();
  } catch (e) {
    return '(flag file missing)';
  }
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/* 漏洞版 merge：攻击面全在这里。
 * 关键点：target[key] 当 key='__proto__' 时拿到的是 Object.prototype，
 * 且它是 object，所以不会被重置成 {}，递归直接打进原型。
 * constructor 路径同理：target.constructor 是 Object 函数，
 * 递归进 Object.prototype —— 过滤 __proto__ 挡不住这条路。
 */
function merge(target, source) {
  for (const key of Object.keys(source)) {
    const val = source[key];
    if (isPlainObject(val)) {
      const cur = target[key];
      if (cur === null || (typeof cur !== 'object' && typeof cur !== 'function')) {
        target[key] = {};
      }
      merge(target[key], val);
    } else {
      target[key] = val;
    }
  }
  return target;
}

// 只过滤 __proto__ 字面量（含大小写变体），故意保留 constructor 给 L3 打
function mergeFiltered(target, source) {
  for (const key of Object.keys(source)) {
    if (key.toLowerCase() === '__proto__') continue;
    const val = source[key];
    if (isPlainObject(val)) {
      const cur = target[key];
      if (cur === null || (typeof cur !== 'object' && typeof cur !== 'function')) {
        target[key] = {};
      }
      mergeFiltered(target[key], val);
    } else {
      target[key] = val;
    }
  }
  return target;
}

// 修复版：目标用 Object.create(null)（没有原型），且 key 走白名单
const ALLOWED_KEYS = new Set(['nickname', 'theme', 'language', 'bio']);
function mergeSafe(target, source) {
  for (const key of Object.keys(source)) {
    if (!ALLOWED_KEYS.has(key)) continue;
    target[key] = source[key];
  }
  return target;
}

function resetPrototype() {
  const removed = [];
  for (const key of Object.getOwnPropertyNames(Object.prototype)) {
    if (!BUILTINS.has(key)) {
      delete Object.prototype[key];
      removed.push(key);
    }
  }
  return removed;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      try {
        resolve(JSON.parse(raw || '{}'));
      } catch (e) {
        reject(e);
      }
    });
  });
}

function send(res, status, obj) {
  const raw = Buffer.from(JSON.stringify(obj, null, 2));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': raw.length,
  });
  res.end(raw);
}

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const path = url.pathname;

  if (req.method === 'GET' && path === '/') {
    return send(res, 200, {
      service: 'JS prototype pollution lab',
      endpoints: [
        'POST /api/merge        漏洞版 merge',
        'POST /api/merge-filtered 只拦 __proto__',
        'POST /api/merge-safe   修复版',
        'GET  /api/probe?key=   读 ({})[key]',
        'GET  /admin            读 user.isAdmin',
        'GET  /api/diag         读 cfg.cmd 并执行',
        'GET  /reset            清原型',
        'GET  /api/state        看原型上被注入的属性',
      ],
    });
  }

  if (req.method === 'POST' && ['/api/merge', '/api/merge-filtered', '/api/merge-safe'].includes(path)) {
    let body;
    try {
      body = await readBody(req);
    } catch (e) {
      return send(res, 400, { error: 'invalid JSON', detail: String(e) });
    }
    const profile = { nickname: 'guest' };
    if (path === '/api/merge') merge(profile, body);
    else if (path === '/api/merge-filtered') mergeFiltered(profile, body);
    else mergeSafe(profile, body);
    return send(res, 200, { ok: true, profile });
  }

  if (req.method === 'GET' && path === '/api/probe') {
    const key = url.searchParams.get('key') || '';
    const value = ({} )[key];
    const out = { key, value: value === undefined ? null : value };
    if (key === 'polluted' && value === 'yes') out.flag = flag(1);
    if (key === 'bypassed' && value === 'constructor-path') out.flag = flag(3);
    if (value === undefined) out.hint = 'not polluted — try /api/merge';
    return send(res, 200, out);
  }

  if (req.method === 'GET' && path === '/admin') {
    const user = { username: 'guest' }; // 故意不设 isAdmin，让它从原型链继承
    if (user.isAdmin === true) {
      return send(res, 200, { ok: true, message: 'welcome admin', flag: flag(2) });
    }
    return send(res, 403, {
      ok: false,
      message: 'isAdmin is not true',
      note: 'user object has no own isAdmin — it inherits from Object.prototype',
    });
  }

  if (req.method === 'GET' && path === '/api/diag') {
    // 配置对象故意留空，属性从原型链继承 —— 污染 cmd 就等于改配置
    const cfg = {};
    const cmd = cfg.cmd || 'echo ok';
    try {
      const output = execSync(cmd, { encoding: 'utf8', timeout: 3000 });
      return send(res, 200, { ok: true, cmd, output: output.trim() });
    } catch (e) {
      return send(res, 500, { ok: false, cmd, error: String(e.message) });
    }
  }

  if (req.method === 'GET' && path === '/reset') {
    const removed = resetPrototype();
    return send(res, 200, { ok: true, removed });
  }

  if (req.method === 'GET' && path === '/api/state') {
    const injected = Object.getOwnPropertyNames(Object.prototype)
      .filter((k) => !BUILTINS.has(k));
    return send(res, 200, { injected });
  }

  if (req.method === 'GET' && path === '/api/safe-check') {
    // L5 修复对照：安全 merge 之后原型必须干净
    const clean = ({}).polluted === undefined && ({}).isAdmin === undefined;
    return send(res, 200, {
      clean,
      flag: clean ? flag(5) : null,
      hint: clean ? null : 'prototype still dirty — call /reset first',
    });
  }

  return send(res, 404, { error: 'not found', path });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    send(res, 500, { error: 'internal error', detail: String(e) });
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[pp] HTTP ${PORT} ready`);
});
