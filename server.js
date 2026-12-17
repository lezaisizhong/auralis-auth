#!/usr/bin/env node
/**
 * 乐在律中 · 管理员鉴权服务（后端）
 * ---------------------------------------------------------------
 * 作用：把"管理员密码"从网页里搬到服务器上。
 * 前端网页只负责把用户输入的密码发过来，服务器比对后只回答"通过/拒绝"，
 * 网页源码里再也看不到任何密码或摘要，别人翻源码也无从得知。
 *
 * 零第三方依赖，仅用 Node.js 内置模块。Node 18+ 即可运行。
 *
 * 启动：
 *   ADMIN_DIGEST=<摘要> node server.js
 * 具体摘要怎么生成、怎么部署，见 README.md。
 */
'use strict';

const http = require('http');
const crypto = require('crypto');

/* ---------- 配置（用环境变量覆盖，绝不把明文密码写进代码） ---------- */
const PORT = parseInt(process.env.PORT || '8787', 10);
const SALT = process.env.AUTH_SALT || 'aL7rY9-YLZ-2026';           // 盐：与前端无关，可公开
const DIGEST = process.env.ADMIN_DIGEST || '';                      // 密码摘要：sha256(盐 + 规范化密码)
const MAX_BODY = 8 * 1024;                                          // 请求体上限 8KB
const RATE_WINDOW_MS = 60 * 1000;                                   // 限流窗口 60 秒
const RATE_MAX = 8;                                                 // 每 IP 每窗口最多 8 次尝试

if (!DIGEST) {
  console.error('[启动失败] 请先设置环境变量 ADMIN_DIGEST（用 gen.js 生成）。');
  process.exit(1);
}

/* ---------- 规范化 + 摘要 ---------- */
function norm(v) { return String(v == null ? '' : v).trim().toLowerCase(); }
function digestOf(pw) {
  return crypto.createHash('sha256').update(SALT + norm(pw)).digest('hex');
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);   // 恒定时间比较，防时序侧信道
}

/* ---------- 简易限流（按 IP） ---------- */
const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  let rec = attempts.get(ip);
  if (!rec || now - rec.start > RATE_WINDOW_MS) {
    rec = { start: now, count: 0 };
    attempts.set(ip, rec);
  }
  rec.count += 1;
  return rec.count > RATE_MAX;
}

/* ---------- 响应工具 ---------- */
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    // 允许静态站点跨域调用；如上线后想收紧，把 '*' 换成你的域名
    'Access-Control-Allow-Origin': process.env.ALLOW_ORIGIN || '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(body);
}

/* ---------- 服务 ---------- */
const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') { send(res, 204, {}); return; }

  if (req.method === 'GET' && req.url === '/health') {
    send(res, 200, { ok: true, service: 'auralis-auth' });
    return;
  }

  if (req.method === 'POST' && (req.url === '/api/verify' || req.url === '/verify')) {
    const ip = req.socket.remoteAddress || 'unknown';
    if (rateLimited(ip)) {
      send(res, 429, { ok: false, error: '尝试次数过多，请稍后再试' });
      return;
    }
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > MAX_BODY) req.destroy();
    });
    req.on('end', () => {
      let pw = '';
      try { pw = JSON.parse(raw).pw || ''; } catch (e) { pw = ''; }
      const ok = safeEqual(digestOf(pw), DIGEST);
      // 只返回布尔结果，绝不回显密码/摘要
      send(res, 200, { ok });
    });
    return;
  }

  send(res, 404, { ok: false, error: 'not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[乐在律中鉴权服务] 已启动：http://0.0.0.0:${PORT}`);
  console.log(`  校验接口：POST /api/verify  { "pw": "..." } -> { "ok": true|false }`);
  console.log(`  健康检查：GET  /health`);
});
