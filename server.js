'use strict';

const http = require('node:http');
const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { pipeline } = require('node:stream/promises');
const { Transform } = require('node:stream');

const PUBLIC_DIR = path.join(__dirname, 'public');
const DEFAULT_PORT = 4173;
const DEFAULT_TTL_OPTIONS = [10, 60, 300, 3600];
const MAX_MEDIA_BYTES = 25 * 1024 * 1024;
const MAX_ENCRYPTED_UPLOAD_BYTES = MAX_MEDIA_BYTES + 64 * 1024;
const MAX_ENCRYPTED_TEXT_BYTES = 64 * 1024;
const MAX_TEXT_LENGTH = 4000;
const ENCRYPTION_SALT = 'yujin-im-encryption-v1';
const PBKDF2_ITERATIONS = 250000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 5 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 8;
const SSE_HEARTBEAT_MS = 20 * 1000;
const ENV_FILE = path.join(__dirname, '.env');

const STATIC_MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

function now() {
  return Date.now();
}

function createInitialState() {
  const createdAt = now();
  const rooms = [
    { id: 'lobby', name: '大厅', createdAt },
    { id: 'night-flight', name: '夜航', createdAt },
    { id: 'darkroom', name: '暗房', createdAt }
  ];
  return { rooms, messages: [] };
}

function encryptBuffer(plaintext, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, encrypted, cipher.getAuthTag()]);
}

function normalizeMime(value) {
  return String(value || '').split(';')[0].trim().toLowerCase();
}

function readEnvFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return {};
  const values = {};
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(trimmed);
    if (!match) continue;
    let value = match[2].trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    values[match[1]] = value;
  }
  return values;
}

function parseCookies(header) {
  const cookies = {};
  if (!header) return cookies;

  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1) continue;
    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (key) cookies[key] = decodeURIComponent(value);
  }
  return cookies;
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(payload);
}

async function readJson(req, maxBytes = 64 * 1024) {
  const chunks = [];
  let size = 0;

  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) {
      throw new HttpError(413, '请求内容过大');
    }
    chunks.push(chunk);
  }

  if (size === 0) return {};

  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, '请求格式无效');
  }
}

function createApp(options = {}) {
  const dataDir = options.dataDir || process.env.IM_DATA_DIR || path.join(__dirname, 'data');
  const uploadsDir = path.join(dataDir, 'uploads');
  const stateFile = path.join(dataDir, 'state.json');
  const fileEnv = options.envFile === false ? {} : readEnvFile(options.envFile || ENV_FILE);
  const accessPassword = String(
    options.password || process.env.IM_ACCESS_PASSWORD || fileEnv.IM_ACCESS_PASSWORD || ''
  );
  if (!accessPassword) {
    throw new Error('IM_ACCESS_PASSWORD is required. Set it in the environment or .env.');
  }
  const passwordDigest = crypto.createHash('sha256').update(accessPassword).digest();
  const encryptionKey = crypto.pbkdf2Sync(
    accessPassword,
    ENCRYPTION_SALT,
    PBKDF2_ITERATIONS,
    32,
    'sha256'
  );
  const ttlOptions = (options.ttlOptions || DEFAULT_TTL_OPTIONS).map(Number).filter(Number.isFinite);
  const sessionTtlMs = options.sessionTtlMs || SESSION_TTL_MS;

  fs.mkdirSync(uploadsDir, { recursive: true });

  let state;
  if (fs.existsSync(stateFile)) {
    state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    if (!Array.isArray(state.rooms) || !Array.isArray(state.messages)) {
      throw new Error('Invalid state file');
    }
  } else {
    state = createInitialState();
    persistState();
  }

  const sessions = new Map();
  const loginAttempts = new Map();
  const sseClients = new Map();
  const burnTimers = new Map();
  let sseClientCounter = 0;

  function persistState() {
    fs.mkdirSync(dataDir, { recursive: true });
    const tempFile = `${stateFile}.${process.pid}.tmp`;
    fs.writeFileSync(tempFile, JSON.stringify(state, null, 2));
    fs.renameSync(tempFile, stateFile);
  }

  function migrateLegacyState() {
    let changed = false;

    for (const message of state.messages) {
      if (message.type === 'text' && !message.payload && typeof message.text === 'string') {
        message.payload = encryptBuffer(Buffer.from(message.text, 'utf8'), encryptionKey).toString('base64');
        message.encrypted = true;
        delete message.text;
        changed = true;
      }

      if (message.type !== 'text' && !message.encrypted && message.storageName) {
        const oldPath = path.join(uploadsDir, message.storageName);
        if (fs.existsSync(oldPath)) {
          const mediaBytes = fs.readFileSync(oldPath);
          const metadata = Buffer.from(JSON.stringify({
            fileName: message.fileName || `${message.type}.bin`,
            mime: message.mime || 'application/octet-stream',
            fileSize: mediaBytes.length,
            duration: message.duration || 0
          }), 'utf8');
          const metadataLength = Buffer.alloc(4);
          metadataLength.writeUInt32BE(metadata.length);
          const encrypted = encryptBuffer(
            Buffer.concat([metadataLength, metadata, mediaBytes]),
            encryptionKey
          );
          const storageName = `${message.id}.enc`;
          fs.writeFileSync(path.join(uploadsDir, storageName), encrypted);
          fs.rmSync(oldPath, { force: true });
          message.storageName = storageName;
          message.fileName = null;
          message.fileSize = encrypted.length;
          message.mime = 'application/octet-stream';
          message.duration = 0;
          message.encrypted = true;
          changed = true;
        }
      }

    }

    if (changed) persistState();
  }

  function getSessionToken(req) {
    return parseCookies(req.headers.cookie).yujin_session || null;
  }

  function getSession(req) {
    const token = getSessionToken(req);
    if (!token) return null;
    const session = sessions.get(token);
    if (!session) return null;
    if (session.expiresAt <= now()) {
      sessions.delete(token);
      return null;
    }
    return { token, ...session };
  }

  function requireAuth(req) {
    const session = getSession(req);
    if (!session) throw new HttpError(401, '需要输入访问口令');
    return session;
  }

  function assertSameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin || !req.headers.host) return;
    try {
      if (new URL(origin).host !== req.headers.host) {
        throw new HttpError(403, '请求来源无效');
      }
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(403, '请求来源无效');
    }
  }

  function sessionCookie(req, token, maxAgeSeconds) {
    const forwardedProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
    const secure = forwardedProto === 'https' ? '; Secure' : '';
    return `yujin_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`;
  }

  function roomExists(roomId) {
    return state.rooms.some((room) => room.id === roomId);
  }

  function findMessage(messageId) {
    return state.messages.find((message) => message.id === messageId);
  }

  function publicMessage(message, forcePayload = false) {
    const exposed = forcePayload || message.state === 'opened';
    const result = {
      id: message.id,
      roomId: message.roomId,
      authorId: message.authorId,
      authorName: message.authorName,
      type: message.type,
      fileName: message.fileName || null,
      fileSize: message.fileSize || 0,
      mime: message.mime || null,
      duration: message.duration || 0,
      encrypted: message.encrypted !== false,
      ttl: message.ttl,
      state: message.state,
      createdAt: message.createdAt,
      openedAt: message.openedAt || null,
      expiresAt: message.expiresAt || null
    };

    if (exposed && message.type === 'text') {
      if (message.encrypted !== false) result.payload = message.payload;
      else result.text = message.text;
    }
    if (exposed && message.type !== 'text') {
      result.mediaUrl = `/api/media/${encodeURIComponent(message.id)}`;
    }
    return result;
  }

  function broadcast(event, data) {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of sseClients.values()) {
      try {
        client.res.write(payload);
      } catch {
        sseClients.delete(client.id);
      }
    }
  }

  function broadcastPresence() {
    broadcast('presence', { online: sseClients.size });
  }

  function closeSessionClients(token) {
    for (const [clientId, client] of sseClients.entries()) {
      if (client.token !== token) continue;
      sseClients.delete(clientId);
      try {
        client.res.end();
      } catch {
        // The connection may already be closed.
      }
    }
    broadcastPresence();
  }

  function mediaFilePath(message) {
    return path.join(uploadsDir, message.storageName);
  }

  function burnMessage(messageId, reason = 'expired') {
    const index = state.messages.findIndex((message) => message.id === messageId);
    if (index === -1) return;

    const [message] = state.messages.splice(index, 1);
    const timer = burnTimers.get(messageId);
    if (timer) clearTimeout(timer);
    burnTimers.delete(messageId);

    if (message.storageName) {
      fsp.rm(mediaFilePath(message), { force: true }).catch(() => {});
    }

    persistState();
    broadcast('message-burned', {
      id: message.id,
      roomId: message.roomId,
      reason
    });
  }

  function sweepExpired() {
    const current = now();
    for (const message of [...state.messages]) {
      if (message.state === 'opened' && message.expiresAt <= current) {
        burnMessage(message.id);
      }
    }
  }

  function scheduleBurn(message) {
    const existing = burnTimers.get(message.id);
    if (existing) clearTimeout(existing);
    const delay = Math.max(0, message.expiresAt - now());
    const timer = setTimeout(() => burnMessage(message.id), delay);
    timer.unref?.();
    burnTimers.set(message.id, timer);
  }

  function createSession() {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { expiresAt: now() + sessionTtlMs });
    return token;
  }

  function clientIp(req) {
    return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local')
      .split(',')[0]
      .trim();
  }

  function checkLoginRateLimit(ip) {
    const current = now();
    const record = loginAttempts.get(ip);
    if (!record || record.resetAt <= current) {
      loginAttempts.set(ip, { count: 0, resetAt: current + LOGIN_WINDOW_MS });
      return;
    }
    if (record.count >= MAX_LOGIN_ATTEMPTS) {
      const retryAfter = Math.ceil((record.resetAt - current) / 1000);
      throw new HttpError(429, `尝试次数过多，请在 ${retryAfter} 秒后重试`);
    }
  }

  function recordFailedLogin(ip) {
    const record = loginAttempts.get(ip);
    if (record) record.count += 1;
  }

  function verifyPassword(candidate) {
    const candidateDigest = crypto.createHash('sha256').update(String(candidate)).digest();
    return crypto.timingSafeEqual(candidateDigest, passwordDigest);
  }

  async function handleLogin(req, res) {
    assertSameOrigin(req);
    const ip = clientIp(req);
    checkLoginRateLimit(ip);
    const body = await readJson(req, 8 * 1024);

    if (!verifyPassword(body.password || '')) {
      recordFailedLogin(ip);
      throw new HttpError(401, '访问口令不正确');
    }

    loginAttempts.delete(ip);
    const token = createSession();
    sendJson(res, 200, { authenticated: true }, {
      'Set-Cookie': sessionCookie(req, token, Math.floor(sessionTtlMs / 1000))
    });
  }

  async function handleCreateRoom(req, res) {
    assertSameOrigin(req);
    requireAuth(req);
    const body = await readJson(req);
    const name = String(body.name || '').trim();
    if (name.length < 2 || name.length > 30) {
      throw new HttpError(400, '会话名称需要 2 到 30 个字符');
    }
    if (state.rooms.some((room) => room.name.toLocaleLowerCase() === name.toLocaleLowerCase())) {
      throw new HttpError(409, '已存在同名会话');
    }

    const room = {
      id: `room-${crypto.randomBytes(4).toString('hex')}`,
      name,
      createdAt: now()
    };
    state.rooms.push(room);
    persistState();
    broadcast('room-created', room);
    sendJson(res, 201, { room });
  }

  async function handleCreateTextMessage(req, res) {
    assertSameOrigin(req);
    requireAuth(req);
    const body = await readJson(req, 128 * 1024);
    const roomId = String(body.roomId || '');
    const ttl = Number(body.ttl);
    const payload = String(body.payload || '');
    const authorId = String(body.authorId || '').trim().slice(0, 80);
    const authorName = String(body.authorName || '').trim().slice(0, 40);

    if (!roomExists(roomId)) throw new HttpError(404, '会话不存在');
    if (!ttlOptions.includes(ttl)) throw new HttpError(400, '销毁时间无效');
    if (
      !payload ||
      payload.length > MAX_ENCRYPTED_TEXT_BYTES ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(payload)
    ) {
      throw new HttpError(400, '加密消息格式无效');
    }
    const encryptedBytes = Buffer.from(payload, 'base64');
    if (encryptedBytes.length < 29 || encryptedBytes.length > MAX_ENCRYPTED_TEXT_BYTES) {
      throw new HttpError(400, '加密消息格式无效');
    }
    if (!authorId || !authorName) throw new HttpError(400, '发送者身份无效');

    const createdAt = now();
    const message = {
      id: crypto.randomUUID(),
      roomId,
      authorId,
      authorName,
      type: 'text',
      payload,
      encrypted: true,
      ttl,
      state: 'sealed',
      createdAt,
      openedAt: null,
      expiresAt: null
    };
    state.messages.push(message);
    persistState();

    const presented = publicMessage(message);
    broadcast('message-sent', presented);
    sendJson(res, 201, { message: presented });
  }

  async function handleCreateMediaMessage(req, res, url) {
    assertSameOrigin(req);
    requireAuth(req);

    const roomId = String(url.searchParams.get('roomId') || '');
    const ttl = Number(url.searchParams.get('ttl'));
    const type = String(url.searchParams.get('type') || '');
    const authorId = String(url.searchParams.get('authorId') || '').trim().slice(0, 80);
    const authorName = String(url.searchParams.get('authorName') || '').trim().slice(0, 40);
    const mime = normalizeMime(req.headers['content-type']);
    const contentLength = Number(req.headers['content-length'] || 0);

    if (!roomExists(roomId)) throw new HttpError(404, '会话不存在');
    if (!ttlOptions.includes(ttl)) throw new HttpError(400, '销毁时间无效');
    if (!authorId || !authorName) throw new HttpError(400, '发送者身份无效');
    if (!['image', 'video', 'voice'].includes(type)) throw new HttpError(400, '媒体类型无效');
    if (mime !== 'application/octet-stream') throw new HttpError(415, '媒体内容必须加密后上传');
    if (contentLength > MAX_ENCRYPTED_UPLOAD_BYTES) {
      req.resume();
      throw new HttpError(413, '媒体文件不能超过 25 MB');
    }

    const id = crypto.randomUUID();
    const tempFile = path.join(uploadsDir, `.${id}.part`);
    const storageName = `${id}.enc`;
    const finalFile = path.join(uploadsDir, storageName);
    let receivedBytes = 0;

    const limiter = new Transform({
      transform(chunk, encoding, callback) {
        receivedBytes += chunk.length;
        if (receivedBytes > MAX_ENCRYPTED_UPLOAD_BYTES) {
          callback(new HttpError(413, '媒体文件不能超过 25 MB'));
          return;
        }
        callback(null, chunk);
      }
    });

    try {
      await pipeline(req, limiter, fs.createWriteStream(tempFile, { flags: 'wx' }));
      if (receivedBytes === 0) throw new HttpError(400, '媒体文件为空');
      await fsp.rename(tempFile, finalFile);
    } catch (error) {
      await fsp.rm(tempFile, { force: true }).catch(() => {});
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, '媒体上传失败');
    }

    const createdAt = now();
    const message = {
      id,
      roomId,
      authorId,
      authorName,
      type,
      fileName: null,
      fileSize: receivedBytes,
      mime: 'application/octet-stream',
      duration: 0,
      encrypted: true,
      storageName,
      ttl,
      state: 'sealed',
      createdAt,
      openedAt: null,
      expiresAt: null
    };

    state.messages.push(message);
    persistState();

    const presented = publicMessage(message);
    broadcast('message-sent', presented);
    sendJson(res, 201, { message: presented });
  }

  function handleOpenMessage(req, res, messageId) {
    assertSameOrigin(req);
    requireAuth(req);
    const message = findMessage(messageId);
    if (!message) throw new HttpError(404, '消息不存在或已焚毁');

    if (message.state === 'opened' && message.expiresAt <= now()) {
      burnMessage(message.id);
      throw new HttpError(404, '消息已焚毁');
    }

    if (message.state === 'sealed') {
      message.state = 'opened';
      message.openedAt = now();
      message.expiresAt = message.openedAt + message.ttl * 1000;
      scheduleBurn(message);
      persistState();
      const presented = publicMessage(message, true);
      broadcast('message-opened', presented);
      sendJson(res, 200, { message: presented });
      return;
    }

    sendJson(res, 200, { message: publicMessage(message, true) });
  }

  async function handleMediaDownload(req, res, messageId) {
    requireAuth(req);
    const message = findMessage(messageId);
    if (!message || message.type === 'text' || message.state !== 'opened') {
      throw new HttpError(404, '媒体不存在或尚未展开');
    }
    if (message.expiresAt <= now()) {
      burnMessage(message.id);
      throw new HttpError(404, '媒体已焚毁');
    }

    const filePath = mediaFilePath(message);
    let stat;
    try {
      stat = await fsp.stat(filePath);
    } catch {
      throw new HttpError(404, '媒体文件不存在');
    }

    const baseHeaders = {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `inline; filename="${encodeURIComponent(message.id)}.enc"`,
      'Cache-Control': 'private, no-store, max-age=0',
      'Accept-Ranges': 'bytes',
      'X-Content-Type-Options': 'nosniff'
    };

    const rangeHeader = req.headers.range;
    if (rangeHeader) {
      const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader);
      if (!match) {
        res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
        res.end();
        return;
      }
      const start = match[1] ? Number(match[1]) : 0;
      const end = match[2] ? Number(match[2]) : stat.size - 1;
      if (start > end || end >= stat.size) {
        res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
        res.end();
        return;
      }
      res.writeHead(206, {
        ...baseHeaders,
        'Content-Range': `bytes ${start}-${end}/${stat.size}`,
        'Content-Length': end - start + 1
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      fs.createReadStream(filePath, { start, end }).pipe(res);
      return;
    }

    res.writeHead(200, {
      ...baseHeaders,
      'Content-Length': stat.size
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  }

  function handleEvents(req, res) {
    const session = requireAuth(req);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(': connected\n\n');

    const clientId = ++sseClientCounter;
    sseClients.set(clientId, { id: clientId, res, token: session.token });
    broadcastPresence();

    const heartbeat = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(heartbeat);
      }
    }, SSE_HEARTBEAT_MS);
    heartbeat.unref?.();

    req.on('close', () => {
      clearInterval(heartbeat);
      sseClients.delete(clientId);
      broadcastPresence();
    });
  }

  function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      throw new HttpError(405, '请求方法不受支持');
    }

    let relativePath;
    try {
      relativePath = decodeURIComponent(url.pathname.slice(1) || 'index.html');
    } catch {
      throw new HttpError(400, '路径无效');
    }
    if (!relativePath || relativePath === '/') relativePath = 'index.html';

    const filePath = path.resolve(PUBLIC_DIR, relativePath);
    if (filePath !== PUBLIC_DIR && !filePath.startsWith(`${PUBLIC_DIR}${path.sep}`)) {
      throw new HttpError(403, '禁止访问');
    }

    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      throw new HttpError(404, '页面不存在');
    }
    if (!stat.isFile()) throw new HttpError(404, '页面不存在');

    const extension = path.extname(filePath).toLowerCase();
    const isHtml = extension === '.html';
    const headers = {
      'Content-Type': STATIC_MIME_TYPES[extension] || 'application/octet-stream',
      'Content-Length': stat.size,
      'Cache-Control': isHtml ? 'no-cache' : 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    };

    if (isHtml) {
      headers['Content-Security-Policy'] = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' blob: data:",
        "media-src 'self' blob:",
        "connect-src 'self'",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'"
      ].join('; ');
      headers['X-Frame-Options'] = 'DENY';
    }

    res.writeHead(200, headers);
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  }

  async function handleApi(req, res, url) {
    const { pathname } = url;
    const method = req.method;

    if (method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, { ok: true });
      return;
    }
    if (method === 'POST' && pathname === '/api/login') {
      await handleLogin(req, res);
      return;
    }
    if (method === 'GET' && pathname === '/api/session') {
      requireAuth(req);
      sendJson(res, 200, { authenticated: true });
      return;
    }
    if (method === 'POST' && pathname === '/api/logout') {
      assertSameOrigin(req);
      const token = getSessionToken(req);
      if (token) {
        sessions.delete(token);
        closeSessionClients(token);
      }
      sendJson(res, 200, { authenticated: false }, {
        'Set-Cookie': sessionCookie(req, '', 0)
      });
      return;
    }
    if (method === 'GET' && pathname === '/api/bootstrap') {
      requireAuth(req);
      sweepExpired();
      sendJson(res, 200, {
        rooms: state.rooms,
        ttlOptions,
        defaultRoomId: state.rooms[0]?.id || null,
        limits: { maxUploadBytes: MAX_MEDIA_BYTES, maxTextLength: MAX_TEXT_LENGTH }
      });
      return;
    }
    if (method === 'POST' && pathname === '/api/rooms') {
      await handleCreateRoom(req, res);
      return;
    }
    if (method === 'POST' && pathname === '/api/messages') {
      await handleCreateTextMessage(req, res);
      return;
    }
    if (method === 'POST' && pathname === '/api/messages/media') {
      await handleCreateMediaMessage(req, res, url);
      return;
    }

    const roomMessagesMatch = /^\/api\/rooms\/([^/]+)\/messages$/.exec(pathname);
    if (method === 'GET' && roomMessagesMatch) {
      requireAuth(req);
      sweepExpired();
      const roomId = decodeURIComponent(roomMessagesMatch[1]);
      if (!roomExists(roomId)) throw new HttpError(404, '会话不存在');
      const messages = state.messages
        .filter((message) => message.roomId === roomId)
        .sort((a, b) => a.createdAt - b.createdAt)
        .map((message) => publicMessage(message));
      sendJson(res, 200, { messages });
      return;
    }

    const openMatch = /^\/api\/messages\/([^/]+)\/open$/.exec(pathname);
    if (method === 'POST' && openMatch) {
      handleOpenMessage(req, res, decodeURIComponent(openMatch[1]));
      return;
    }

    const mediaMatch = /^\/api\/media\/([^/]+)$/.exec(pathname);
    if ((method === 'GET' || method === 'HEAD') && mediaMatch) {
      await handleMediaDownload(req, res, decodeURIComponent(mediaMatch[1]));
      return;
    }

    if (method === 'GET' && pathname === '/api/events') {
      handleEvents(req, res);
      return;
    }

    throw new HttpError(404, '接口不存在');
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
      return;
    }
    serveStatic(req, res, url);
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((error) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      const statusCode = error instanceof HttpError ? error.statusCode : 500;
      if (statusCode === 500) console.error(error);
      sendJson(res, statusCode, {
        error: statusCode === 500 ? '服务器内部错误' : error.message
      });
    });
  });

  server.shutdown = async () => {
    for (const timer of burnTimers.values()) clearTimeout(timer);
    burnTimers.clear();
    for (const client of sseClients.values()) {
      try {
        client.res.end();
      } catch {
        // Ignore already closed streams.
      }
    }
    sseClients.clear();
    if (!server.listening) return;
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections?.();
    });
  };

  migrateLegacyState();

  for (const message of [...state.messages]) {
    if (message.state === 'opened') {
      if (message.expiresAt <= now()) burnMessage(message.id);
      else scheduleBurn(message);
    }
  }

  return server;
}

if (require.main === module) {
  const fileEnv = readEnvFile(ENV_FILE);
  const port = Number(process.env.PORT || fileEnv.PORT || DEFAULT_PORT);
  const host = process.env.HOST || fileEnv.HOST || '0.0.0.0';
  const server = createApp();

  server.listen(port, host, () => {
    console.log(`余烬 IM 已启动: http://localhost:${port}`);
    console.log('访问口令已加载。');
  });

  const shutdown = async () => {
    await server.shutdown();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp, DEFAULT_TTL_OPTIONS };
