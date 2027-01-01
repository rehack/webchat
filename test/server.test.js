'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { Readable, Writable } = require('node:stream');
const { createApp } = require('../server');

const ENCRYPTION_SALT = 'yujin-im-encryption-v1';
const PBKDF2_ITERATIONS = 250000;

class TestResponse extends Writable {
  constructor() {
    super();
    this.statusCode = 200;
    this.headers = {};
    this.headersSent = false;
    this.chunks = [];
    this.result = new Promise((resolve) => {
      this.on('finish', () => resolve(this));
    });
  }

  writeHead(statusCode, headers = {}) {
    this.statusCode = statusCode;
    this.headers = { ...headers };
    this.headersSent = true;
    return this;
  }

  _write(chunk, encoding, callback) {
    this.chunks.push(Buffer.from(chunk));
    callback();
  }

  toResponse() {
    const normalizedHeaders = new Map(
      Object.entries(this.headers).map(([name, value]) => [
        name.toLowerCase(),
        Array.isArray(value) ? value.join(', ') : String(value)
      ])
    );
    const body = Buffer.concat(this.chunks);
    return {
      status: this.statusCode,
      headers: {
        get(name) {
          return normalizedHeaders.get(name.toLowerCase()) || null;
        }
      },
      body,
      text() {
        return body.toString('utf8');
      }
    };
  }
}

function dispatch(server, pathname, options = {}) {
  const method = options.method || 'GET';
  const body = options.body === undefined
    ? null
    : Buffer.isBuffer(options.body)
      ? options.body
      : Buffer.from(options.body);
  const headers = { host: 'localhost' };
  for (const [name, value] of Object.entries(options.headers || {})) {
    headers[name.toLowerCase()] = value;
  }
  if (body && !headers['content-length']) headers['content-length'] = String(body.length);

  const request = Readable.from(body ? [body] : []);
  request.method = method;
  request.url = pathname;
  request.headers = headers;
  request.socket = { remoteAddress: '127.0.0.1' };

  const response = new TestResponse();
  server.emit('request', request, response);
  return response.result.then((finished) => finished.toResponse());
}

async function startTestServer(t, options = {}) {
  const dataDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'yujin-test-'));
  const server = createApp({
    dataDir,
    password: 'test-pass',
    ...options
  });

  t.after(async () => {
    await server.shutdown();
    await fsp.rm(dataDir, { recursive: true, force: true });
  });

  return { server, dataDir };
}

async function login(server, password = 'test-pass') {
  const response = await dispatch(server, '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password })
  });
  return {
    response,
    cookie: response.headers.get('set-cookie')?.split(';')[0] || ''
  };
}

async function jsonRequest(server, pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.cookie) headers.Cookie = options.cookie;
  if (options.json !== undefined) headers['Content-Type'] = 'application/json';

  const response = await dispatch(server, pathname, {
    method: options.method || 'GET',
    headers,
    body: options.json !== undefined ? JSON.stringify(options.json) : options.body
  });
  let data = {};
  try {
    data = JSON.parse(response.text());
  } catch {
    // Media endpoints return encrypted bytes instead of JSON.
  }
  return { response, data };
}

function deriveEncryptionKey(password) {
  return crypto.pbkdf2Sync(
    password,
    ENCRYPTION_SALT,
    PBKDF2_ITERATIONS,
    32,
    'sha256'
  );
}

function encryptPayload(plaintext, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, ciphertext, cipher.getAuthTag()]);
}

function decryptPayload(payload, key) {
  const iv = payload.subarray(0, 12);
  const ciphertext = payload.subarray(12, payload.length - 16);
  const authTag = payload.subarray(payload.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

test('serves the password gate without exposing the access password', async (t) => {
  const { server } = await startTestServer(t);

  const page = await dispatch(server, '/');
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.match(page.headers.get('content-security-policy') || '', /default-src 'self'/);
  assert.match(page.headers.get('content-security-policy') || '', /script-src 'self'/);
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.match(page.text(), /输入访问口令/);
  assert.doesNotMatch(page.text(), /test-pass/);

  const stylesheet = await dispatch(server, '/styles.css');
  assert.equal(stylesheet.status, 200);
  assert.equal(stylesheet.headers.get('content-type'), 'text/css; charset=utf-8');

  const script = await dispatch(server, '/app.js');
  assert.equal(script.status, 200);
  assert.equal(script.headers.get('content-type'), 'text/javascript; charset=utf-8');
});

test('password gate creates an authenticated session', async (t) => {
  const { server } = await startTestServer(t);

  const blocked = await jsonRequest(server, '/api/bootstrap');
  assert.equal(blocked.response.status, 401);

  const failed = await login(server, 'wrong-password');
  assert.equal(failed.response.status, 401);
  assert.equal(failed.response.headers.get('set-cookie'), null);

  const success = await login(server);
  assert.equal(success.response.status, 200);
  assert.match(success.response.headers.get('set-cookie') || '', /HttpOnly/);
  assert.match(success.cookie, /^yujin_session=/);

  const bootstrap = await jsonRequest(server, '/api/bootstrap', { cookie: success.cookie });
  assert.equal(bootstrap.response.status, 200);
  assert.equal(bootstrap.data.rooms.length, 3);
  assert.equal(bootstrap.data.limits.maxUploadBytes, 25 * 1024 * 1024);

  const logout = await jsonRequest(server, '/api/logout', {
    method: 'POST',
    cookie: success.cookie,
    json: {}
  });
  assert.equal(logout.response.status, 200);

  const afterLogout = await jsonRequest(server, '/api/bootstrap', { cookie: success.cookie });
  assert.equal(afterLogout.response.status, 401);
});

test('server loads the access password from an env file', async (t) => {
  const dataDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'yujin-default-'));
  const envFile = path.join(dataDir, '.env');
  await fsp.writeFile(envFile, 'IM_ACCESS_PASSWORD=file-test-password\n');
  const server = createApp({ dataDir, envFile });
  t.after(async () => {
    await server.shutdown();
    await fsp.rm(dataDir, { recursive: true, force: true });
  });

  const response = await login(server, 'file-test-password');
  assert.equal(response.response.status, 200);
  assert.match(response.cookie, /^yujin_session=/);
});

test('text stays sealed as ciphertext until opened, then burns on schedule', async (t) => {
  const { server, dataDir } = await startTestServer(t, { ttlOptions: [1, 60] });
  const { cookie } = await login(server);
  const bootstrap = await jsonRequest(server, '/api/bootstrap', { cookie });
  const roomId = bootstrap.data.rooms[0].id;
  const key = deriveEncryptionKey('test-pass');
  const plaintext = '这条消息只应存在一秒';
  const payload = encryptPayload(Buffer.from(plaintext, 'utf8'), key).toString('base64');

  const created = await jsonRequest(server, '/api/messages', {
    method: 'POST',
    cookie,
    json: {
      roomId,
      ttl: 1,
      payload,
      authorId: 'sender-1',
      authorName: '测试访客'
    }
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.data.message.state, 'sealed');
  assert.equal(created.data.message.encrypted, true);
  assert.equal(created.data.message.payload, undefined);
  assert.equal(created.data.message.text, undefined);
  assert.equal(created.data.message.expiresAt, null);

  const list = await jsonRequest(server, `/api/rooms/${roomId}/messages`, { cookie });
  assert.equal(list.data.messages[0].state, 'sealed');
  assert.equal(list.data.messages[0].payload, undefined);
  assert.equal(list.data.messages[0].text, undefined);

  const stateFile = path.join(dataDir, 'state.json');
  const sealedState = JSON.parse(await fsp.readFile(stateFile, 'utf8'));
  const storedPayload = Buffer.from(sealedState.messages[0].payload, 'base64');
  assert.notDeepEqual(storedPayload, Buffer.from(plaintext, 'utf8'));
  assert.equal(decryptPayload(storedPayload, key).toString('utf8'), plaintext);

  const opened = await jsonRequest(server, `/api/messages/${created.data.message.id}/open`, {
    method: 'POST',
    cookie,
    json: {}
  });
  assert.equal(opened.response.status, 200);
  assert.equal(opened.data.message.state, 'opened');
  assert.equal(opened.data.message.payload, payload);
  assert.equal(opened.data.message.expiresAt - opened.data.message.openedAt, 1000);

  await new Promise((resolve) => setTimeout(resolve, 1150));

  const afterBurn = await jsonRequest(server, `/api/rooms/${roomId}/messages`, { cookie });
  assert.deepEqual(afterBurn.data.messages, []);

  const persisted = JSON.parse(await fsp.readFile(stateFile, 'utf8'));
  assert.deepEqual(persisted.messages, []);
});

test('media stays sealed as ciphertext until opened, then burns after its timer', async (t) => {
  const { server, dataDir } = await startTestServer(t, { ttlOptions: [1, 60] });
  const { cookie } = await login(server);
  const bootstrap = await jsonRequest(server, '/api/bootstrap', { cookie });
  const roomId = bootstrap.data.rooms[0].id;
  const key = deriveEncryptionKey('test-pass');
  const plaintextMedia = Buffer.from('secret-media-bytes');
  const encryptedMedia = encryptPayload(plaintextMedia, key);

  const params = new URLSearchParams({
    roomId,
    ttl: '1',
    type: 'image',
    authorId: 'sender-2',
    authorName: '影像访客'
  });
  const uploaded = await jsonRequest(server, `/api/messages/media?${params}`, {
    method: 'POST',
    cookie,
    headers: { 'Content-Type': 'application/octet-stream' },
    body: encryptedMedia
  });
  assert.equal(uploaded.response.status, 201);
  assert.equal(uploaded.data.message.state, 'sealed');
  assert.equal(uploaded.data.message.encrypted, true);
  assert.equal(uploaded.data.message.mime, 'application/octet-stream');
  assert.equal(uploaded.data.message.mediaUrl, undefined);
  assert.equal(uploaded.data.message.fileName, null);

  const messageId = uploaded.data.message.id;
  const uploadsDir = path.join(dataDir, 'uploads');
  const storedFiles = await fsp.readdir(uploadsDir);
  assert.equal(storedFiles.length, 1);
  assert.deepEqual(await fsp.readFile(path.join(uploadsDir, storedFiles[0])), encryptedMedia);

  const mediaBeforeOpen = await dispatch(server, `/api/media/${messageId}`, {
    headers: { Cookie: cookie }
  });
  assert.equal(mediaBeforeOpen.status, 404);

  const opened = await jsonRequest(server, `/api/messages/${messageId}/open`, {
    method: 'POST',
    cookie,
    json: {}
  });
  assert.equal(opened.response.status, 200);
  assert.equal(opened.data.message.state, 'opened');
  assert.equal(opened.data.message.mediaUrl, `/api/media/${messageId}`);

  const downloaded = await dispatch(server, `/api/media/${messageId}`, {
    headers: { Cookie: cookie }
  });
  assert.equal(downloaded.status, 200);
  assert.equal(downloaded.headers.get('content-type'), 'application/octet-stream');
  assert.deepEqual(downloaded.body, encryptedMedia);
  assert.notDeepEqual(downloaded.body, plaintextMedia);
  assert.deepEqual(decryptPayload(downloaded.body, key), plaintextMedia);

  const range = await dispatch(server, `/api/media/${messageId}`, {
    headers: { Cookie: cookie, Range: 'bytes=1-3' }
  });
  assert.equal(range.status, 206);
  assert.equal(range.headers.get('content-range'), `bytes 1-3/${encryptedMedia.length}`);
  assert.deepEqual(range.body, encryptedMedia.subarray(1, 4));

  await new Promise((resolve) => setTimeout(resolve, 1150));
  const messagesAfterBurn = await jsonRequest(server, `/api/rooms/${roomId}/messages`, { cookie });
  assert.deepEqual(messagesAfterBurn.data.messages, []);
  assert.deepEqual(await fsp.readdir(uploadsDir), []);

  const logout = await jsonRequest(server, '/api/logout', {
    method: 'POST',
    cookie,
    json: {}
  });
  assert.equal(logout.response.status, 200);

  const unauthorizedMedia = await dispatch(server, `/api/media/${messageId}`, {
    headers: { Cookie: cookie }
  });
  assert.equal(unauthorizedMedia.status, 401);
});

test('legacy sealed plaintext messages are migrated to encrypted sealed messages', async (t) => {
  const dataDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'yujin-migrate-'));
  const stateFile = path.join(dataDir, 'state.json');
  const createdAt = Date.now();
  await fsp.mkdir(path.join(dataDir, 'uploads'), { recursive: true });
  await fsp.writeFile(stateFile, JSON.stringify({
    rooms: [{ id: 'lobby', name: '大厅', createdAt }],
    messages: [{
      id: 'legacy-1',
      roomId: 'lobby',
      authorId: 'legacy-user',
      authorName: '旧访客',
      type: 'text',
      text: '旧明文消息',
      ttl: 60,
      state: 'sealed',
      createdAt,
      openedAt: null,
      expiresAt: null
    }]
  }));

  const server = createApp({ dataDir, password: 'test-pass' });
  t.after(async () => {
    await server.shutdown();
    await fsp.rm(dataDir, { recursive: true, force: true });
  });
  const { cookie } = await login(server);
  const list = await jsonRequest(server, '/api/rooms/lobby/messages', { cookie });
  const message = list.data.messages[0];
  assert.equal(message.state, 'sealed');
  assert.equal(message.encrypted, true);
  assert.equal(message.text, undefined);
  assert.equal(message.payload, undefined);

  const opened = await jsonRequest(server, '/api/messages/legacy-1/open', {
    method: 'POST',
    cookie,
    json: {}
  });
  assert.equal(
    decryptPayload(Buffer.from(opened.data.message.payload, 'base64'), deriveEncryptionKey('test-pass')).toString('utf8'),
    '旧明文消息'
  );
});
