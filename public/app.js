'use strict';

const IDENTITY_KEY = 'yujin.identity.v1';
const MAX_RECORDING_SECONDS = 120;
const WAVE_BARS = 28;
const ENCRYPTION_SALT = 'yujin-im-encryption-v1';
const PBKDF2_ITERATIONS = 250000;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const dom = {
  bootScreen: $('#boot-screen'),
  toastRegion: $('#toast-region'),
  gateScreen: $('#gate-screen'),
  loginForm: $('#login-form'),
  passwordInput: $('#password-input'),
  togglePassword: $('#toggle-password'),
  loginError: $('#login-error'),
  loginSubmit: $('#login-submit'),
  appShell: $('#app-shell'),
  sidebar: $('#sidebar'),
  sidebarBackdrop: $('#sidebar-backdrop'),
  menuButton: $('#menu-button'),
  closeSidebar: $('#close-sidebar'),
  identityButton: $('#identity-button'),
  identityAvatar: $('#identity-avatar'),
  identityName: $('#identity-name'),
  roomSearch: $('#room-search'),
  onlineCount: $('#online-count'),
  roomList: $('#room-list'),
  newRoomButton: $('#new-room-button'),
  roomTitle: $('#room-title'),
  connectionPill: $('#connection-pill'),
  lockButton: $('#lock-button'),
  messages: $('#messages'),
  composerZone: $('#composer-zone'),
  composerForm: $('#composer-form'),
  ttlSelect: $('#ttl-select'),
  messageInput: $('#message-input'),
  imageButton: $('#image-button'),
  videoButton: $('#video-button'),
  voiceButton: $('#voice-button'),
  imageInput: $('#image-input'),
  videoInput: $('#video-input'),
  sendButton: $('#send-button'),
  attachmentTray: $('#attachment-tray'),
  voiceRecorder: $('#voice-recorder'),
  recordingTime: $('#recording-time'),
  recordingWave: $('#recording-wave'),
  cancelRecording: $('#cancel-recording'),
  finishRecording: $('#finish-recording'),
  identityDialog: $('#identity-dialog'),
  identityForm: $('#identity-form'),
  identityInput: $('#identity-input'),
  roomDialog: $('#room-dialog'),
  roomForm: $('#room-form'),
  roomNameInput: $('#room-name-input'),
  roomFormError: $('#room-form-error'),
  createRoomSubmit: $('#create-room-submit'),
  lightbox: $('#lightbox'),
  lightboxImage: $('#lightbox-image'),
  lightboxClose: $('#lightbox-close')
};

const state = {
  authenticated: false,
  identity: null,
  rooms: [],
  currentRoomId: null,
  messagesByRoom: new Map(),
  unreadByRoom: new Map(),
  decryptedMedia: new Map(),
  mediaLoading: new Set(),
  ttlOptions: [],
  limits: {
    maxUploadBytes: 25 * 1024 * 1024,
    maxTextLength: 4000
  },
  attachment: null,
  recording: null,
  sse: null,
  cryptoKey: null,
  sending: false,
  ticker: null,
  online: 1
};

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  })[character]);
}

function icon(name) {
  return `<svg aria-hidden="true"><use href="#icon-${name}"></use></svg>`;
}

function randomId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return `guest-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function loadIdentity() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(IDENTITY_KEY) || 'null');
    if (saved?.id && saved?.name) return saved;
  } catch {
    // Fall through to a fresh session identity.
  }

  const identity = {
    id: randomId(),
    name: `访客 ${Math.floor(100 + Math.random() * 900)}`
  };
  saveIdentity(identity);
  return identity;
}

function saveIdentity(identity) {
  try {
    sessionStorage.setItem(IDENTITY_KEY, JSON.stringify(identity));
  } catch {
    // Session storage may be unavailable in private contexts.
  }
}

function renderIdentity() {
  const name = state.identity?.name || '访客';
  const firstCharacter = Array.from(name.trim())[0] || '访';
  dom.identityName.textContent = name;
  dom.identityAvatar.textContent = firstCharacter;
}

async function deriveEncryptionKey(password) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('请通过 HTTPS 或 localhost 访问以启用消息加密');
  }
  const material = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: textEncoder.encode(ENCRYPTION_SALT),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptBytes(bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, state.cryptoKey, bytes);
  const result = new Uint8Array(iv.length + ciphertext.byteLength);
  result.set(iv, 0);
  result.set(new Uint8Array(ciphertext), iv.length);
  return result;
}

async function decryptBytes(bytes) {
  if (bytes.length < 29) throw new Error('加密内容无效');
  const iv = bytes.subarray(0, 12);
  const ciphertext = bytes.subarray(12);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, state.cryptoKey, ciphertext);
  return new Uint8Array(plaintext);
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

async function encryptText(text) {
  return bytesToBase64(await encryptBytes(textEncoder.encode(text)));
}

async function decryptText(payload) {
  return textDecoder.decode(await decryptBytes(base64ToBytes(payload)));
}

async function encryptMediaEnvelope(file, type, duration) {
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const metadata = textEncoder.encode(JSON.stringify({
    fileName: String(file.name || fallbackFileName(type, resolveFileMime(file, type))).slice(0, 160),
    mime: resolveFileMime(file, type),
    fileSize: file.size,
    duration: duration || 0
  }));
  const plaintext = new Uint8Array(4 + metadata.length + fileBytes.length);
  new DataView(plaintext.buffer).setUint32(0, metadata.length);
  plaintext.set(metadata, 4);
  plaintext.set(fileBytes, 4 + metadata.length);
  return new Blob([await encryptBytes(plaintext)], { type: 'application/octet-stream' });
}

async function decryptMediaMessage(message) {
  const response = await fetch(message.mediaUrl, { credentials: 'same-origin' });
  if (response.status === 401) {
    await lockApp(false);
    throw new Error('会话已过期');
  }
  if (!response.ok) throw new Error('媒体已焚毁');
  const plaintext = await decryptBytes(new Uint8Array(await response.arrayBuffer()));
  if (plaintext.length < 4) throw new Error('媒体格式无效');
  const metadataLength = new DataView(plaintext.buffer, plaintext.byteOffset, 4).getUint32(0);
  if (metadataLength > plaintext.length - 4) throw new Error('媒体格式无效');
  const metadata = JSON.parse(
    textDecoder.decode(plaintext.subarray(4, 4 + metadataLength))
  );
  const fileBytes = plaintext.subarray(4 + metadataLength);
  const mime = String(metadata.mime || 'application/octet-stream');
  return {
    url: URL.createObjectURL(new Blob([fileBytes], { type: mime })),
    fileName: String(metadata.fileName || typeLabel(message.type)),
    mime,
    fileSize: fileBytes.length,
    duration: Number(metadata.duration) || 0
  };
}

async function prepareMessage(message) {
  if (message.type !== 'text' || !message.encrypted || !message.payload) return message;
  try {
    const text = await decryptText(message.payload);
    const prepared = { ...message, text };
    delete prepared.payload;
    return prepared;
  } catch {
    return { ...message, text: '', decryptionFailed: true };
  }
}

function clearDecryptedMedia() {
  for (const media of state.decryptedMedia.values()) {
    URL.revokeObjectURL(media.url);
  }
  state.decryptedMedia.clear();
  state.mediaLoading.clear();
}

async function api(url, options = {}) {
  const config = {
    credentials: 'same-origin',
    ...options,
    headers: { ...(options.headers || {}) }
  };

  if (options.json !== undefined) {
    config.headers['Content-Type'] = 'application/json';
    config.body = JSON.stringify(options.json);
    delete config.json;
  }

  let response;
  try {
    response = await fetch(url, config);
  } catch {
    throw new Error('无法连接到服务器');
  }

  let data = {};
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json().catch(() => ({}));
  }

  if (!response.ok) {
    if (response.status === 401 && state.authenticated && url !== '/api/login') {
      await lockApp(false);
    }
    throw new Error(data.error || `请求失败 (${response.status})`);
  }
  return data;
}

function showGate() {
  dom.bootScreen.hidden = true;
  dom.gateScreen.hidden = false;
  dom.appShell.hidden = true;
  document.title = '进入余烬 · 阅后即焚 IM';
  setTimeout(() => dom.passwordInput.focus(), 80);
}

async function init() {
  state.identity = loadIdentity();
  renderIdentity();
  bindEvents();
  showGate();
}

async function enterApp() {
  const bootstrap = await api('/api/bootstrap');
  state.authenticated = true;
  state.rooms = bootstrap.rooms || [];
  state.ttlOptions = bootstrap.ttlOptions || [10, 60, 300, 3600];
  state.limits = { ...state.limits, ...(bootstrap.limits || {}) };

  dom.gateScreen.hidden = true;
  dom.appShell.hidden = false;
  dom.bootScreen.hidden = true;
  dom.passwordInput.value = '';
  dom.loginError.textContent = '';

  populateTtlOptions();
  renderIdentity();
  renderRooms();

  const initialRoomId = state.currentRoomId && state.rooms.some((room) => room.id === state.currentRoomId)
    ? state.currentRoomId
    : bootstrap.defaultRoomId || state.rooms[0]?.id;

  if (initialRoomId) {
    await selectRoom(initialRoomId);
  } else {
    renderMessages();
  }

  connectEvents();
  startTicker();
  document.title = '余烬 · 阅后即焚 IM';
}

function populateTtlOptions() {
  dom.ttlSelect.replaceChildren();
  for (const ttl of state.ttlOptions) {
    const option = document.createElement('option');
    option.value = String(ttl);
    option.textContent = formatTtl(ttl);
    dom.ttlSelect.append(option);
  }
  if (state.ttlOptions.includes(10)) dom.ttlSelect.value = '10';
}

function formatTtl(seconds) {
  if (seconds < 60) return `${seconds} 秒`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} 分钟`;
  return `${Math.round(seconds / 3600)} 小时`;
}

function formatBytes(bytes) {
  const value = Number(bytes || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function formatClock(timestamp) {
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    }).format(new Date(timestamp));
  } catch {
    return '';
  }
}

function formatDuration(seconds) {
  const total = Math.max(0, Math.round(Number(seconds) || 0));
  const minutes = Math.floor(total / 60);
  return `${String(minutes).padStart(2, '0')}:${String(total % 60).padStart(2, '0')}`;
}

function formatCountdown(milliseconds) {
  const remaining = Math.max(0, milliseconds);
  if (remaining >= 60000) {
    const seconds = Math.ceil(remaining / 1000);
    return `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
  }
  return `${(remaining / 1000).toFixed(1)}s`;
}

function typeLabel(type) {
  return {
    text: '文本',
    image: '图片',
    video: '视频',
    voice: '语音'
  }[type] || '消息';
}

function renderRooms() {
  const query = dom.roomSearch.value.trim().toLocaleLowerCase();
  const rooms = state.rooms.filter((room) => room.name.toLocaleLowerCase().includes(query));

  if (!rooms.length) {
    dom.roomList.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">${icon('search')}</div>
        <p>没有匹配的会话</p>
      </div>
    `;
    return;
  }

  dom.roomList.innerHTML = rooms.map((room) => {
    const unread = state.unreadByRoom.get(room.id) || 0;
    const active = room.id === state.currentRoomId;
    const initial = Array.from(room.name.trim())[0] || '#';
    return `
      <button class="room-item${active ? ' is-active' : ''}" type="button" data-room-id="${escapeHtml(room.id)}">
        <span class="room-avatar">${escapeHtml(initial)}</span>
        <span class="room-copy">
          <strong>${escapeHtml(room.name)}</strong>
        </span>
        ${unread ? `<span class="unread-badge">${unread > 99 ? '99+' : unread}</span>` : ''}
      </button>
    `;
  }).join('');
}

async function selectRoom(roomId) {
  const room = state.rooms.find((item) => item.id === roomId);
  if (!room) return;

  state.currentRoomId = roomId;
  state.unreadByRoom.delete(roomId);
  closeMobileSidebar();
  renderRooms();
  updateRoomHeader(room);

  const cached = state.messagesByRoom.get(roomId);
  if (cached) renderMessages({ scrollToEnd: true });
  else dom.messages.innerHTML = '<div class="loading-state"><span class="spinner"></span></div>';

  try {
    const data = await api(`/api/rooms/${encodeURIComponent(roomId)}/messages`);
    if (state.currentRoomId !== roomId) return;
    const messages = await Promise.all((data.messages || []).map(prepareMessage));
    state.messagesByRoom.set(roomId, messages);
    renderMessages({ scrollToEnd: true });
  } catch (error) {
    toast(error.message, true);
  }
}

function updateRoomHeader(room) {
  dom.roomTitle.textContent = room.name;
}

function emptyStateMarkup(title = '还没有消息') {
  return `
    <div class="empty-state">
      <div class="empty-icon">${icon('message')}</div>
      <h3>${escapeHtml(title)}</h3>
    </div>
  `;
}

function renderMessages(options = {}) {
  const room = state.rooms.find((item) => item.id === state.currentRoomId);
  const messages = state.messagesByRoom.get(state.currentRoomId) || [];
  dom.messages.replaceChildren();

  if (!messages.length) {
    dom.messages.innerHTML = emptyStateMarkup(room ? '还没有消息' : '选择一个会话');
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const message of messages) {
    fragment.append(buildMessageElement(message));
  }
  dom.messages.append(fragment);
  for (const message of messages) {
    if (message.type === 'text' || message.state !== 'opened') continue;
    const row = $(`[data-message-id="${CSS.escape(message.id)}"]`, dom.messages);
    if (row) hydrateMediaRow(row, message);
  }
  updateCountdowns();
  if (options.scrollToEnd) scrollMessagesToEnd();
}

function buildMessageElement(message) {
  const row = document.createElement('article');
  const own = message.authorId === state.identity.id;
  row.className = `message-row${own ? ' own' : ''}`;
  row.dataset.messageId = message.id;
  row.dataset.state = message.state;
  row.dataset.ttl = String(message.ttl);
  const cachedMedia = state.decryptedMedia.get(message.id);
  row.dataset.voiceDuration = String(cachedMedia?.duration || message.duration || 0);
  if (message.expiresAt) row.dataset.expiresAt = String(message.expiresAt);

  const avatar = Array.from(String(message.authorName || '访').trim())[0] || '访';
  const meta = `
    <div class="message-meta">
      <strong>${escapeHtml(message.authorName)}</strong>
      <time datetime="${escapeHtml(new Date(message.createdAt).toISOString())}">${escapeHtml(formatClock(message.createdAt))}</time>
    </div>
  `;

  const content = message.state === 'sealed'
    ? sealedMessageMarkup(message)
    : openedMessageMarkup(message);

  row.innerHTML = `
    <div class="message-avatar">${escapeHtml(avatar)}</div>
    <div class="message-body">
      ${meta}
      ${content}
    </div>
  `;

  bindMessageMedia(row);
  return row;
}

function sealedMessageMarkup(message) {
  let preview;
  if (message.type === 'text') {
    preview = `
      <span class="sealed-lines" aria-hidden="true">
        <i></i><i></i><i></i>
      </span>
    `;
  } else {
    preview = `
      <span class="sealed-media-preview">
        <span class="sealed-media-icon">${icon({
          image: 'image',
          video: 'video',
          voice: 'mic'
        }[message.type] || 'message')}</span>
        <span>${escapeHtml(typeLabel(message.type))}</span>
      </span>
    `;
  }

  return `
    <button class="message-bubble sealed-bubble" type="button" data-action="open-message" aria-label="展开消息">
      <span class="sealed-preview">${preview}</span>
      <span class="sealed-action">${icon('eye')}<span>展开</span></span>
    </button>
  `;
}

function openedMessageMarkup(message) {
  let content;
  if (message.type === 'text') {
    content = message.decryptionFailed
      ? '<p class="text-content text-error">无法解密</p>'
      : `<p class="text-content">${escapeHtml(message.text)}</p>`;
  } else {
    const media = state.decryptedMedia.get(message.id);
    if (!media) {
      content = '<div class="media-loading"><span class="spinner"></span></div>';
    } else if (message.type === 'image') {
      content = `<img class="media-image" data-action="zoom-image" src="${escapeHtml(media.url)}" alt="${escapeHtml(media.fileName)}">`;
    } else if (message.type === 'video') {
      content = `<video class="media-video" controls playsinline preload="metadata" src="${escapeHtml(media.url)}"></video>`;
    } else {
      content = voicePlayerMarkup(message, media);
    }
  }

  return `
    <div class="message-bubble opened-bubble opened-${escapeHtml(message.type)}">
      <div class="countdown-head">
        <span class="countdown-label" aria-label="销毁倒计时">${icon('clock')}</span>
        <span class="countdown-value">${escapeHtml(formatCountdown((message.expiresAt || Date.now()) - Date.now()))}</span>
      </div>
      ${content}
      <div class="countdown-track"><i class="countdown-fill"></i></div>
    </div>
  `;
}

function voicePlayerMarkup(message, media) {
  const bars = Array.from({ length: WAVE_BARS }, () => '<i class="wave-bar"></i>').join('');
  return `
    <div class="voice-player">
      <button class="voice-play" type="button" data-action="toggle-audio" aria-label="播放语音">
        ${icon('play')}
      </button>
      <div class="voice-main">
        <div class="waveform">${bars}</div>
        <span class="voice-duration">${escapeHtml(formatDuration(media.duration))}</span>
      </div>
      <audio hidden preload="metadata" src="${escapeHtml(media.url)}"></audio>
    </div>
  `;
}

async function hydrateMediaRow(row, message) {
  if (
    message.type === 'text' ||
    message.state !== 'opened' ||
    !message.mediaUrl ||
    state.decryptedMedia.has(message.id) ||
    state.mediaLoading.has(message.id)
  ) {
    return;
  }

  state.mediaLoading.add(message.id);
  try {
    const media = await decryptMediaMessage(message);
    if (state.decryptedMedia.has(message.id)) {
      URL.revokeObjectURL(media.url);
      return;
    }
    const roomMessages = state.messagesByRoom.get(message.roomId) || [];
    if (!state.authenticated || !roomMessages.some((item) => item.id === message.id)) {
      URL.revokeObjectURL(media.url);
      return;
    }
    state.decryptedMedia.set(message.id, media);
    const currentRow = $(`[data-message-id="${CSS.escape(message.id)}"]`, dom.messages);
    if (currentRow) currentRow.replaceWith(buildMessageElement(message));
  } catch (error) {
    if (state.authenticated && message.roomId === state.currentRoomId && error.message !== '会话已过期') {
      toast(error.message, true);
    }
  } finally {
    state.mediaLoading.delete(message.id);
  }
}

function bindMessageMedia(row) {
  const audio = $('audio', row);
  if (!audio) return;

  const updateDuration = () => {
    const durationLabel = $('.voice-duration', row);
    const seconds = Number.isFinite(audio.duration) && audio.duration > 0
      ? audio.duration
      : Number(row.dataset.voiceDuration || 0);
    if (durationLabel && seconds) durationLabel.textContent = formatDuration(seconds);
  };
  audio.addEventListener('loadedmetadata', updateDuration);
  audio.addEventListener('durationchange', updateDuration);
  audio.addEventListener('timeupdate', () => updateVoiceProgress(row));
  audio.addEventListener('play', () => updateAudioButton(row, true));
  audio.addEventListener('pause', () => updateAudioButton(row, false));
  audio.addEventListener('ended', () => {
    audio.currentTime = 0;
    updateVoiceProgress(row);
    updateAudioButton(row, false);
  });
}

function updateAudioButton(row, playing) {
  const button = $('[data-action="toggle-audio"]', row);
  if (!button) return;
  button.innerHTML = icon(playing ? 'pause' : 'play');
  button.setAttribute('aria-label', playing ? '暂停语音' : '播放语音');
}

function updateVoiceProgress(row) {
  const audio = $('audio', row);
  if (!audio) return;
  const duration = Number.isFinite(audio.duration) && audio.duration > 0 ? audio.duration : 0;
  const progress = duration ? Math.min(1, audio.currentTime / duration) : 0;
  const bars = $$('.wave-bar', row);
  bars.forEach((bar, index) => {
    bar.classList.toggle('is-played', index / Math.max(1, bars.length - 1) <= progress);
  });
}

async function openMessage(messageId, button) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    const data = await api(`/api/messages/${encodeURIComponent(messageId)}/open`, {
      method: 'POST',
      json: {}
    });
    upsertMessage(await prepareMessage(data.message));
  } catch (error) {
    toast(error.message, true);
    button.disabled = false;
  }
}

function upsertMessage(message, options = {}) {
  if (!message?.roomId) return;
  const messages = state.messagesByRoom.get(message.roomId) || [];
  const index = messages.findIndex((item) => item.id === message.id);
  if (index === -1) messages.push(message);
  else messages[index] = message;
  messages.sort((a, b) => a.createdAt - b.createdAt);
  state.messagesByRoom.set(message.roomId, messages);

  if (message.roomId !== state.currentRoomId) return;

  const selector = `[data-message-id="${CSS.escape(message.id)}"]`;
  const existing = $(selector, dom.messages);
  if (existing) {
    if (message.state === 'opened' && existing.dataset.state === 'sealed') {
      const replacement = buildMessageElement(message);
      existing.replaceWith(replacement);
      if (message.type !== 'text') hydrateMediaRow(replacement, message);
      updateCountdowns();
      if (options.scrollToEnd) scrollMessagesToEnd();
    }
    return;
  }
  const empty = $('.empty-state', dom.messages);
  if (empty) empty.remove();
  const row = buildMessageElement(message);
  dom.messages.append(row);
  if (message.type !== 'text' && message.state === 'opened') hydrateMediaRow(row, message);

  updateCountdowns();
  if (options.scrollToEnd) scrollMessagesToEnd();
}

function removeMessage(messageId, roomId) {
  const messages = state.messagesByRoom.get(roomId) || [];
  state.messagesByRoom.set(roomId, messages.filter((message) => message.id !== messageId));
  const decrypted = state.decryptedMedia.get(messageId);
  if (decrypted) {
    URL.revokeObjectURL(decrypted.url);
    state.decryptedMedia.delete(messageId);
  }

  if (roomId !== state.currentRoomId) return;
  const row = $(`[data-message-id="${CSS.escape(messageId)}"]`, dom.messages);
  if (!row) return;

  if (!dom.lightbox.hidden) closeLightbox();
  const media = $$('audio, video', row);
  media.forEach((item) => item.pause());
  row.classList.add('is-burning');
  setTimeout(() => {
    row.remove();
    if (!state.messagesByRoom.get(roomId)?.length) {
      dom.messages.innerHTML = emptyStateMarkup('还没有消息');
    }
  }, 360);
}

function scrollMessagesToEnd() {
  requestAnimationFrame(() => {
    dom.messages.scrollTop = dom.messages.scrollHeight;
  });
}

function startTicker() {
  if (state.ticker) clearInterval(state.ticker);
  state.ticker = setInterval(updateCountdowns, 200);
}

function updateCountdowns() {
  for (const row of $$('[data-expires-at]', dom.messages)) {
    const expiresAt = Number(row.dataset.expiresAt);
    const ttl = Number(row.dataset.ttl);
    const remaining = Math.max(0, expiresAt - Date.now());
    const value = $('.countdown-value', row);
    const fill = $('.countdown-fill', row);
    if (value) value.textContent = formatCountdown(remaining);
    if (fill) fill.style.transform = `scaleX(${ttl > 0 ? Math.min(1, remaining / (ttl * 1000)) : 0})`;
  }
}

function connectEvents() {
  if (state.sse) state.sse.close();
  setConnectionState('connecting');
  const source = new EventSource('/api/events');
  state.sse = source;

  source.onopen = () => setConnectionState('connected');
  source.onerror = () => setConnectionState('connecting');

  source.addEventListener('presence', (event) => {
    const data = JSON.parse(event.data);
    state.online = Number(data.online) || 1;
    dom.onlineCount.querySelector('span').textContent = `${state.online} 在线`;
  });

  source.addEventListener('message-sent', async (event) => {
    try {
      const raw = JSON.parse(event.data);
      const message = await prepareMessage(raw);
      upsertMessage(message, { scrollToEnd: message.roomId === state.currentRoomId });
      if (message.roomId !== state.currentRoomId && message.authorId !== state.identity.id) {
        state.unreadByRoom.set(message.roomId, (state.unreadByRoom.get(message.roomId) || 0) + 1);
        renderRooms();
      }
    } catch {
      toast('消息解密失败', true);
    }
  });

  source.addEventListener('message-opened', async (event) => {
    try {
      upsertMessage(await prepareMessage(JSON.parse(event.data)));
    } catch {
      toast('消息解密失败', true);
    }
  });

  source.addEventListener('message-burned', (event) => {
    const data = JSON.parse(event.data);
    removeMessage(data.id, data.roomId);
    if (data.roomId === state.currentRoomId) toast('消息已销毁');
  });

  source.addEventListener('room-created', (event) => {
    const room = JSON.parse(event.data);
    if (!state.rooms.some((item) => item.id === room.id)) {
      state.rooms.push(room);
      renderRooms();
      toast('新会话已创建');
    }
  });
}

function setConnectionState(status) {
  dom.connectionPill.classList.toggle('is-connecting', status !== 'connected');
  dom.connectionPill.querySelector('span').textContent = status === 'connected' ? '在线' : '重连中';
}

function toast(message, isError = false) {
  const element = document.createElement('div');
  element.className = `toast${isError ? ' is-error' : ''}`;
  element.textContent = message;
  dom.toastRegion.append(element);
  setTimeout(() => {
    element.classList.add('is-leaving');
    setTimeout(() => element.remove(), 180);
  }, 3200);
}

async function lockApp(notifyServer = true) {
  if (!state.authenticated && dom.gateScreen.hidden === false) return;

  state.authenticated = false;
  if (state.sse) {
    state.sse.close();
    state.sse = null;
  }
  if (state.ticker) {
    clearInterval(state.ticker);
    state.ticker = null;
  }
  if (state.recording) stopRecording(true);
  clearAttachment();
  cleanupMedia();
  clearDecryptedMedia();
  state.cryptoKey = null;

  if (notifyServer) {
    try {
      await fetch('/api/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
    } catch {
      // Local UI should still lock even if the server is unavailable.
    }
  }

  state.currentRoomId = null;
  state.messagesByRoom.clear();
  state.unreadByRoom.clear();
  dom.messages.replaceChildren();
  dom.roomList.replaceChildren();
  dom.identityDialog.close();
  dom.roomDialog.close();
  closeLightbox();
  closeMobileSidebar();
  showGate();
}

function cleanupMedia() {
  for (const media of $$('audio, video', dom.messages)) {
    try {
      media.pause();
      media.removeAttribute('src');
      media.load();
    } catch {
      // Ignore already disposed media.
    }
  }
}

function resizeComposer() {
  dom.messageInput.style.height = 'auto';
  dom.messageInput.style.height = `${Math.min(dom.messageInput.scrollHeight, 132)}px`;
}

function setSending(sending) {
  state.sending = sending;
  dom.sendButton.disabled = sending;
  dom.messageInput.disabled = sending;
  dom.imageButton.disabled = sending;
  dom.videoButton.disabled = sending;
  dom.voiceButton.disabled = sending;
  dom.ttlSelect.disabled = sending;
  dom.sendButton.querySelector('span').textContent = sending ? '发送中' : '发送';
}

async function submitComposer(event) {
  event.preventDefault();
  if (state.sending || state.recording) return;

  if (state.attachment) {
    await sendAttachment();
    return;
  }

  const text = dom.messageInput.value.trim();
  if (!text) {
    dom.messageInput.focus();
    return;
  }
  if (text.length > state.limits.maxTextLength) {
    toast(`消息不能超过 ${state.limits.maxTextLength} 个字符`, true);
    return;
  }

  setSending(true);
  try {
    const payload = await encryptText(text);
    const data = await api('/api/messages', {
      method: 'POST',
      json: {
        roomId: state.currentRoomId,
        ttl: Number(dom.ttlSelect.value),
        payload,
        authorId: state.identity.id,
        authorName: state.identity.name
      }
    });
    dom.messageInput.value = '';
    resizeComposer();
    upsertMessage(await prepareMessage(data.message), { scrollToEnd: true });
    dom.messageInput.focus();
  } catch (error) {
    toast(error.message, true);
  } finally {
    setSending(false);
  }
}

async function sendAttachment() {
  const attachment = state.attachment;
  if (!attachment) return;
  const params = new URLSearchParams({
    roomId: state.currentRoomId,
    ttl: dom.ttlSelect.value,
    type: attachment.type,
    authorId: state.identity.id,
    authorName: state.identity.name
  });

  setSending(true);
  try {
    const encryptedBlob = await encryptMediaEnvelope(
      attachment.file,
      attachment.type,
      attachment.duration
    );
    const data = await api(`/api/messages/media?${params.toString()}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: encryptedBlob
    });
    const decryptedMedia = {
      url: attachment.url,
      fileName: attachment.file.name || fallbackFileName(attachment.type, resolveFileMime(attachment.file, attachment.type)),
      mime: normalizeMime(resolveFileMime(attachment.file, attachment.type)),
      fileSize: attachment.file.size,
      duration: attachment.duration || 0
    };
    const existingMedia = state.decryptedMedia.get(data.message.id);
    if (existingMedia) URL.revokeObjectURL(attachment.url);
    else state.decryptedMedia.set(data.message.id, decryptedMedia);
    attachment.url = null;
    clearAttachment();
    upsertMessage(data.message, { scrollToEnd: true });
    dom.messageInput.focus();
  } catch (error) {
    toast(error.message, true);
  } finally {
    setSending(false);
  }
}

function resolveFileMime(file, type) {
  if (file.type) return file.type;
  return {
    image: 'image/jpeg',
    video: 'video/mp4',
    voice: 'audio/webm'
  }[type] || '';
}

function fallbackFileName(type, mime) {
  const extension = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'video/mp4': 'mp4',
    'video/webm': 'webm',
    'audio/webm': 'webm',
    'audio/mp4': 'm4a',
    'audio/ogg': 'ogg'
  }[mime.split(';')[0].toLowerCase()] || 'bin';
  return `${typeLabel(type)}-${Date.now()}.${extension}`;
}

function validateMediaFile(file, type) {
  if (!file) return '未选择文件';
  if (file.size > state.limits.maxUploadBytes) {
    return `文件不能超过 ${formatBytes(state.limits.maxUploadBytes)}`;
  }
  const prefix = { image: 'image/', video: 'video/', voice: 'audio/' }[type];
  if (!prefix || !(file.type || '').startsWith(prefix)) return '文件格式不受支持';
  return '';
}

function setAttachment(file, type, duration = 0) {
  const error = validateMediaFile(file, type);
  if (error) {
    toast(error, true);
    return false;
  }

  clearAttachment();
  const url = URL.createObjectURL(file);
  state.attachment = { file, type, url, duration };

  let thumb;
  if (type === 'image') {
    thumb = `<img src="${escapeHtml(url)}" alt="">`;
  } else if (type === 'video') {
    thumb = `<video src="${escapeHtml(url)}" muted preload="metadata"></video>`;
  } else {
    thumb = icon('mic');
  }

  const detail = type === 'voice' && duration
    ? `${formatDuration(duration)} · ${formatBytes(file.size)}`
    : `${typeLabel(type)} · ${formatBytes(file.size)}`;
  dom.attachmentTray.innerHTML = `
    <div class="attachment-preview">
      <div class="attachment-thumb">${thumb}</div>
      <div class="attachment-copy">
        <strong>${escapeHtml(file.name || fallbackFileName(type, resolveFileMime(file, type)))}</strong>
        <small>${escapeHtml(detail)}</small>
      </div>
    </div>
    <button class="attachment-remove" type="button" data-action="remove-attachment" aria-label="移除附件">
      ${icon('x')}
    </button>
  `;
  dom.attachmentTray.hidden = false;
  return true;
}

function clearAttachment() {
  if (state.attachment?.url) URL.revokeObjectURL(state.attachment.url);
  state.attachment = null;
  dom.attachmentTray.hidden = true;
  dom.attachmentTray.replaceChildren();
}

function pickRecordingMime() {
  const candidates = [
    'audio/webm;codecs=opus',
    'audio/webm',
    'audio/mp4',
    'audio/ogg;codecs=opus'
  ];
  return candidates.find((mime) => {
    try {
      return MediaRecorder.isTypeSupported?.(mime);
    } catch {
      return false;
    }
  }) || '';
}

async function startRecording() {
  if (state.recording || state.sending) return;
  if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) {
    toast('当前浏览器不支持语音录制', true);
    return;
  }

  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mimeType = pickRecordingMime();
    const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    const recording = {
      recorder,
      stream,
      chunks: [],
      startedAt: performance.now(),
      timer: null,
      discard: false
    };
    state.recording = recording;

    recorder.addEventListener('dataavailable', (event) => {
      if (event.data?.size) recording.chunks.push(event.data);
    });
    recorder.addEventListener('stop', finalizeRecording, { once: true });
    recorder.start(250);

    dom.recordingWave.innerHTML = Array.from({ length: WAVE_BARS }, () => '<i class="wave-bar"></i>').join('');
    dom.recordingTime.textContent = '00:00';
    dom.voiceRecorder.hidden = false;
    dom.composerForm.hidden = true;
    dom.attachmentTray.hidden = true;
    recording.timer = setInterval(updateRecordingTimer, 200);
  } catch (error) {
    toast(error?.name === 'NotAllowedError' ? '需要麦克风权限才能录音' : '无法启动语音录制', true);
  }
}

function updateRecordingTimer() {
  const recording = state.recording;
  if (!recording) return;
  const seconds = (performance.now() - recording.startedAt) / 1000;
  dom.recordingTime.textContent = formatDuration(seconds);
  if (seconds >= MAX_RECORDING_SECONDS) stopRecording(false);
}

function stopRecording(discard) {
  const recording = state.recording;
  if (!recording) return;
  recording.discard = discard;
  if (recording.recorder.state !== 'inactive') {
    recording.recorder.stop();
  } else {
    finalizeRecording();
  }
}

function finalizeRecording() {
  const recording = state.recording;
  if (!recording) return;
  if (recording.timer) clearInterval(recording.timer);
  recording.stream.getTracks().forEach((track) => track.stop());

  const duration = (performance.now() - recording.startedAt) / 1000;
  const discard = recording.discard;
  state.recording = null;
  dom.voiceRecorder.hidden = true;
  dom.composerForm.hidden = false;

  if (discard) return;

  const mime = normalizeMime(recording.recorder.mimeType || recording.chunks[0]?.type || 'audio/webm');
  const blob = new Blob(recording.chunks, { type: mime });
  if (!blob.size) {
    toast('没有录到声音，请重试', true);
    return;
  }
  const extension = mime.includes('mp4') ? 'm4a' : mime.includes('ogg') ? 'ogg' : 'webm';
  const now = new Date();
  const fileName = `语音消息-${String(now.getHours()).padStart(2, '0')}${String(now.getMinutes()).padStart(2, '0')}.${extension}`;
  const file = new File([blob], fileName, { type: mime });
  setAttachment(file, 'voice', duration);
}

function normalizeMime(value) {
  return String(value || '').split(';')[0].trim().toLowerCase();
}

async function toggleAudio(button) {
  const row = button.closest('.message-row');
  const audio = $('audio', row);
  if (!audio) return;

  if (!audio.paused) {
    audio.pause();
    return;
  }

  pauseOtherMedia(audio);
  try {
    await audio.play();
  } catch {
    toast('语音播放失败', true);
  }
}

function pauseOtherMedia(activeMedia) {
  for (const media of $$('audio, video', dom.messages)) {
    if (media !== activeMedia && !media.paused) media.pause();
  }
}

function openLightbox(source, alt) {
  dom.lightboxImage.src = source;
  dom.lightboxImage.alt = alt || '';
  dom.lightbox.hidden = false;
}

function closeLightbox() {
  dom.lightbox.hidden = true;
  dom.lightboxImage.removeAttribute('src');
  dom.lightboxImage.alt = '';
}

function openMobileSidebar() {
  document.body.classList.add('sidebar-open');
}

function closeMobileSidebar() {
  document.body.classList.remove('sidebar-open');
}

function bindEvents() {
  dom.loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const password = dom.passwordInput.value;
    if (!password) {
      dom.loginError.textContent = '请输入访问口令';
      dom.passwordInput.focus();
      return;
    }

    dom.loginError.textContent = '';
    dom.loginSubmit.disabled = true;
    dom.loginSubmit.querySelector('span').textContent = '验证中';
    try {
      await api('/api/login', { method: 'POST', json: { password } });
      state.cryptoKey = await deriveEncryptionKey(password);
      await enterApp();
    } catch (error) {
      state.cryptoKey = null;
      dom.loginError.textContent = error.message;
      dom.passwordInput.select();
    } finally {
      dom.loginSubmit.disabled = false;
      dom.loginSubmit.querySelector('span').textContent = '进入';
    }
  });

  dom.togglePassword.addEventListener('click', () => {
    const reveal = dom.passwordInput.type === 'password';
    dom.passwordInput.type = reveal ? 'text' : 'password';
    dom.togglePassword.setAttribute('aria-label', reveal ? '隐藏口令' : '显示口令');
    dom.togglePassword.innerHTML = icon(reveal ? 'eye-off' : 'eye');
  });

  dom.roomList.addEventListener('click', (event) => {
    const roomButton = event.target.closest('[data-room-id]');
    if (roomButton) selectRoom(roomButton.dataset.roomId);
  });

  dom.roomSearch.addEventListener('input', renderRooms);
  dom.menuButton.addEventListener('click', openMobileSidebar);
  dom.closeSidebar.addEventListener('click', closeMobileSidebar);
  dom.sidebarBackdrop.addEventListener('click', closeMobileSidebar);
  dom.lockButton.addEventListener('click', () => lockApp(true));

  dom.identityButton.addEventListener('click', () => {
    dom.identityInput.value = state.identity.name;
    dom.identityDialog.showModal();
    setTimeout(() => dom.identityInput.select(), 30);
  });

  dom.identityForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const name = dom.identityInput.value.trim();
    if (!name) return;
    state.identity = { ...state.identity, name: name.slice(0, 40) };
    saveIdentity(state.identity);
    renderIdentity();
    dom.identityDialog.close();
    toast('身份已更新');
  });

  dom.newRoomButton.addEventListener('click', () => {
    dom.roomNameInput.value = '';
    dom.roomFormError.textContent = '';
    dom.roomDialog.showModal();
    setTimeout(() => dom.roomNameInput.focus(), 30);
  });

  dom.roomForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const name = dom.roomNameInput.value.trim();
    dom.roomFormError.textContent = '';
    if (name.length < 2) {
      dom.roomFormError.textContent = '会话名称至少需要 2 个字符';
      return;
    }

    dom.createRoomSubmit.disabled = true;
    try {
      const data = await api('/api/rooms', { method: 'POST', json: { name } });
      if (!state.rooms.some((room) => room.id === data.room.id)) state.rooms.push(data.room);
      dom.roomDialog.close();
      renderRooms();
      await selectRoom(data.room.id);
    } catch (error) {
      dom.roomFormError.textContent = error.message;
    } finally {
      dom.createRoomSubmit.disabled = false;
    }
  });

  for (const button of $$('[data-close-dialog]')) {
    button.addEventListener('click', () => {
      const dialog = document.getElementById(button.dataset.closeDialog);
      if (dialog?.open) dialog.close();
    });
  }

  dom.messages.addEventListener('click', (event) => {
    const openButton = event.target.closest('[data-action="open-message"]');
    if (openButton) {
      const row = openButton.closest('.message-row');
      openMessage(row.dataset.messageId, openButton);
      return;
    }

    const audioButton = event.target.closest('[data-action="toggle-audio"]');
    if (audioButton) {
      toggleAudio(audioButton);
      return;
    }

    const image = event.target.closest('[data-action="zoom-image"]');
    if (image) openLightbox(image.currentSrc || image.src, image.alt);
  });

  dom.messages.addEventListener('play', (event) => pauseOtherMedia(event.target), true);
  dom.lightboxClose.addEventListener('click', closeLightbox);
  dom.lightbox.addEventListener('click', (event) => {
    if (event.target === dom.lightbox) closeLightbox();
  });

  dom.composerForm.addEventListener('submit', submitComposer);
  dom.messageInput.addEventListener('input', resizeComposer);
  dom.messageInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      dom.composerForm.requestSubmit();
    }
  });

  dom.imageButton.addEventListener('click', () => dom.imageInput.click());
  dom.videoButton.addEventListener('click', () => dom.videoInput.click());
  dom.voiceButton.addEventListener('click', startRecording);

  dom.imageInput.addEventListener('change', () => {
    const file = dom.imageInput.files?.[0];
    if (file) setAttachment(file, 'image');
    dom.imageInput.value = '';
  });
  dom.videoInput.addEventListener('change', () => {
    const file = dom.videoInput.files?.[0];
    if (file) setAttachment(file, 'video');
    dom.videoInput.value = '';
  });

  dom.attachmentTray.addEventListener('click', (event) => {
    if (event.target.closest('[data-action="remove-attachment"]')) clearAttachment();
  });

  dom.cancelRecording.addEventListener('click', () => stopRecording(true));
  dom.finishRecording.addEventListener('click', () => stopRecording(false));

  dom.composerZone.addEventListener('dragover', (event) => {
    event.preventDefault();
    dom.composerZone.classList.add('is-dragging');
  });
  dom.composerZone.addEventListener('dragleave', () => {
    dom.composerZone.classList.remove('is-dragging');
  });
  dom.composerZone.addEventListener('drop', (event) => {
    event.preventDefault();
    dom.composerZone.classList.remove('is-dragging');
    const file = event.dataTransfer?.files?.[0];
    if (!file) return;
    if (file.type.startsWith('image/')) setAttachment(file, 'image');
    else if (file.type.startsWith('video/')) setAttachment(file, 'video');
    else if (file.type.startsWith('audio/')) setAttachment(file, 'voice');
    else toast('仅支持图片、视频或音频文件', true);
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      closeLightbox();
      closeMobileSidebar();
    }
  });

  window.addEventListener('beforeunload', () => {
    if (state.recording) {
      state.recording.discard = true;
      state.recording.stream.getTracks().forEach((track) => track.stop());
    }
    if (state.sse) state.sse.close();
    clearAttachment();
    clearDecryptedMedia();
  });
}

init();
