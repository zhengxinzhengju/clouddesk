// CloudDesk web console (MVP demo, vanilla JS, no build step).
//
// Lists instances and drives the idempotent power API (a click keeps its
// requestId until the request returns, so double clicks cannot double-fire),
// opens a signaling WebSocket as a control client, keeps a local file-transfer
// list (SHA-256 in the browser) and renders the audit timeline. The access
// token lives in web/auth.js; every /api call carries it when configured.
const STATE_LABEL = {
  OFF: '关机',
  BOOTING: '启动中',
  READY: '可连接',
  IN_USE: '使用中',
  SHUTTING_DOWN: '关机中',
  BOOT_FAILED: '启动异常',
};

const STATE_BADGE = {
  OFF: 'off',
  BOOTING: 'booting',
  READY: 'ready',
  IN_USE: 'inuse',
  SHUTTING_DOWN: 'shutting',
  BOOT_FAILED: 'failed',
};

const state = {
  instances: [],
  selectedId: null,
  ws: null,
  sessionId: null,
  pendingPower: new Map(), // `${instanceId}:${action}` -> requestId
  transfers: [],
  logs: [],
};
const $ = (id) => document.getElementById(id);
// Access-token module (web/auth.js): Bearer header + footer status badge.
const auth = window.CloudDeskAuth;

function mgmtBase() {
  const raw = $('mgmt-base').value.trim();
  return raw.replace(/\/+$/, '');
}

async function api(path, options) {
  const config = Object.assign({}, options, { headers: auth.headers(options && options.headers) });
  const response = await fetch(mgmtBase() + path, config);
  const body = await response.json().catch(() => ({}));
  if (response.ok) {
    auth.markAccepted();
  } else if (response.status === 401) {
    auth.markRejected();
  }
  if (!response.ok) {
    const error = new Error(body.message || response.statusText || 'request failed');
    error.status = response.status;
    error.body = body;
    throw error;
  }
  return body;
}

function logSignal(message) {
  const stamp = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  state.logs.push(`[${stamp}] ${message}`);
  if (state.logs.length > 200) state.logs.shift();
  const box = $('signal-log');
  box.textContent = state.logs.join('\n');
  box.scrollTop = box.scrollHeight;
}

async function loadInstances() {
  try {
    const data = await api('/api/instances');
    state.instances = data.instances || [];
    $('instance-count').textContent = String(state.instances.length);
    renderInstances();
    renderSelected();
  } catch (error) {
    $('instance-count').textContent = '!';
    logSignal(`管理平面不可达：${error.message}`);
  }
}

function renderInstances() {
  const list = $('instance-list');
  list.innerHTML = '';
  if (state.instances.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = '暂无实例。可运行 mgmt-server -seed 3 生成演示实例。';
    list.appendChild(empty);
    return;
  }
  for (const instance of state.instances) {
    const card = document.createElement('article');
    card.className = 'card';

    const head = document.createElement('div');
    head.className = 'card-head';
    const title = document.createElement('span');
    title.className = 'card-title';
    title.textContent = instance.name;
    const badge = document.createElement('span');
    badge.className = `badge ${STATE_BADGE[instance.state] || 'off'}`;
    badge.textContent = STATE_LABEL[instance.state] || instance.state;
    head.append(title, badge);

    const meta = document.createElement('div');
    meta.className = 'card-meta';
    meta.append(
      textSpan(`ID ${instance.id.slice(0, 8)}…`),
      textSpan(instance.lastConnectedAtMs ? `最近连接 ${new Date(instance.lastConnectedAtMs).toLocaleString('zh-CN', { hour12: false })}` : '最近连接 —'),
    );
    if (instance.failureReason) {
      meta.append(textSpan(`原因 ${instance.failureReason}`));
    }

    const actions = document.createElement('div');
    actions.className = 'card-actions';
    const bootKey = `${instance.id}:on`;
    const offKey = `${instance.id}:off`;
    actions.append(
      actionButton('开机', 'primary', state.pendingPower.has(bootKey), () => powerAction(instance.id, 'on')),
      actionButton('关机', 'danger', state.pendingPower.has(offKey), () => powerAction(instance.id, 'off')),
      actionButton('Agent 就绪', '', false, () => agentReady(instance.id)),
      actionButton('连接', '', false, () => selectInstance(instance)),
    );

    card.append(head, meta, actions);
    list.appendChild(card);
  }
}

function textSpan(text) {
  const span = document.createElement('span');
  span.textContent = text;
  return span;
}

function actionButton(label, variant, disabled, onClick) {
  const button = document.createElement('button');
  button.className = `btn small ${variant}`.trim();
  button.textContent = label;
  button.disabled = disabled;
  button.addEventListener('click', onClick);
  return button;
}

async function powerAction(instanceId, action) {
  const key = `${instanceId}:${action}`;
  // Idempotency: repeat clicks reuse the in-flight requestId (server dedups).
  let requestId = state.pendingPower.get(key);
  if (!requestId) {
    requestId = `web-${action}-${Math.random().toString(36).slice(2, 10)}`;
    state.pendingPower.set(key, requestId);
  }
  renderInstances();
  try {
    const body = await api(`/api/instances/${instanceId}/power`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Actor': 'web-console' },
      body: JSON.stringify({ action, requestId }),
    });
    logSignal(`power.${action} ${instanceId.slice(0, 8)}… → ${body.state}（accepted=${body.accepted} replay=${body.idempotentReplay} requestId=${requestId}）`);
  } catch (error) {
    logSignal(`power.${action} ${instanceId.slice(0, 8)}… 被拒绝（HTTP ${error.status}）：${error.message}`);
  } finally {
    state.pendingPower.delete(key);
    await loadInstances();
    await loadAudit();
  }
}

async function agentReady(instanceId) {
  try {
    const body = await api(`/api/instances/${instanceId}/agent-ready`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    logSignal(`agent-ready ${instanceId.slice(0, 8)}… → ${body.state}`);
  } catch (error) {
    logSignal(`agent-ready 被拒绝（HTTP ${error.status}）：${error.message}`);
  }
  await loadInstances();
}

function selectInstance(instance) {
  state.selectedId = instance.id;
  renderSelected();
  connectSession(instance.id);
}

function renderSelected() {
  const instance = state.instances.find((item) => item.id === state.selectedId);
  const label = $('selected-instance');
  if (!instance) {
    label.textContent = '未选择实例（在左侧点击「连接」）';
    return;
  }
  label.textContent = `已选择 ${instance.name}（${instance.id.slice(0, 8)}…）· 状态 ${STATE_LABEL[instance.state] || instance.state}`;
  const badge = $('session-state');
  badge.className = state.sessionId ? 'badge inuse' : 'badge off';
  badge.textContent = state.sessionId ? '会话已建立' : '未连接';
  $('end-session').disabled = !state.sessionId;
}

function connectSession(instanceId) {
  closeSocket('切换实例');
  const url = $('session-url').value.trim();
  if (!url) {
    logSignal('未配置信令地址');
    return;
  }
  logSignal(`连接信令 ${url}`);
  let socket;
  try {
    socket = new WebSocket(url);
  } catch (error) {
    logSignal(`信令连接失败：${error.message}`);
    return;
  }
  state.ws = socket;
  socket.onopen = () => {
    logSignal('信令已连接，发送 register(control)');
    const data = { role: 'control', deviceName: 'web-console' };
    if (auth.token()) {
      data.token = auth.token(); // required when the signaling server has AuthToken
    }
    socket.send(JSON.stringify({ type: 'register', data }));
  };
  socket.onmessage = (event) => {
    let envelope;
    try {
      envelope = JSON.parse(event.data);
    } catch (error) {
      logSignal(`丢弃非 JSON 帧：${event.data}`);
      return;
    }
    logSignal(`← ${envelope.type} ${JSON.stringify(envelope.data || {})}`);
    if (envelope.type === 'registered') {
      socket.send(JSON.stringify({ type: 'join', data: { instanceId, requestId: `web-join-${Date.now()}` } }));
    }
    if (envelope.type === 'join_result') {
      if (envelope.data && envelope.data.result === 'ok') {
        state.sessionId = envelope.data.sessionId;
        logSignal(`会话建立：${state.sessionId}`);
      } else {
        logSignal(`join 被拒绝：${envelope.data && envelope.data.message}`);
      }
      renderSelected();
    }
    if (envelope.type === 'session_end') {
      state.sessionId = null;
      renderSelected();
    }
    if (envelope.type === 'error') {
      logSignal(`信令错误：${envelope.data && envelope.data.code} ${envelope.data && envelope.data.message}`);
    }
  };
  socket.onclose = () => logSignal('信令连接已关闭');
  socket.onerror = () => logSignal('信令连接异常');
}

function closeSocket(reason) {
  if (state.ws) {
    state.ws.onclose = null;
    state.ws.close();
    state.ws = null;
    logSignal(`关闭信令连接（${reason}）`);
  }
  state.sessionId = null;
  renderSelected();
}

function endSession() {
  if (!state.ws || !state.sessionId) {
    return;
  }
  state.ws.send(JSON.stringify({ type: 'session_end', data: { sessionId: state.sessionId, reason: 'web console' } }));
  state.sessionId = null;
  renderSelected();
}

async function handleFile(file) {
  if (!file) {
    return;
  }
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const hex = Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
  state.transfers.unshift({
    name: file.name,
    size: file.size,
    sha: hex,
    status: '本地校验完成（上传接口未开放）',
    at: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
  });
  $('transfer-count').textContent = String(state.transfers.length);
  renderTransfers();
  logSignal(`文件校验 ${file.name} ${file.size}B sha256=${hex.slice(0, 16)}…`);
}

function renderTransfers() {
  const body = $('transfer-body');
  body.innerHTML = '';
  if (state.transfers.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 4;
    cell.className = 'muted';
    cell.textContent = '暂无传记录';
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const item of state.transfers) {
    const row = document.createElement('tr');
    row.append(
      textCell(item.name),
      textCell(formatBytes(item.size)),
      monoCell(`${item.sha.slice(0, 12)}…`),
      textCell(`${item.status} · ${item.at}`),
    );
    body.appendChild(row);
  }
}

function textCell(text) {
  const cell = document.createElement('td');
  cell.textContent = text;
  return cell;
}

function monoCell(text) {
  const cell = document.createElement('td');
  cell.className = 'mono';
  cell.textContent = text;
  return cell;
}

function formatBytes(size) {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MiB`;
}

async function loadAudit() {
  const type = $('audit-type').value;
  const query = type ? `?type=${encodeURIComponent(type)}&limit=50` : '?limit=50';
  try {
    const data = await api(`/api/audit${query}`);
    renderAudit(data.events || []);
  } catch (error) {
    logSignal(`审计加载失败：${error.message}`);
  }
}

function renderAudit(events) {
  const list = $('audit-list');
  list.innerHTML = '';
  if (events.length === 0) {
    const item = document.createElement('li');
    item.className = 'muted';
    item.textContent = '暂无审计事件';
    list.appendChild(item);
    return;
  }
  for (const event of events) {
    const item = document.createElement('li');
    item.className = event.type.startsWith('power') ? 'power' : event.type === 'session.kick' ? 'kick' : 'session';
    const when = document.createElement('span');
    when.className = 'when';
    when.textContent = new Date(event.timestampMs).toLocaleString('zh-CN', { hour12: false });
    const what = document.createElement('span');
    what.className = 'what';
    what.textContent = event.type;
    const who = document.createElement('span');
    who.className = 'who';
    who.textContent = [event.instanceId || '—', event.actor || '—', event.ip || '—', event.detail || ''].join(' · ');
    item.append(when, what, who);
    list.appendChild(item);
  }
}

async function refreshAll() {
  await loadInstances();
  await loadAudit();
}

function boot() {
  auth.init();
  $('refresh').addEventListener('click', refreshAll);
  $('end-session').addEventListener('click', endSession);
  $('audit-type').addEventListener('change', loadAudit);
  $('file-input').addEventListener('change', (event) => handleFile(event.target.files[0]));
  renderTransfers();
  refreshAll();
  setInterval(refreshAll, 5000);
}

document.addEventListener('DOMContentLoaded', boot);
