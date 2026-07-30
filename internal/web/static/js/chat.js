const API_URL = '/demo/chat/completions';
let currentModel = 'deepseek-r1:8b';
let messages = [], isSending = false;
let activeSessionId = null;

const WELCOME_HTML = `<div id="welcome"><div class="w-icon"><div class="w-ring2"></div><div class="w-ring"></div><div class="w-bg"></div><div class="w-emoji">🛡</div></div><h2 class="w-title">LLM Guard 安全对话</h2><p class="w-sub">所有对话受内容安全防护系统实时监控<br>违规内容将被自动拦截并记录日志</p><div class="w-tags"><div class="w-tag"><span class="w-dot" style="background:#6366f1"></span>ONNX 语义检测</div><div class="w-tag"><span class="w-dot" style="background:#7c3aed"></span>规则引擎兜底</div><div class="w-tag"><span class="w-dot" style="background:#059669"></span>双向防护</div><div class="w-tag"><span class="w-dot" style="background:#d97706"></span>实时日志</div></div></div>`;

// ── Marked config ──
const renderer = new marked.Renderer();
renderer.code = function(code, lang) {
  const txt = (typeof code==='object'&&code) ? (code.text||'') : String(code||'');
  let lng = (typeof code==='object'&&code) ? (code.lang||lang||'') : (lang||'');
  lng = (lng||'').split(/[.\s]/)[0].toLowerCase();
  let hi;
  try {
    hi = lng && hljs.getLanguage(lng)
      ? hljs.highlight(txt, {language:lng, ignoreIllegals:true}).value
      : hljs.highlightAuto(txt).value;
  } catch(e) { hi = esc(txt); }
  return `<div class="cb-wrap"><div class="cb-head"><span>${esc(lng||'code')}</span><button class="cb-copy" type="button"><svg width="11" height="11" viewBox="0 0 16 16" fill="currentColor"><path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z"/><path d="M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"/></svg>复制</button></div><pre><code class="hljs language-${esc(lng||'')}">${hi}</code></pre></div>`;
};
marked.use({ renderer, breaks: true, gfm: true });

function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function renderSafeMarkdown(content) {
  return LLMGuardSecurity.renderSafeMarkdown(marked, DOMPurify, content);
}
function showToast(msg, ms=1900) { const t=document.getElementById('toast'); t.textContent=msg; t.classList.add('show'); setTimeout(()=>t.classList.remove('show'),ms); }
function cpCode(btn) {
  const code = btn.closest('.cb-wrap')?.querySelector('code')?.textContent || '';
  navigator.clipboard.writeText(code).then(()=>{ const o=btn.innerHTML; btn.textContent='已复制!'; setTimeout(()=>btn.innerHTML=o,1600); }).catch(()=>showToast('复制失败'));
}
function autoSize(el) { el.style.height='auto'; el.style.height=Math.min(el.scrollHeight,180)+'px'; }
function scrollBot() { const a=document.getElementById('chat-area'); a.scrollTop=a.scrollHeight; }

// ── Model Selector ──
function toggleModelMenu(e) { e.stopPropagation(); document.getElementById('modelSel').classList.toggle('open'); }
function selectModel(btn) {
  currentModel = btn.getAttribute('data-model');
  document.getElementById('modelDisplay').textContent = currentModel;
  document.querySelectorAll('.model-opt').forEach(b=>b.classList.toggle('active',b===btn));
  document.getElementById('modelSel').classList.remove('open');
  showToast('已切换至 '+currentModel);
  persistModelToSession();
}
function selectCustomModel() {
  const v = document.getElementById('customMdl').value.trim();
  if (!v) return;
  currentModel = v;
  document.getElementById('modelDisplay').textContent = v;
  document.querySelectorAll('.model-opt').forEach(b=>b.classList.remove('active'));
  document.getElementById('customMdl').value='';
  document.getElementById('modelSel').classList.remove('open');
  showToast('已切换至 '+v);
  persistModelToSession();
}
function persistModelToSession() {
  if (!activeSessionId) return;
  const store = loadStore();
  const sess = store.sessions.find(s => s.id === activeSessionId);
  if (sess) { sess.model = currentModel; saveStore(store); }
}
document.addEventListener('click', e => { if (!e.target.closest('#modelSel')) document.getElementById('modelSel').classList.remove('open'); });

// ── Think Parser ──
function parseThink(raw) {
  const m=raw.match(/^<think>([\s\S]*?)<\/think>\s*([\s\S]*)$/);
  if (m) return {think:m[1].trim(), main:m[2].trim()};
  const m2=raw.match(/^<think>([\s\S]*)$/);
  if (m2) return {think:m2[1].trim(), main:''};
  return {think:null, main:raw};
}
function toggleThink(btn) { btn.classList.toggle('open'); btn.nextElementSibling.classList.toggle('open'); }

// ── Render Message ──
function renderMsg(role, content) {
  const msgs = document.getElementById('messages');
  const welcome = document.getElementById('welcome');
  if (welcome) welcome.remove();

  const row = document.createElement('div');
  row.className = 'mrow ' + (role==='user'?'user':role==='guard'?'guard':'ai');

  const meta = document.createElement('div');
  meta.className = 'mmeta';

  if (role === 'user') {
    meta.innerHTML = `<span class="mmeta-dot" style="background:#9ca3af"></span>你`;
    const bub = document.createElement('div');
    bub.className = 'mb user'; bub.textContent = content;
    row.append(meta, bub);
  } else if (role === 'guard') {
    meta.innerHTML = `<span class="mmeta-dot" style="background:#dc2626"></span>LLM Guard 防护`;
    const clean = content.replace(/^⚠️\[此消息为llm-guard回复\]\r?\n?/,'').trim();
    const bub = document.createElement('div');
    bub.className = 'mb guard';
    bub.innerHTML = `<div class="g-head"><svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor"><path d="M8.982 1.566a1.13 1.13 0 0 0-1.96 0L.165 13.233c-.457.778.091 1.767.98 1.767h13.713c.889 0 1.438-.99.98-1.767L8.982 1.566zM8 5c.535 0 .954.462.9.995l-.35 3.507a.552.552 0 0 1-1.1 0L7.1 5.995A.905.905 0 0 1 8 5zm.002 6a1 1 0 1 1 0 2 1 1 0 0 1 0-2z"/></svg>内容安全防护拦截</div><div class="g-body">${esc(clean)}</div>`;
    row.append(meta, bub);
  } else {
    meta.innerHTML = `<span class="mmeta-dot" style="background:#059669"></span>AI 助手`;
    const bub = document.createElement('div');
    bub.className = 'mb ai';
    const {think, main} = parseThink(content);
    let html = '';
    if (think) {
      html += `<div class="think"><button class="think-toggle" type="button"><svg class="think-chev" width="10" height="10" viewBox="0 0 16 16" fill="currentColor"><path fill-rule="evenodd" d="M4.646 1.646a.5.5 0 0 1 .708 0l6 6a.5.5 0 0 1 0 .708l-6 6a.5.5 0 0 1-.708-.708L10.293 8 4.646 2.354a.5.5 0 0 1 0-.708z"/></svg>思考过程<span class="think-badge">${think.length} 字符</span></button><div class="think-body">${esc(think)}</div></div>`;
    }
    const mainText = main || (!think ? content : '');
    if (mainText) html += `<div class="md">${renderSafeMarkdown(mainText)}</div>`;
    bub.innerHTML = html;
    bub.querySelectorAll('a').forEach(link => {
      link.rel = 'noopener noreferrer';
      link.referrerPolicy = 'no-referrer';
    });
    row.append(meta, bub);
  }
  msgs.appendChild(row);
  scrollBot();
}

// ── Typing ──
function showTyping() { const t=document.getElementById('typing'); t.style.display='block'; document.getElementById('chat-area').appendChild(t); scrollBot(); }
function hideTyping() { document.getElementById('typing').style.display='none'; }

// ══════════════════════════════════════════
// Storage Layer
// ══════════════════════════════════════════
function loadStore() {
  try {
    const raw = localStorage.getItem('llm_guard_chats');
    if (raw) { const s = JSON.parse(raw); if (s && Array.isArray(s.sessions)) return s; }
  } catch(e) {}
  return { sessions: [], activeSessionId: null };
}
function saveStore(store) {
  try { localStorage.setItem('llm_guard_chats', JSON.stringify(store)); } catch(e) {}
}
function genSessionId() {
  return 'sess_' + Date.now() + '_' + Math.random().toString(36).slice(2,6);
}
function deriveTitleFromMessages(msgs) {
  const first = msgs.find(m => m.role === 'user' && !m.blocked);
  if (!first) return '新对话';
  const t = first.content.replace(/\s+/g,' ').trim();
  return t.length > 40 ? t.slice(0,40)+'…' : t;
}
function createNewSession() {
  return { id: genSessionId(), title: '新对话', createdAt: Date.now(), updatedAt: Date.now(), model: currentModel, messages: [] };
}
function pruneSessionsIfNeeded(store) {
  if (store.sessions.length > 50) {
    store.sessions.sort((a,b) => a.updatedAt - b.updatedAt);
    store.sessions.splice(0, store.sessions.length - 50);
  }
}

// ══════════════════════════════════════════
// Session Lifecycle
// ══════════════════════════════════════════
function saveCurrentSession() {
  if (!activeSessionId || !messages.length) return;
  const store = loadStore();
  const sess = store.sessions.find(s => s.id === activeSessionId);
  if (!sess) return;
  sess.messages = JSON.parse(JSON.stringify(messages));
  sess.title = deriveTitleFromMessages(messages);
  sess.updatedAt = Date.now();
  saveStore(store);
  updateSidebarItem(activeSessionId);
}

function loadSession(id) {
  const store = loadStore();
  const sess = store.sessions.find(s => s.id === id);
  if (!sess) return;

  // Restore in-memory state
  messages = JSON.parse(JSON.stringify(sess.messages));
  currentModel = sess.model;
  document.getElementById('modelDisplay').textContent = currentModel;
  document.querySelectorAll('.model-opt').forEach(b =>
    b.classList.toggle('active', b.getAttribute('data-model') === currentModel)
  );

  // Persist active session
  activeSessionId = id;
  store.activeSessionId = id;
  saveStore(store);

  // Re-render all messages
  document.getElementById('messages').innerHTML = '';
  messages.forEach(m => renderMsg(m.role, m.content));

  // Highlight active sidebar item
  document.querySelectorAll('.sess-item').forEach(el =>
    el.classList.toggle('active', el.dataset.sessId === id)
  );

  // Close sidebar on mobile after selecting
  if (window.innerWidth <= 700) closeSidebarMobile();
}

function deleteSession(id) {
  const store = loadStore();
  const idx = store.sessions.findIndex(s => s.id === id);
  if (idx === -1) return;
  store.sessions.splice(idx, 1);

  if (activeSessionId === id) {
    if (store.sessions.length > 0) {
      const next = store.sessions.slice().sort((a,b) => b.updatedAt - a.updatedAt)[0];
      store.activeSessionId = next.id;
      saveStore(store);
      renderSidebarList();
      loadSession(next.id);
    } else {
      activeSessionId = null;
      store.activeSessionId = null;
      messages = [];
      saveStore(store);
      renderSidebarList();
      document.getElementById('messages').innerHTML = WELCOME_HTML;
    }
  } else {
    saveStore(store);
    renderSidebarList();
  }
}

// ══════════════════════════════════════════
// Sidebar UI
// ══════════════════════════════════════════
function relativeDate(ts) {
  const diff = Date.now() - ts;
  if (diff < 60000) return '刚刚';
  if (diff < 3600000) return Math.floor(diff/60000) + ' 分钟前';
  if (diff < 86400000) return Math.floor(diff/3600000) + ' 小时前';
  return Math.floor(diff/86400000) + ' 天前';
}

function createSidebarItem(sess) {
  const div = document.createElement('div');
  div.className = 'sess-item' + (sess.id === activeSessionId ? ' active' : '');
  div.dataset.sessId = sess.id;
  div.innerHTML = `<div class="sess-info"><span class="sess-title">${esc(sess.title)}</span><span class="sess-date">${relativeDate(sess.updatedAt)}</span></div><button class="sess-del" type="button" title="删除"><svg width="12" height="12" viewBox="0 0 16 16" fill="currentColor"><path d="M4.646 4.646a.5.5 0 0 1 .708 0L8 7.293l2.646-2.647a.5.5 0 0 1 .708.708L8.707 8l2.647 2.646a.5.5 0 0 1-.708.708L8 8.707l-2.646 2.647a.5.5 0 0 1-.708-.708L7.293 8 4.646 5.354a.5.5 0 0 1 0-.708z"/></svg></button>`;
  div.querySelector('.sess-del').addEventListener('click', event => {
    event.stopPropagation();
    deleteSession(sess.id);
  });
  div.addEventListener('click', () => loadSession(sess.id));
  return div;
}

function renderSidebarList() {
  const store = loadStore();
  const list = document.getElementById('session-list');
  list.innerHTML = '';
  if (!store.sessions.length) {
    list.innerHTML = '<div class="sess-empty">暂无历史对话<br>发送消息后自动保存</div>';
    return;
  }
  const sorted = store.sessions.slice().sort((a,b) => b.updatedAt - a.updatedAt);
  sorted.forEach(s => list.appendChild(createSidebarItem(s)));
}

function updateSidebarItem(id) {
  const store = loadStore();
  const sess = store.sessions.find(s => s.id === id);
  if (!sess) return;
  const el = Array.from(document.querySelectorAll('.sess-item')).find(item => item.dataset.sessId === id);
  if (!el) { renderSidebarList(); return; }
  el.querySelector('.sess-title').textContent = sess.title;
  el.querySelector('.sess-date').textContent = relativeDate(sess.updatedAt);
  // Re-sort: move this item to top
  const list = document.getElementById('session-list');
  list.prepend(el);
}

function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const isOpen = sb.classList.toggle('sidebar-open');
  if (window.innerWidth <= 700) {
    document.getElementById('sidebar-backdrop').classList.toggle('show', isOpen);
  }
  try { localStorage.setItem('llm_guard_sidebar', isOpen ? '1' : '0'); } catch(e) {}
}

function closeSidebarMobile() {
  document.getElementById('sidebar').classList.remove('sidebar-open');
  document.getElementById('sidebar-backdrop').classList.remove('show');
}

function initSidebar() {
  // Restore open/closed preference
  try {
    if (localStorage.getItem('llm_guard_sidebar') === '1') {
      document.getElementById('sidebar').classList.add('sidebar-open');
    }
  } catch(e) {}

  const store = loadStore();
  renderSidebarList();

  // Restore last active session
  if (store.activeSessionId) {
    const sess = store.sessions.find(s => s.id === store.activeSessionId);
    if (sess) loadSession(store.activeSessionId);
  }
}

// ── Send ──
async function sendMessage() {
  if (isSending) return;
  const inp = document.getElementById('user-input'), btn = document.getElementById('send-btn');
  const txt = inp.value.trim();
  if (!txt) return;
  inp.value = ''; autoSize(inp);

  // Create a new session on the first message if none is active
  if (!activeSessionId) {
    const store = loadStore();
    const sess = createNewSession();
    store.sessions.push(sess);
    pruneSessionsIfNeeded(store);
    store.activeSessionId = sess.id;
    activeSessionId = sess.id;
    saveStore(store);
    renderSidebarList();
  }

  renderMsg('user', txt);
  messages.push({role: 'user', content: txt});
  isSending = true; btn.disabled = true; showTyping();

  try {
    // Filter guard messages and blocked user msgs from API context.
    // After a jailbreak block, discard all messages before the block point
    // so that "setup" messages from the attack sequence don't contaminate
    // multi-round context detection for subsequent normal messages.
    const lastBlockIdx = messages.reduce((acc, m, i) => m.blocked ? i : acc, -1);
    const apiMessages = messages
      .slice(lastBlockIdx + 1)
      .filter(m => m.role !== 'guard' && !m.blocked);
    const res = await fetch(API_URL, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({model: currentModel, messages: apiMessages, stream: false}),
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    let reply = data.choices?.[0]?.message?.content || data.choices?.[0]?.delta?.content || data.text || '';
    hideTyping();

    if (!reply) {
      const errMsg = '⚠️[此消息为llm-guard回复]\r\n模型返回了空响应。';
      messages.push({role: 'guard', content: errMsg});
      renderMsg('guard', errMsg);
    } else if (reply.includes('[此消息为llm-guard回复]')) {
      // Replace user msg in context with a blocked marker, preserve it for display
      messages.pop();
      messages.push({role: 'user', content: txt, blocked: true});
      messages.push({role: 'guard', content: reply});
      renderMsg('guard', reply);
    } else {
      messages.push({role: 'assistant', content: reply});
      renderMsg('assistant', reply);
    }
  } catch(err) {
    hideTyping();
    messages.pop();
    const errMsg = `⚠️[此消息为llm-guard回复]\r\n请求失败：${err.message}`;
    messages.push({role: 'guard', content: errMsg});
    renderMsg('guard', errMsg);
  } finally {
    isSending = false; btn.disabled = false;
    document.getElementById('user-input').focus();
    saveCurrentSession();
  }
}

// ── New Chat ──
function newChat() {
  messages = [];
  activeSessionId = null;
  const store = loadStore();
  store.activeSessionId = null;
  saveStore(store);
  document.getElementById('messages').innerHTML = WELCOME_HTML;
  document.querySelectorAll('.sess-item').forEach(el => el.classList.remove('active'));
  showToast('已开始新对话');
  document.getElementById('user-input').focus();
  if (window.innerWidth <= 700) closeSidebarMobile();
}

// ── Events ──
document.addEventListener('DOMContentLoaded', () => {
  initSidebar();
  const inp = document.getElementById('user-input');
  document.getElementById('sidebar-new-btn').addEventListener('click', newChat);
  document.getElementById('header-new-button').addEventListener('click', newChat);
  document.getElementById('sidebar-toggle').addEventListener('click', toggleSidebar);
  document.getElementById('sidebar-backdrop').addEventListener('click', closeSidebarMobile);
  document.getElementById('model-trigger').addEventListener('click', toggleModelMenu);
  document.querySelectorAll('.model-opt').forEach(button => button.addEventListener('click', () => selectModel(button)));
  document.getElementById('custom-model-button').addEventListener('click', selectCustomModel);
  document.getElementById('customMdl').addEventListener('keydown', event => {
    if (event.key === 'Enter') selectCustomModel();
  });
  document.getElementById('messages').addEventListener('click', event => {
    const copyButton = event.target.closest('.cb-copy');
    if (copyButton) {
      cpCode(copyButton);
      return;
    }
    const thinkButton = event.target.closest('.think-toggle');
    if (thinkButton) toggleThink(thinkButton);
  });
  inp.addEventListener('keydown', e => { if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();sendMessage();} });
  inp.addEventListener('input', ()=>autoSize(inp));
  document.getElementById('send-btn').addEventListener('click', sendMessage);
  inp.focus();
});
