'use strict';

const $ = (id) => document.getElementById(id);
let csrf = '';

function say(msg, isError) {
  const s = $('status');
  s.textContent = msg;               // textContent, не innerHTML
  s.className = isError ? 'err' : '';
}

async function request(method, url, body) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
  const res = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  if (res.status !== 204) {
    try { data = await res.json(); } catch (e) { /* пустой ответ */ }
  }
  return { status: res.status, ok: res.ok, data };
}

async function loadCsrf() {
  const r = await request('GET', '/csrf');
  csrf = r.data.token;
}

function showApp(user) {
  $('login-box').hidden = true;
  $('app-box').hidden = false;
  $('who').textContent = user;
}

function showLogin() {
  $('login-box').hidden = false;
  $('app-box').hidden = true;
  $('list').replaceChildren();
}

// Заголовок и текст идут ТОЛЬКО через textContent:
// браузер покажет "<b>тест</b>" как буквы, а не как HTML.
function renderNotes(notes) {
  const list = $('list');
  list.replaceChildren();
  if (notes.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'Ничего нет';
    list.append(li);
    return;
  }
  for (const n of notes) {
    const li = document.createElement('li');
    const h = document.createElement('h3');
    h.textContent = n.title;
    const small = document.createElement('small');
    small.textContent = new Date(n.createdAt).toLocaleString();
    const p = document.createElement('p');
    p.textContent = n.content;
    const del = document.createElement('button');
    del.type = 'button';
    del.textContent = 'Удалить';
    del.addEventListener('click', () => removeNote(n.id));
    li.append(h, small, p, del);
    list.append(li);
  }
}

async function loadNotes() {
  const q = $('q').value;
  const r = await request('GET', '/api/notes?q=' + encodeURIComponent(q));
  if (r.status === 401) { showLogin(); return; }
  if (!r.ok) { say(r.data && r.data.error || 'Ошибка', true); return; }
  renderNotes(r.data);
}

async function removeNote(id) {
  const r = await request('DELETE', '/api/notes/' + id);
  if (r.status === 403) { await loadCsrf(); say('Сессия устарела, попробуй ещё раз', true); return; }
  if (r.status === 204) { say('Удалено'); loadNotes(); return; }
  say(r.data && r.data.error || 'Ошибка', true);
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await request('POST', '/login', {
    username: $('username').value,
    password: $('password').value,
  });
  $('password').value = '';
  if (!r.ok) { say(r.data && r.data.error || 'Ошибка входа', true); return; }
  csrf = r.data.csrfToken;           // после входа токен новый
  say('');
  showApp(r.data.user);
  loadNotes();
});

$('logout').addEventListener('click', async () => {
  await request('POST', '/logout');
  await loadCsrf();
  showLogin();
  say('Вы вышли');
});

$('note-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await request('POST', '/api/notes', {
    title: $('title').value,
    content: $('content').value,
  });
  if (r.status === 201) {
    $('title').value = '';
    $('content').value = '';
    say('Добавлено');
    loadNotes();
  } else {
    say(r.data && r.data.error || 'Ошибка', true);
  }
});

$('search-form').addEventListener('submit', (e) => { e.preventDefault(); loadNotes(); });
$('reset').addEventListener('click', () => { $('q').value = ''; loadNotes(); });

(async function init() {
  await loadCsrf();
  const r = await request('GET', '/api/notes');
  if (r.ok) {
    showApp('student');
    renderNotes(r.data);
  } else {
    showLogin();
  }
})();
