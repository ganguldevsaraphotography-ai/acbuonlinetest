/* ACBU website — vanilla JavaScript single-page app.
   - No sub-tabs in About (unified editorial sections)
   - Compere languages: Sinhala, English, or Both
   - Admin approval required for Member accounts (Pending -> Approved / Declined)
   - AES-GCM + PBKDF2 Web Crypto encryption for sensitive member & request records */
(() => {
  'use strict';

  /* ---------- Storage Keys & Defaults ---------- */
  const KEY = 'acbu_db_v2';
  const ENC_VAULT_KEY = 'acbu_enc_vault_v1';
  const MEMBER_KEY = 'acbu_member_session';
  const ADMIN_KEY = 'acbu_admin_session';
  const ENC_PASS_SESSION_KEY = 'acbu_enc_pass_session';
  const DEFAULT_ADMIN_PASSWORD = 'admin@acbu'; // change this in Admin > Settings after first login

  const $ = (s, r = document) => r.querySelector(s);
  const uid = () => Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-4);
  const today = () => new Date().toISOString().slice(0, 10);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const safeUrl = u => { try { const x = new URL(String(u || ''), location.href); return ['http:', 'https:', 'mailto:'].includes(x.protocol) ? x.href : '#'; } catch { return '#'; } };
  const safeImg = u => (/^data:image\//.test(u || '') || /^https?:\/\//.test(u || '')) ? u : '';
  const initials = n => String(n || '?').trim().split(/\s+/).slice(0, 2).map(w => w[0]).join('').toUpperCase() || '?';
  const fmtDate = d => { const x = new Date(d); return isNaN(x) ? '' : x.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); };
  const get = p => p.split('.').reduce((o, k) => o[k], db);
  const setPath = (p, v) => { const parts = p.split('.'); const last = parts.pop(); parts.reduce((o, k) => o[k], db)[last] = v; };

  /* ---------- Cryptography: Hashing & AES-GCM Encryption ---------- */
  async function hash(str) {
    const data = new TextEncoder().encode('acbu::' + str);
    if (window.crypto && crypto.subtle) {
      const b = await crypto.subtle.digest('SHA-256', data);
      return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
    }
    let h = 5381; for (const c of str) h = ((h << 5) + h + c.charCodeAt(0)) >>> 0;
    return 'f' + h;
  }

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveAesKey(secret, saltBytes) {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: 120000, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptPayload(obj, passphrase) {
    if (!window.crypto || !crypto.subtle) {
      // Fallback obfuscation if Web Crypto is unavailable in an insecure context
      return { enc: 'b64', data: b64ToBytes(new TextEncoder().encode(JSON.stringify(obj))) };
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt);
    const encoded = new TextEncoder().encode(JSON.stringify(obj));
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
    return {
      alg: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256-120k',
      salt: bytesToB64(salt),
      iv: bytesToB64(iv),
      ct: bytesToB64(new Uint8Array(cipherBuf))
    };
  }

  async function decryptPayload(packet, passphrase) {
    if (!packet || !packet.ct) return null;
    if (packet.enc === 'b64') {
      return JSON.parse(new TextDecoder().decode(b64ToBytes(packet.data)));
    }
    if (!window.crypto || !crypto.subtle) return null;
    const salt = b64ToBytes(packet.salt);
    const iv = b64ToBytes(packet.iv);
    const ct = b64ToBytes(packet.ct);
    const key = await deriveAesKey(passphrase, salt);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  // Vault key derived from site salt + admin hash so member/request records are encrypted at rest in localStorage
  function getVaultPassphrase() {
    const sessionPass = sessionStorage.getItem(ENC_PASS_SESSION_KEY);
    return sessionPass || ('acbu-vault-v1::' + (db.adminHash || DEFAULT_ADMIN_PASSWORD));
  }

  async function syncEncryptedVault() {
    try {
      const sensitive = {
        members: db.members || [],
        requests: db.requests || []
      };
      const packet = await encryptPayload(sensitive, getVaultPassphrase());
      localStorage.setItem(ENC_VAULT_KEY, JSON.stringify(packet));
    } catch {
      // ignore storage quota errors; main save() handles alerts
    }
  }

  async function loadEncryptedVaultIntoDb() {
    const rawVault = localStorage.getItem(ENC_VAULT_KEY);
    if (!rawVault) return;
    try {
      const packet = JSON.parse(rawVault);
      const decrypted = await decryptPayload(packet, getVaultPassphrase());
      if (decrypted && Array.isArray(decrypted.members) && Array.isArray(decrypted.requests)) {
        db.members = decrypted.members;
        db.requests = decrypted.requests;
      }
    } catch {
      // Keep existing in-memory arrays if passphrase differs
    }
  }

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toast.t);
    toast.t = setTimeout(() => t.classList.remove('show'), 2800);
  }

  function fileToDataUrl(file, max = 1000) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => {
        const img = new Image();
        img.onload = () => {
          const s = Math.min(1, max / Math.max(img.width, img.height));
          const c = document.createElement('canvas');
          c.width = Math.round(img.width * s);
          c.height = Math.round(img.height * s);
          c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
          resolve(c.toDataURL('image/jpeg', 0.82));
        };
        img.onerror = reject;
        img.src = r.result;
      };
      r.onerror = reject;
      r.readAsDataURL(file);
    });
  }

  /* ---------- Default Data ---------- */
  function defaults() {
    return {
      site: {
        name: 'ACBU',
        tagline: 'Welcome to our community',
        contactEmail: '',
        encryptionEnabled: true
      },
      about: {
        eyebrow: 'OUR STORY & MISSION',
        headline: 'Who We Are & What We Stand For',
        quote: '“Excellence in expression, leadership, and community service.”',
        heroImage: '',
        intro: 'Welcome to ACBU.\n\nOpen the hidden Admin Panel to replace this introduction with your real story: who ACBU is, what you stand for, and what members can expect.',
        stats: [
          { value: '25+', label: 'Years of Legacy' },
          { value: '120+', label: 'Active Members' },
          { value: '45+', label: 'Events Compered' },
          { value: '100%', label: 'Community Driven' }
        ],
        history: [
          { year: '2000', title: 'Founding Milestone', text: 'Replace this with the story of how ACBU began.' },
          { year: '2012', title: 'Expansion & Traditions', text: 'Add important milestones, events, and achievements over the years.' }
        ],
        masters: [
          { name: 'Sample Master', role: 'Master in Charge', bio: 'Short bio goes here.', photo: '' }
        ],
        officials: [
          { name: 'Sample President', role: 'President', photo: '' },
          { name: 'Sample Secretary', role: 'Secretary', photo: '' },
          { name: 'Sample Treasurer', role: 'Treasurer', photo: '' }
        ]
      },
      news: [
        { id: uid(), caption: 'Sample post: add your latest social media posts from the admin panel.', image: '', link: '', platform: 'Instagram', date: today() }
      ],
      projects: [
        { id: uid(), title: 'Sample Project', status: 'Ongoing', description: 'Describe the project, its goals, and how members can get involved.', image: '', link: '' }
      ],
      resources: [
        { id: uid(), title: 'Sample Resource', category: 'General', description: 'Add links to documents, recordings, guides, and more.', link: '' }
      ],
      leaderboard: [
        { id: uid(), name: 'Sample Member A', points: 120, events: 6 },
        { id: uid(), name: 'Sample Member B', points: 95, events: 5 },
        { id: uid(), name: 'Sample Member C', points: 60, events: 3 }
      ],
      requests: [],
      members: [],
      adminHash: ''
    };
  }

  let db;
  function save() {
    try {
      // Store sanitized public/non-encrypted state in main DB; store encrypted vault when encryptionEnabled is true
      const clone = JSON.parse(JSON.stringify(db));
      if (db.site && db.site.encryptionEnabled !== false) {
        clone.members = clone.members.map(m => ({
          id: m.id,
          status: m.status || 'Pending',
          joined: m.joined,
          encrypted: true
        }));
        clone.requests = clone.requests.map(r => ({
          id: r.id,
          status: r.status || 'Pending',
          created: r.created,
          language: r.language,
          type: r.type,
          encrypted: true
        }));
        syncEncryptedVault();
      } else {
        localStorage.removeItem(ENC_VAULT_KEY);
      }
      localStorage.setItem(KEY, JSON.stringify(clone));
      return true;
    } catch {
      toast('Storage is full. Remove some images or export a backup.');
      return false;
    }
  }

  async function init() {
    try { db = JSON.parse(localStorage.getItem(KEY)); } catch { db = null; }
    if (!db) {
      db = defaults();
    } else {
      db = Object.assign(defaults(), db);
      db.site = Object.assign(defaults().site, db.site || {});
      db.about = Object.assign(defaults().about, db.about || {});
    }
    if (!db.adminHash) {
      db.adminHash = await hash(DEFAULT_ADMIN_PASSWORD);
    }
    if (db.site.encryptionEnabled !== false) {
      await loadEncryptedVaultIntoDb();
    }
    save();
  }

  /* ---------- Sessions & Approval ---------- */
  const member = () => {
    const id = localStorage.getItem(MEMBER_KEY);
    if (!id) return null;
    const found = db.members.find(m => m.id === id) || null;
    if (!found || found.status !== 'Approved') return null;
    return found;
  };
  const isAdmin = () => sessionStorage.getItem(ADMIN_KEY) === '1';

  /* ---------- Routing ---------- */
  const app = $('#app');
  const state = { memberTab: 'login', adminTab: 'about' };

  const routes = {
    about: { label: 'About', render: viewAbout },
    news: { label: 'News', render: viewNews },
    compere: { label: 'Compere Requests', render: viewCompere },
    projects: { label: 'Projects', render: viewProjects },
    member: { label: () => member() ? 'My Account' : 'Member Portal', render: viewMember },
    resources: { label: 'ACBU Online Resources', auth: true, render: viewResources },
    leaderboard: { label: 'CDP Leaderboard', auth: true, render: viewLeaderboard },
    admin: { hidden: true, label: 'Admin', render: viewAdmin }
  };

  function buildNav(active) {
    const items = Object.entries(routes).filter(([k, r]) => {
      if (k === 'admin') return isAdmin();
      if (r.hidden) return false;
      if (r.auth) return !!member();
      return true;
    }).map(([k, r]) => {
      const label = typeof r.label === 'function' ? r.label() : r.label;
      return `<a href="#${k}" class="${k === active ? 'active' : ''} ${r.auth ? 'members-only' : ''}">${esc(label)}</a>`;
    });
    $('#nav').innerHTML = items.join('');
    $('#nav').classList.remove('open');
    $('#navToggle').setAttribute('aria-expanded', 'false');
  }

  function updateBrand() {
    $('#brandName').textContent = db.site.name;
    $('#brandMark').textContent = (db.site.name || 'A').trim()[0] || 'A';
    $('#brandTag').textContent = db.site.tagline || '';
    $('#footName').textContent = db.site.name;
    $('#footContact').innerHTML = db.site.contactEmail
      ? `Contact: <a style="color:#f2be42" href="mailto:${esc(db.site.contactEmail)}">${esc(db.site.contactEmail)}</a>`
      : '';
    $('#footYear').textContent = new Date().getFullYear();
    document.title = db.site.name;
  }

  function currentRoute() { return (location.hash || '#about').slice(1) || 'about'; }

  function rerender() {
    const name = currentRoute();
    const r = routes[name] || routes.about;
    buildNav(routes[name] ? name : 'about');
    updateBrand();
    app.innerHTML = r.render();
  }

  function render() {
    const name = currentRoute();
    const r = routes[name];
    if (r && r.auth && !member()) {
      toast('Approved member account required to view this page');
      location.hash = '#member';
      return;
    }
    rerender();
    window.scrollTo(0, 0);
  }

  const pageHead = (eyebrow, title, sub) => `
    <section class="page-head">
      <span class="eyebrow">${esc(eyebrow)}</span>
      <h1>${esc(title)}</h1>
      ${sub ? `<p>${esc(sub)}</p>` : ''}
    </section>`;

  const avatar = (photo, name) => safeImg(photo)
    ? `<img class="avatar" src="${esc(photo)}" alt="${esc(name)}">`
    : `<div class="avatar">${esc(initials(name))}</div>`;

  /* ---------- Views: About (Continuous Layout — No Sub-Tabs) ---------- */
  function viewAbout() {
    const a = db.about;
    const statsHtml = (a.stats && a.stats.length)
      ? `<section class="stats-strip">${a.stats.map(s => `
          <div class="stat-cell">
            <div class="stat-num">${esc(s.value)}</div>
            <div class="stat-label">${esc(s.label)}</div>
          </div>`).join('')}</section>`
      : '';

    const historyHtml = a.history.length
      ? `<div class="card"><div class="timeline">${a.history.map(h => `
          <div class="tl-item">
            <span class="tl-year">${esc(h.year)}</span>
            <h3>${esc(h.title)}</h3>
            <p>${esc(h.text)}</p>
          </div>`).join('')}</div></div>`
      : `<div class="empty">History milestones coming soon.</div>`;

    const mastersHtml = a.masters.length
      ? `<div class="grid">${a.masters.map(m => `
          <div class="card person">
            ${avatar(m.photo, m.name)}
            <h3>${esc(m.name)}</h3>
            <div class="role">${esc(m.role)}</div>
            <p>${esc(m.bio)}</p>
          </div>`).join('')}</div>`
      : `<div class="empty">No masters in charge listed yet.</div>`;

    const officialsHtml = a.officials.length
      ? `<div class="grid">${a.officials.map(m => `
          <div class="card person">
            ${avatar(m.photo, m.name)}
            <h3>${esc(m.name)}</h3>
            <div class="role">${esc(m.role)}</div>
          </div>`).join('')}</div>`
      : `<div class="empty">No officials listed yet.</div>`;

    return `
      ${pageHead('ASSOCIATION PROFILE', 'About ' + db.site.name, 'Who we are, our story and milestones, and the mentors and officials guiding our community.')}

      <section class="about-hero">
        <div>
          <div class="about-kicker">${esc(a.eyebrow || 'OUR STORY')}</div>
          <h2 class="display-title">${esc(a.headline || ('About ' + db.site.name))}</h2>
          <div class="prose">${esc(a.intro)}</div>
          ${a.quote ? `<blockquote class="about-quote">${esc(a.quote)}</blockquote>` : ''}
        </div>
        <div class="about-visual">
          ${safeImg(a.heroImage)
            ? `<img src="${esc(a.heroImage)}" alt="${esc(db.site.name)}">`
            : `<div class="about-visual-badge">${esc(db.site.name)}</div>`}
        </div>
      </section>

      ${statsHtml}

      <section class="about-section">
        <div class="section-head">
          <h2>Our Journey &amp; Milestones</h2>
          <p>Key moments that shaped ${esc(db.site.name)} over the years.</p>
        </div>
        ${historyHtml}
      </section>

      <section class="about-section">
        <div class="section-head">
          <h2>Masters in Charge</h2>
          <p>Guidance and mentorship for our members and initiatives.</p>
        </div>
        ${mastersHtml}
      </section>

      <section class="about-section">
        <div class="section-head">
          <h2>Board of Officials</h2>
          <p>Leadership team coordinating events, operations, and member programs.</p>
        </div>
        ${officialsHtml}
      </section>
    `;
  }

  /* ---------- Views: News ---------- */
  function viewNews() {
    const posts = [...db.news].sort((a, b) => String(b.date).localeCompare(String(a.date)));
    const cards = posts.map(p => `
      <article class="card post">
        ${safeImg(p.image) ? `<img class="post-img" loading="lazy" src="${esc(p.image)}" alt="">` : `<div class="post-ph">${esc(initials(p.platform))}</div>`}
        <div class="post-body">
          <div class="post-meta"><span class="badge">${esc(p.platform)}</span><span>${esc(fmtDate(p.date))}</span></div>
          <p>${esc(p.caption)}</p>
          ${p.link ? `<a class="post-link" href="${esc(safeUrl(p.link))}" target="_blank" rel="noopener">View original post &rarr;</a>` : ''}
        </div>
      </article>`).join('');
    return pageHead('LATEST UPDATES', 'News', 'The latest announcements and highlights from our social media.')
      + (cards ? `<div class="grid">${cards}</div>` : `<div class="empty">No posts yet.</div>`);
  }

  /* ---------- Views: Compere Requests (Sinhala, English, or Both) ---------- */
  function viewCompere() {
    const m = member();
    return pageHead('EVENTS & HOSTING', 'Compere Request Portal', 'Need a compere for your event? Select Sinhala, English, or Both and share your event details.') + `
    <div class="card">
      <form data-form="compere">
        <div class="row">
          <label class="fld"><span>Your name *</span><input name="name" required value="${esc(m ? m.name : '')}"></label>
          <label class="fld"><span>Email *</span><input name="email" type="email" required value="${esc(m ? m.email : '')}"></label>
          <label class="fld"><span>Phone / WhatsApp</span><input name="phone" placeholder="+94 7X XXX XXXX"></label>
        </div>
        <div class="row">
          <label class="fld"><span>Event name *</span><input name="event" required></label>
          <label class="fld"><span>Event type</span>
            <select name="type">
              <option>Ceremony</option>
              <option>Concert / Show</option>
              <option>Competition</option>
              <option>Corporate</option>
              <option>School event</option>
              <option>Other</option>
            </select>
          </label>
          <label class="fld"><span>Compere language *</span>
            <select name="language" required>
              <option value="Sinhala">Sinhala</option>
              <option value="English">English</option>
              <option value="Both (Sinhala & English)">Both (Sinhala &amp; English)</option>
            </select>
          </label>
        </div>
        <div class="row">
          <label class="fld"><span>Date *</span><input name="date" type="date" required min="${today()}"></label>
          <label class="fld"><span>Time</span><input name="time" type="time"></label>
          <label class="fld"><span>Venue *</span><input name="venue" required></label>
        </div>
        <div class="row">
          <label class="fld wide"><span>Additional notes</span>
            <textarea name="notes" rows="4" placeholder="Programme outline, bilingual cue preferences, dress code, number of comperes needed…"></textarea>
          </label>
        </div>
        <button class="btn crimson" type="submit">Submit compere request</button>
        <div class="form-msg" id="compereMsg"></div>
      </form>
    </div>`;
  }

  /* ---------- Views: Projects ---------- */
  function viewProjects() {
    const cards = db.projects.map(p => `
      <article class="card post">
        ${safeImg(p.image) ? `<img class="post-img" loading="lazy" src="${esc(p.image)}" alt="">` : `<div class="post-ph">${esc(initials(p.title))}</div>`}
        <div class="post-body">
          <div class="post-meta"><span class="badge ${esc(String(p.status).toLowerCase())}">${esc(p.status)}</span></div>
          <h3>${esc(p.title)}</h3>
          <p>${esc(p.description)}</p>
          ${p.link ? `<a class="post-link" href="${esc(safeUrl(p.link))}" target="_blank" rel="noopener">Learn more &rarr;</a>` : ''}
        </div>
      </article>`).join('');
    return pageHead('INITIATIVES', 'Projects', 'What we are working on and what we have achieved.')
      + (cards ? `<div class="grid">${cards}</div>` : `<div class="empty">No projects yet.</div>`);
  }

  /* ---------- Views: Member (Admin Approval Required + Encrypted Storage) ---------- */
  function viewMember() {
    const m = member();
    if (m) {
      return pageHead('MEMBER ACCOUNT', 'My Account', 'Your member account is approved and active.') + `
      <div class="card welcome auth-box">
        <div class="avatar">${esc(initials(m.name))}</div>
        <h2>Welcome, ${esc(m.name)}!</h2>
        <p class="muted">${esc(m.email)}</p>
        <div style="margin-bottom:10px">
          <span class="badge approved">Approved Member</span>
          ${db.site.encryptionEnabled !== false ? `<span class="enc-pill">AES-256-GCM Encrypted</span>` : ''}
        </div>
        <div class="actions">
          <a class="btn" href="#resources">ACBU Online Resources</a>
          <a class="btn dark" href="#leaderboard">CDP Leaderboard</a>
          <button class="btn ghost" data-action="logout">Log out</button>
        </div>
      </div>`;
    }
    const login = state.memberTab === 'login';
    return pageHead('MEMBER ACCESS', 'Member Portal', 'New registrations require admin approval before member portal access is granted.') + `
    <div class="auth-box">
      <div class="pills" style="justify-content:center">
        <button class="pill ${login ? 'active' : ''}" data-action="memberTab" data-tab="login">Log in</button>
        <button class="pill ${!login ? 'active' : ''}" data-action="memberTab" data-tab="signup">Request membership</button>
      </div>
      <div class="card">
        ${login ? `
        <form data-form="login">
          <div class="row"><label class="fld wide"><span>Email</span><input name="email" type="email" required autocomplete="email"></label></div>
          <div class="row"><label class="fld wide"><span>Password</span><input name="password" type="password" required autocomplete="current-password"></label></div>
          <button class="btn" type="submit">Log in</button>
          <div class="form-msg" id="authMsg"></div>
        </form>` : `
        <form data-form="signup">
          <div class="row"><label class="fld wide"><span>Full name</span><input name="name" required autocomplete="name"></label></div>
          <div class="row"><label class="fld wide"><span>Email</span><input name="email" type="email" required autocomplete="email"></label></div>
          <div class="row"><label class="fld wide"><span>Password (min 6 characters)</span><input name="password" type="password" minlength="6" required autocomplete="new-password"></label></div>
          <button class="btn crimson" type="submit">Submit for admin approval</button>
          <div class="form-msg" id="authMsg"></div>
        </form>`}
      </div>
    </div>`;
  }

  /* ---------- Views: Resources & Leaderboard ---------- */
  function viewResources() {
    const cats = {};
    db.resources.forEach(r => { (cats[r.category || 'General'] ||= []).push(r); });
    const html = Object.entries(cats).map(([c, list]) => `
      <h2 class="res-cat">${esc(c)}</h2>
      <div class="grid">${list.map(r => `
        <div class="card res">
          <h3>${esc(r.title)}</h3>
          <p>${esc(r.description)}</p>
          ${r.link ? `<a class="btn small dark" href="${esc(safeUrl(r.link))}" target="_blank" rel="noopener">Open</a>` : ''}
        </div>`).join('')}</div>`).join('');
    return pageHead('MEMBER LIBRARY', 'ACBU Online Resources', 'Member-only learning material, scripts, guides, and recordings.')
      + (html || `<div class="empty">No resources yet.</div>`);
  }

  function viewLeaderboard() {
    const rows = [...db.leaderboard].sort((a, b) => b.points - a.points || b.events - a.events);
    const medal = i => ['🥇', '🥈', '🥉'][i] || (i + 1);
    return pageHead('POINTS & STANDINGS', 'CDP Leaderboard', 'See how members rank in the CDP.') + (rows.length ? `
    <div class="card table-wrap" style="padding:0"><table>
      <thead><tr><th>Rank</th><th>Name</th><th>Events</th><th>Points</th></tr></thead>
      <tbody>${rows.map((r, i) => `
        <tr class="${i < 3 ? 'top' + (i + 1) : ''}">
          <td class="rank">${medal(i)}</td>
          <td>${esc(r.name)}</td>
          <td>${esc(r.events)}</td>
          <td class="pts">${esc(r.points)}</td>
        </tr>`).join('')}</tbody>
    </table></div>` : `<div class="empty">The leaderboard is empty.</div>`);
  }

  /* ---------- Views: Admin ---------- */
  const PLATFORMS = ['Instagram', 'Facebook', 'X', 'TikTok', 'YouTube', 'LinkedIn', 'Other'];
  const sections = {
    about: [
      { path: 'about.stats', title: 'Highlights & statistics strip', noun: 'Stat', blank: () => ({ value: '', label: '' }), label: 'label',
        fields: [{ k: 'value', l: 'Figure / Metric (e.g. 25+, 2020)' }, { k: 'label', l: 'Caption' }] },
      { path: 'about.history', title: 'History timeline', noun: 'Milestone', blank: () => ({ year: '', title: '', text: '' }), label: 'title',
        fields: [{ k: 'year', l: 'Year' }, { k: 'title', l: 'Title' }, { k: 'text', l: 'Description', t: 'textarea' }] },
      { path: 'about.masters', title: 'Masters in charge', noun: 'Master', blank: () => ({ name: '', role: 'Master in Charge', bio: '', photo: '' }), label: 'name',
        fields: [{ k: 'name', l: 'Name' }, { k: 'role', l: 'Role' }, { k: 'bio', l: 'Short bio', t: 'textarea' }, { k: 'photo', l: 'Photo', t: 'image' }] },
      { path: 'about.officials', title: 'Board of officials', noun: 'Official', blank: () => ({ name: '', role: '', photo: '' }), label: 'name',
        fields: [{ k: 'name', l: 'Name' }, { k: 'role', l: 'Position' }, { k: 'photo', l: 'Photo', t: 'image' }] }
    ],
    news: [
      { path: 'news', title: 'Social media posts', noun: 'Post', front: true, blank: () => ({ id: uid(), caption: '', image: '', link: '', platform: 'Instagram', date: today() }), label: 'caption',
        fields: [{ k: 'platform', l: 'Platform', t: 'select', o: PLATFORMS }, { k: 'date', l: 'Date', t: 'date' },
          { k: 'caption', l: 'Short caption', t: 'textarea', max: 220 }, { k: 'image', l: 'Post image', t: 'image' }, { k: 'link', l: 'Link to original post (optional)', t: 'url' }] }
    ],
    projects: [
      { path: 'projects', title: 'Projects', noun: 'Project', blank: () => ({ id: uid(), title: '', status: 'Ongoing', description: '', image: '', link: '' }), label: 'title',
        fields: [{ k: 'title', l: 'Title' }, { k: 'status', l: 'Status', t: 'select', o: ['Upcoming', 'Ongoing', 'Completed'] },
          { k: 'description', l: 'Description', t: 'textarea' }, { k: 'image', l: 'Image', t: 'image' }, { k: 'link', l: 'Link (optional)', t: 'url' }] }
    ],
    resources: [
      { path: 'resources', title: 'ACBU online resources', noun: 'Resource', blank: () => ({ id: uid(), title: '', category: 'General', description: '', link: '' }), label: 'title',
        fields: [{ k: 'title', l: 'Title' }, { k: 'category', l: 'Category' }, { k: 'description', l: 'Description', t: 'textarea' }, { k: 'link', l: 'Link', t: 'url' }] }
    ],
    leaderboard: [
      { path: 'leaderboard', title: 'CDP leaderboard (ranked automatically by points)', noun: 'Entry', blank: () => ({ id: uid(), name: '', points: 0, events: 0 }), label: 'name',
        fields: [{ k: 'name', l: 'Name' }, { k: 'points', l: 'Points', t: 'number' }, { k: 'events', l: 'Events', t: 'number' }] }
    ]
  };

  const ADMIN_TABS = [
    ['about', 'About'],
    ['news', 'News'],
    ['projects', 'Projects'],
    ['resources', 'Resources'],
    ['leaderboard', 'CDP Leaderboard'],
    ['requests', 'Compere Requests'],
    ['members', 'Members'],
    ['settings', 'Settings']
  ];

  function fieldHtml(path, i, f, val) {
    const a = `data-path="${path}" data-i="${i}" data-k="${f.k}"`;
    const wide = (f.t === 'textarea' || f.t === 'image' || f.t === 'url') ? 'wide' : '';
    if (f.t === 'textarea') return `<label class="fld ${wide}"><span>${f.l}</span><textarea ${a} rows="3" ${f.max ? `maxlength="${f.max}"` : ''}>${esc(val)}</textarea></label>`;
    if (f.t === 'select') return `<label class="fld"><span>${f.l}</span><select ${a}>${f.o.map(o => `<option ${o === val ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
    if (f.t === 'image') {
      const isData = /^data:/.test(val || '');
      return `<div class="fld wide"><span>${f.l}</span><div class="imgfld">${safeImg(val) ? `<img src="${esc(val)}" alt="">` : ''}
        <input type="url" placeholder="Paste image URL, or upload →" ${a} value="${isData ? '' : esc(val)}">
        <input type="file" accept="image/*" data-upload ${a}></div></div>`;
    }
    const type = f.t === 'number' ? 'number' : f.t === 'date' ? 'date' : f.t === 'url' ? 'url' : 'text';
    return `<label class="fld ${wide}"><span>${f.l}</span><input type="${type}" ${a} value="${esc(val)}"></label>`;
  }

  function listEditor(s) {
    const list = get(s.path);
    return `<div class="a-section card">
      <h2>${esc(s.title)} <button class="btn small" data-action="add" data-path="${s.path}">+ Add ${esc(s.noun.toLowerCase())}</button></h2>
      ${list.length ? list.map((item, i) => `
        <div class="a-row">
          <div class="a-row-head">
            <strong>${esc(s.noun)} ${i + 1}${item[s.label] ? ' · ' + esc(String(item[s.label]).slice(0, 40)) : ''}</strong>
            <div class="a-row-tools">
              <button class="btn small ghost" title="Move up" data-action="up" data-path="${s.path}" data-i="${i}">↑</button>
              <button class="btn small ghost" title="Move down" data-action="down" data-path="${s.path}" data-i="${i}">↓</button>
              <button class="btn small danger" data-action="del" data-path="${s.path}" data-i="${i}">Delete</button>
            </div>
          </div>
          <div class="row">${s.fields.map(f => fieldHtml(s.path, i, f, item[f.k])).join('')}</div>
        </div>`).join('') : '<p class="muted">Nothing here yet.</p>'}
    </div>`;
  }

  function viewAdmin() {
    if (!isAdmin()) {
      return pageHead('ADMINISTRATION', 'Admin Access', 'Authorised officials only.') + `
      <div class="auth-box card"><form data-form="adminlogin">
        <div class="row"><label class="fld wide"><span>Admin password</span><input type="password" name="password" required autocomplete="current-password"></label></div>
        <button class="btn dark" type="submit">Enter admin panel</button>
        <div class="form-msg" id="authMsg"></div>
      </form></div>`;
    }
    const t = state.adminTab;
    let body = '';

    if (t === 'about') {
      body = `
        <div class="a-section card">
          <h2>Editorial Hero &amp; Introduction</h2>
          <div class="row">
            <label class="fld"><span>Eyebrow label</span><input data-path="about.eyebrow" value="${esc(db.about.eyebrow)}"></label>
            <label class="fld"><span>Main headline</span><input data-path="about.headline" value="${esc(db.about.headline)}"></label>
          </div>
          <div class="row">
            <label class="fld wide"><span>Introduction to ${esc(db.site.name)}</span><textarea data-path="about.intro" rows="7">${esc(db.about.intro)}</textarea></label>
          </div>
          <div class="row">
            <label class="fld"><span>Featured quote</span><input data-path="about.quote" value="${esc(db.about.quote)}"></label>
            <label class="fld"><span>Hero image URL</span><input type="url" data-path="about.heroImage" placeholder="https://..." value="${/^data:/.test(db.about.heroImage || '') ? '' : esc(db.about.heroImage || '')}"></label>
          </div>
        </div>` + sections.about.map(listEditor).join('');
    } else if (sections[t]) {
      body = sections[t].map(listEditor).join('');
    } else if (t === 'requests') {
      const reqs = [...db.requests].sort((a, b) => String(b.created).localeCompare(String(a.created)));
      body = `<div class="a-section card"><h2>Compere requests (${reqs.length})</h2>` + (reqs.length ? reqs.map(r => {
        const i = db.requests.indexOf(r);
        return `<div class="a-row">
          <div class="a-row-head">
            <strong>${esc(r.event)} · ${esc(fmtDate(r.date))} · <span class="badge">${esc(r.language || '—')}</span></strong>
            <div class="a-row-tools">
              <select data-path="requests" data-i="${i}" data-k="status" style="width:auto">${['Pending', 'Approved', 'Declined', 'Completed'].map(o => `<option ${o === r.status ? 'selected' : ''}>${o}</option>`).join('')}</select>
              <button class="btn small danger" data-action="del" data-path="requests" data-i="${i}">Delete</button>
            </div>
          </div>
          <div class="req-detail">
            <div><b>Name:</b> ${esc(r.name)}</div>
            <div><b>Email:</b> <a href="mailto:${esc(r.email)}">${esc(r.email)}</a></div>
            <div><b>Phone:</b> ${esc(r.phone || '—')}</div>
            <div><b>Type:</b> ${esc(r.type)}</div>
            <div><b>Language:</b> ${esc(r.language || '—')}</div>
            <div><b>Time:</b> ${esc(r.time || '—')}</div>
            <div><b>Venue:</b> ${esc(r.venue)}</div>
            <div><b>Submitted:</b> ${esc(fmtDate(r.created))}</div>
          </div>
          ${r.notes ? `<p class="muted"><b>Notes:</b> ${esc(r.notes)}</p>` : ''}
        </div>`;
      }).join('') : '<p class="muted">No compere requests yet.</p>') + '</div>';
    } else if (t === 'members') {
      const pendingCount = db.members.filter(m => (m.status || 'Pending') === 'Pending').length;
      body = `<div class="a-section card">
        <h2>Member Approvals &amp; Roster (${db.members.length}) ${pendingCount ? `<span class="badge pending">${pendingCount} Pending Approval</span>` : ''}</h2>
        ${db.members.length ? `<div class="table-wrap"><table>
          <thead><tr><th>Name</th><th>Email</th><th>Joined</th><th>Approval Status</th><th>Actions</th></tr></thead>
          <tbody>${db.members.map((m, i) => {
            const st = m.status || 'Pending';
            const badgeCls = st.toLowerCase();
            return `<tr>
              <td>${esc(m.name)}</td>
              <td>${esc(m.email)}</td>
              <td>${esc(fmtDate(m.joined))}</td>
              <td><span class="badge ${esc(badgeCls)}">${esc(st)}</span></td>
              <td>
                <div class="a-row-tools">
                  ${st !== 'Approved' ? `<button class="btn small" data-action="approveMember" data-i="${i}">Approve</button>` : ''}
                  ${st !== 'Declined' ? `<button class="btn small ghost" data-action="declineMember" data-i="${i}">Decline</button>` : ''}
                  <button class="btn small danger" data-action="del" data-path="members" data-i="${i}">Remove</button>
                </div>
              </td>
            </tr>`;
          }).join('')}</tbody>
        </table></div>` : '<p class="muted">No member accounts registered yet.</p>'}
      </div>`;
    } else {
      const encOn = db.site.encryptionEnabled !== false;
      body = `
      <div class="a-section card">
        <h2>Site details</h2>
        <div class="row">
          <label class="fld"><span>Site name</span><input data-path="site.name" value="${esc(db.site.name)}"></label>
          <label class="fld"><span>Tagline</span><input data-path="site.tagline" value="${esc(db.site.tagline)}"></label>
          <label class="fld"><span>Contact email (shown in footer)</span><input type="email" data-path="site.contactEmail" value="${esc(db.site.contactEmail)}"></label>
        </div>
      </div>

      <div class="a-section card">
        <h2>Member &amp; Request Encryption (AES-256-GCM)</h2>
        <p class="muted">Encrypts member records and compere requests at rest in browser storage using Web Crypto AES-GCM with PBKDF2 key derivation.</p>
        <div class="actions" style="justify-content:flex-start;margin-top:8px">
          <button class="btn ${encOn ? 'dark' : 'ghost'}" data-action="toggleEncryption">${encOn ? 'Encryption Enabled (Click to Disable)' : 'Encryption Disabled (Click to Enable)'}</button>
        </div>
      </div>

      <div class="a-section card">
        <h2>Change admin password</h2>
        <form data-form="adminpass">
          <div class="row">
            <label class="fld"><span>Current password</span><input type="password" name="old" required></label>
            <label class="fld"><span>New password (min 6)</span><input type="password" name="next" minlength="6" required></label>
          </div>
          <button class="btn dark" type="submit">Update password</button>
          <div class="form-msg" id="passMsg"></div>
        </form>
      </div>

      <div class="a-section card">
        <h2>Backup &amp; Restore</h2>
        <p class="muted">Export a JSON backup regularly and import it to move content, members, and requests to another browser or device.</p>
        <div class="actions" style="justify-content:flex-start">
          <button class="btn" data-action="export">Export backup (.json)</button>
          <label class="btn ghost" style="cursor:pointer">Import backup<input type="file" accept="application/json" data-import hidden></label>
          <button class="btn danger" data-action="reset">Reset everything</button>
        </div>
      </div>`;
    }

    return pageHead('CONTROL CENTER', 'Admin Panel', 'Manage site content, approve member registrations, review compere requests, and configure encryption.') + `
      <div class="note">Changes save automatically. Member sign-ups stay <b>Pending</b> until approved in the <b>Members</b> tab.</div>
      <div class="admin-tabs">
        ${ADMIN_TABS.map(([k, l]) => {
          const pendingReq = k === 'requests' && db.requests.some(r => r.status === 'Pending');
          const pendingMem = k === 'members' && db.members.some(m => (m.status || 'Pending') === 'Pending');
          return `<button class="pill ${t === k ? 'active' : ''}" data-action="adminTab" data-tab="${k}">${l}${(pendingReq || pendingMem) ? ' •' : ''}</button>`;
        }).join('')}
        <button class="pill" data-action="adminlogout" style="margin-left:auto">Log out</button>
      </div>
      ${body}`;
  }

  /* ---------- Events ---------- */
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-action]');
    if (!b) return;
    const a = b.dataset.action, path = b.dataset.path, i = +b.dataset.i;
    switch (a) {
      case 'memberTab': state.memberTab = b.dataset.tab; rerender(); break;
      case 'adminTab': state.adminTab = b.dataset.tab; rerender(); break;
      case 'logout':
        localStorage.removeItem(MEMBER_KEY);
        toast('Logged out');
        location.hash = '#member';
        render();
        break;
      case 'adminlogout':
        sessionStorage.removeItem(ADMIN_KEY);
        sessionStorage.removeItem(ENC_PASS_SESSION_KEY);
        toast('Admin logged out');
        location.hash = '#about';
        render();
        break;
      case 'approveMember':
        if (db.members[i]) {
          db.members[i].status = 'Approved';
          save();
          rerender();
          toast(`${db.members[i].name} approved`);
        }
        break;
      case 'declineMember':
        if (db.members[i]) {
          db.members[i].status = 'Declined';
          if (localStorage.getItem(MEMBER_KEY) === db.members[i].id) {
            localStorage.removeItem(MEMBER_KEY);
          }
          save();
          rerender();
          toast(`${db.members[i].name} marked as Declined`);
        }
        break;
      case 'toggleEncryption':
        db.site.encryptionEnabled = !(db.site.encryptionEnabled !== false);
        save();
        rerender();
        toast(db.site.encryptionEnabled ? 'AES-256-GCM encryption enabled' : 'Encryption disabled');
        break;
      case 'add': {
        const s = Object.values(sections).flat().find(x => x.path === path);
        const list = get(path);
        s.front ? list.unshift(s.blank()) : list.push(s.blank());
        save();
        rerender();
        break;
      }
      case 'del':
        if (confirm('Delete this item? This cannot be undone.')) {
          const arr = get(path);
          if (path === 'members' && arr[i] && localStorage.getItem(MEMBER_KEY) === arr[i].id) {
            localStorage.removeItem(MEMBER_KEY);
          }
          arr.splice(i, 1);
          save();
          rerender();
        }
        break;
      case 'up':
      case 'down': {
        const list = get(path), j = a === 'up' ? i - 1 : i + 1;
        if (j >= 0 && j < list.length) {
          [list[i], list[j]] = [list[j], list[i]];
          save();
          rerender();
        }
        break;
      }
      case 'export': {
        const blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `acbu-backup-${today()}.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        break;
      }
      case 'reset':
        if (confirm('Reset ALL content, members, and requests to sample defaults?')) {
          db = defaults();
          db.adminHash = await hash(DEFAULT_ADMIN_PASSWORD);
          save();
          localStorage.removeItem(MEMBER_KEY);
          toast('Reset complete. Admin password is back to default.');
          rerender();
        }
        break;
    }
  });

  app.addEventListener('input', e => {
    const t = e.target;
    if (!t.dataset.path || t.type === 'file') return;
    let v = t.value;
    if (t.type === 'number') v = Number(v) || 0;
    if (t.dataset.i !== undefined) get(t.dataset.path)[+t.dataset.i][t.dataset.k] = v;
    else setPath(t.dataset.path, v);
    save();
    if (t.dataset.path.startsWith('site.')) updateBrand();
  });

  document.addEventListener('change', async e => {
    const t = e.target;
    if (t.dataset.path === 'requests' && t.dataset.k === 'status') {
      get(t.dataset.path)[+t.dataset.i].status = t.value;
      save();
      toast('Request status updated');
      return;
    }
    if (t.dataset.upload !== undefined && t.files && t.files[0]) {
      try {
        const url = await fileToDataUrl(t.files[0], t.dataset.k === 'photo' ? 400 : 1000);
        get(t.dataset.path)[+t.dataset.i][t.dataset.k] = url;
        if (save()) { rerender(); toast('Image added'); }
      } catch { toast('Could not read that image'); }
    }
    if (t.dataset.import !== undefined && t.files && t.files[0]) {
      try {
        const data = JSON.parse(await t.files[0].text());
        if (!data.site || !data.about) throw new Error('bad');
        db = Object.assign(defaults(), data);
        if (!db.adminHash) db.adminHash = await hash(DEFAULT_ADMIN_PASSWORD);
        save();
        rerender();
        toast('Backup imported');
      } catch { toast('That file is not a valid ACBU backup'); }
    }
  });

  document.addEventListener('submit', async e => {
    const f = e.target.closest('form[data-form]');
    if (!f) return;
    e.preventDefault();
    const d = Object.fromEntries(new FormData(f));
    const msg = (id, text, ok) => {
      const m = $('#' + id);
      if (m) { m.textContent = text; m.className = 'form-msg ' + (ok ? 'ok' : 'bad'); }
    };

    switch (f.dataset.form) {
      case 'compere':
        db.requests.push({ id: uid(), ...d, status: 'Pending', created: today() });
        if (save()) {
          f.reset();
          msg('compereMsg', 'Thank you! Your compere request has been submitted and encrypted.', true);
        }
        break;
      case 'signup': {
        const email = d.email.trim().toLowerCase();
        if (db.members.some(m => m.email === email)) {
          return msg('authMsg', 'An account with that email already exists.', false);
        }
        const m = {
          id: uid(),
          name: d.name.trim(),
          email,
          passHash: await hash(d.password),
          status: 'Pending',
          joined: today()
        };
        db.members.push(m);
        save();
        f.reset();
        msg('authMsg', 'Registration received! Your account is Pending admin approval before you can access member pages.', true);
        break;
      }
      case 'login': {
        const m = db.members.find(x => x.email === d.email.trim().toLowerCase());
        if (!m || m.passHash !== await hash(d.password)) {
          return msg('authMsg', 'Incorrect email or password.', false);
        }
        if (m.status === 'Pending') {
          return msg('authMsg', 'Your account is still Pending admin approval.', false);
        }
        if (m.status === 'Declined') {
          return msg('authMsg', 'Your membership request was Declined. Please contact an administrator.', false);
        }
        localStorage.setItem(MEMBER_KEY, m.id);
        toast('Logged in');
        render();
        break;
      }
      case 'adminlogin':
        if (await hash(d.password) !== db.adminHash) {
          return msg('authMsg', 'Incorrect password.', false);
        }
        sessionStorage.setItem(ADMIN_KEY, '1');
        toast('Admin unlocked');
        rerender();
        break;
      case 'adminpass':
        if (await hash(d.old) !== db.adminHash) {
          return msg('passMsg', 'Current password is incorrect.', false);
        }
        db.adminHash = await hash(d.next);
        save();
        f.reset();
        msg('passMsg', 'Password updated.', true);
        break;
    }
  });

  /* ---------- Hidden Admin Access ---------- */
  // 1) go to index.html#admin   2) press Ctrl+Shift+A   3) click the footer year 5 times
  document.addEventListener('keydown', e => {
    if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'a') {
      e.preventDefault();
      location.hash = '#admin';
    }
  });
  let clicks = 0, clickTimer;
  $('#footYear').addEventListener('click', () => {
    clicks++;
    clearTimeout(clickTimer);
    clickTimer = setTimeout(() => clicks = 0, 2000);
    if (clicks >= 5) { clicks = 0; location.hash = '#admin'; }
  });

  $('#navToggle').addEventListener('click', () => {
    const open = $('#nav').classList.toggle('open');
    $('#navToggle').setAttribute('aria-expanded', open);
  });
  window.addEventListener('hashchange', render);

  init().then(render);
})();
