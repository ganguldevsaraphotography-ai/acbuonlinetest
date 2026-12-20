/* ACBU website: vanilla JavaScript single-page app.
   Content is shared through Firebase (see firebase-config.js); without it the site falls back to
   this browser (localStorage). Member details and compere requests are
   encrypted (AES-GCM + RSA-OAEP); only the admin password can unlock them. */
(() => {
  'use strict';

  /* ---------- Constants & helpers ---------- */
  const KEY = 'acbu_db_v2';
  const SESSION_KEY = 'acbu_member_session';
  const DEFAULT_ADMIN_PASSWORD = 'admin@acbu'; // change under Admin > Settings straight away
  const ITER = 150000;
  const TAGLINE = 'The Broadcasting Unit of Ananda College';
  const DEFAULT_VISION = 'To be the leading school-based media unit in Sri Lanka, inspiring young voices to inform, entertain and lead with integrity.';
  const DEFAULT_MISSION = 'To train Anandians in broadcasting, announcing and media production, and to serve the school and the wider community through quality, ethical and creative programming.';

  const $ = (s, r = document) => r.querySelector(s);
  const uid = () => Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-4);
  const today = () => new Date().toISOString().slice(0, 10);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const safeUrl = u => { try { const x = new URL(String(u || ''), location.href); return ['http:', 'https:', 'mailto:'].includes(x.protocol) ? x.href : '#'; } catch { return '#'; } };
  const safeImg = u => (/^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(u || '') || /^https?:\/\//.test(u || '')) ? u : '';
  const cssUrl = u => safeImg(u).replace(/["'()\\\s<>]/g, c => encodeURIComponent(c));
  const initials = n => String(n || '?').trim().split(/\s+/).slice(0, 2).map(w => w[0]).join('').toUpperCase() || '?';
  const fmtDate = d => { const x = new Date(d); return isNaN(x) ? '' : x.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); };
  const get = p => p.split('.').reduce((o, k) => o[k], db);
  const setPath = (p, v) => { const parts = p.split('.'); const last = parts.pop(); parts.reduce((o, k) => o[k], db)[last] = v; };

  function toast(msg) {
    const t = $('#toast'); t.textContent = msg; t.classList.add('show');
    clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 3000);
  }

  function fileToDataUrl(file, max = 1200, png = false) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => {
        const img = new Image();
        img.onload = () => {
          const s = Math.min(1, max / Math.max(img.width, img.height));
          const c = document.createElement('canvas');
          c.width = Math.round(img.width * s); c.height = Math.round(img.height * s);
          const ctx = c.getContext('2d');
          if (!png) { ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height); }
          ctx.drawImage(img, 0, 0, c.width, c.height);
          resolve(png ? c.toDataURL('image/png') : c.toDataURL('image/jpeg', 0.82));
        };
        img.onerror = reject; img.src = r.result;
      };
      r.onerror = reject; r.readAsDataURL(file);
    });
  }

  /* ---------- Cryptography ---------- */
  const enc = new TextEncoder(), dec = new TextDecoder();
  const HAS_CRYPTO = !!(window.crypto && crypto.subtle);
  const b64 = buf => { let s = ''; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode(...a.subarray(i, i + 8192)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
  const rand = n => crypto.getRandomValues(new Uint8Array(n));

  async function pwKey(pw, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function pwVerifier(pw, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
    return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, 256));
  }
  async function aesSeal(key, obj) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function aesOpen(key, box) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.ct));
    return JSON.parse(dec.decode(pt));
  }
  const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
  let pubKeyCache = null;
  async function pubKey() {
    if (!pubKeyCache) pubKeyCache = await crypto.subtle.importKey('jwk', db.crypto.pub, RSA, false, ['encrypt']);
    return pubKeyCache;
  }
  async function hybridSeal(obj) {
    const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const box = await aesSeal(k, obj);
    const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, await pubKey(), await crypto.subtle.exportKey('raw', k));
    return { ...box, k: b64(wrapped) };
  }
  async function hybridOpen(priv, rec) {
    const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, priv, unb64(rec.k));
    const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    return aesOpen(k, rec);
  }
  async function setupCrypto(adminPassword) {
    const kp = await crypto.subtle.generateKey({ ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
    const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    const salt = rand(16);
    db.crypto = {
      v: 1, pub: await crypto.subtle.exportKey('jwk', kp.publicKey),
      salt: b64(salt), wrapped: await aesSeal(await pwKey(adminPassword, salt), privJwk),
      emailSalt: b64(rand(16)), defaultPw: adminPassword === DEFAULT_ADMIN_PASSWORD
    };
    pubKeyCache = null;
  }
  async function unlockAdmin(password) {
    try {
      const jwk = await aesOpen(await pwKey(password, unb64(db.crypto.salt)), db.crypto.wrapped);
      adminPriv = await crypto.subtle.importKey('jwk', jwk, RSA, false, ['decrypt']);
      return true;
    } catch { return false; }
  }
  async function emailId(email) {
    return hex(await crypto.subtle.digest('SHA-256', enc.encode(db.crypto.emailSalt + '::' + String(email).trim().toLowerCase())));
  }

/* ---------- Firebase (shared online storage) ---------- */
  const FB_CFG = window.ACBU_FIREBASE || {};
  const FB_ON = !!(FB_CFG.apiKey && FB_CFG.projectId);
  const FB_VER = '10.12.2';
  let fb = null, remoteOk = false, lastStamp = 0;
  async function fbInit() {
    if (fb || !FB_ON) return fb;
    const base = `https://www.gstatic.com/firebasejs/${FB_VER}/`;
    const [appM, authM, fsM] = await Promise.all([import(base + 'firebase-app.js'), import(base + 'firebase-auth.js'), import(base + 'firebase-firestore.js')]);
    const app = appM.initializeApp(FB_CFG);
    fb = { a: authM, f: fsM, auth: authM.getAuth(app), db: fsM.getFirestore(app) };
    return fb;
  }
  const fdoc = (c, id) => fb.f.doc(fb.db, c, id);

  // small image cache so repeat visitors do not re-download photos
  const idb = (() => {
    let p;
    const open = () => p || (p = new Promise((res, rej) => { const r = indexedDB.open('acbu_cache', 1); r.onupgradeneeded = () => r.result.createObjectStore('img'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }));
    return {
      async get(k) { try { const d = await open(); return await new Promise(res => { const q = d.transaction('img').objectStore('img').get(k); q.onsuccess = () => res(q.result); q.onerror = () => res(undefined); }); } catch { return undefined; } },
      async set(k, v) { try { const d = await open(); d.transaction('img', 'readwrite').objectStore('img').put(v, k); } catch { /* cache only */ } }
    };
  })();

  async function walk(o, fn) {
    const keys = Array.isArray(o) ? o.map((_, i) => i) : Object.keys(o);
    for (const k of keys) {
      const v = o[k];
      if (typeof v === 'string') o[k] = await fn(v);
      else if (v && typeof v === 'object') await walk(v, fn);
    }
  }
  const imgHash = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s))).slice(0, 40);
  const IMG_REF = /^img:[0-9a-f]{40}$/;
  const publicCopy = () => { const { members, requests, crypto: _c, ...pub } = db; return JSON.parse(JSON.stringify(pub)); };

  // Photos are stored one per document and the page text points to them by hash (Firestore documents max out at 1 MB).
  async function pushPublic() {
    if (!FB_ON || !fb || !isAdmin()) return;
    if (!remoteOk) throw new Error('Site content did not load from the server. Refresh the page and try again.');
    const pub = publicCopy();
    await walk(pub, async s => {
      if (!/^data:image\//.test(s)) return s;
      if (s.length > 950000) throw new Error('One of the photos is too large. Please upload a smaller one.');
      const h = await imgHash(s);
      if ((await idb.get(h)) === undefined) { await fb.f.setDoc(fdoc('images', h), { d: s }); idb.set(h, s); }
      return 'img:' + h;
    });
    lastStamp = Date.now();
    await fb.f.setDoc(fdoc('site', 'content'), { json: JSON.stringify(pub), updated: lastStamp });
  }
  let pushT, pushBusy = false, pushAgain = false;
  function schedulePush() { if (FB_ON && isAdmin()) { clearTimeout(pushT); pushT = setTimeout(runPush, 1200); } }
  async function runPush() {
    if (pushBusy) { pushAgain = true; return; }
    pushBusy = true;
    try { await pushPublic(); toast('Saved online'); }
    catch (err) { console.error(err); toast('Could not save online: ' + (err.message || err.code)); }
    pushBusy = false;
    if (pushAgain) { pushAgain = false; schedulePush(); }
  }
  async function applyContent(json) {
    const pub = JSON.parse(json);
    const refs = new Set();
    await walk(pub, async s => { if (IMG_REF.test(s)) refs.add(s.slice(4)); return s; });
    const imgs = {};
    await Promise.all([...refs].map(async h => {
      let d = await idb.get(h);
      if (d === undefined) {
        try { const s = await fb.f.getDoc(fdoc('images', h)); d = s.exists() ? s.data().d : ''; if (d) idb.set(h, d); } catch { d = ''; }
      }
      imgs[h] = d || '';
    }));
    await walk(pub, async s => IMG_REF.test(s) ? imgs[s.slice(4)] : s);
    const keep = { members: db.members || [], requests: db.requests || [], crypto: db.crypto || null };
    db = Object.assign(defaults(), pub, keep);
    migrate();
  }
  async function publishCrypto() {
    const c = db.crypto;
    await fb.f.setDoc(fdoc('site', 'crypto'), { v: c.v, pub: c.pub, emailSalt: c.emailSalt });
    await fb.f.setDoc(fdoc('private', 'crypto'), { salt: c.salt, wrapped: c.wrapped });
  }
  async function loadAdminData() {
    const { getDocs, collection } = fb.f;
    const [ms, rs] = await Promise.all([getDocs(collection(fb.db, 'members')), getDocs(collection(fb.db, 'requests'))]);
    db.members = ms.docs.map(x => ({ ...x.data(), id: x.id }));
    db.requests = rs.docs.map(x => ({ ...x.data(), id: x.id }));
  }
  async function remote(op, col, id, data) {
    if (!FB_ON) return true;
    try { const r = fdoc(col, id); if (op === 'update') await fb.f.updateDoc(r, data); else await fb.f.deleteDoc(r); return true; }
    catch (err) { console.error(err); toast('Could not save online. Unlock the admin panel again and retry.'); return false; }
  }
  async function initRemote() {
    db = defaults(); db.members = []; db.requests = []; db.crypto = null;
    try {
      await Promise.race([(async () => {
        await fbInit();
        const [cs, ks] = await Promise.all([fb.f.getDoc(fdoc('site', 'content')), fb.f.getDoc(fdoc('site', 'crypto'))]);
        if (ks.exists()) db.crypto = Object.assign({ defaultPw: false }, ks.data());
        if (cs.exists()) { lastStamp = cs.data().updated || 0; await applyContent(cs.data().json); } else migrate();
        remoteOk = true;
      })(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 9000))]);
      startLive();
    } catch (err) { console.error(err); migrate(); toast('Could not reach the server. Showing the default content.'); }
    try {
      const s = JSON.parse(sessionStorage.getItem(SESSION_KEY));
      if (s && remoteOk) { const snap = await fb.f.getDoc(fdoc('members', s.id)); if (!snap.exists() || snap.data().status !== 'approved') sessionStorage.removeItem(SESSION_KEY); }
    } catch { sessionStorage.removeItem(SESSION_KEY); }
  }
  // visitors see new scores and posts within seconds, without refreshing
  function startLive() {
    fb.f.onSnapshot(fdoc('site', 'content'), async snap => {
      if (!snap.exists() || snap.metadata.hasPendingWrites || isAdmin()) return;
      const st = snap.data().updated || 0;
      if (st === lastStamp) return;
      lastStamp = st;
      try { await applyContent(snap.data().json); } catch (err) { return console.error(err); }
      const ae = document.activeElement;
      if (ae && app.contains(ae) && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return;
      rerender();
    }, err => console.error(err));
  }

  /* ---------- Data ---------- */
  function defaults() {
    return {
      site: { name: 'ACBU', tagline: 'The Broadcasting Unit of Ananda College', contactEmail: '', facebook: '', instagram: '' },
      hero: [
        { eyebrow: '', title: TAGLINE, text: '', image: '' },
        { eyebrow: '', title: TAGLINE, text: '', image: '' }
      ],
      about: {
        introTitle: 'Our story',
        vision: DEFAULT_VISION,
        mission: DEFAULT_MISSION,
        intro: 'This is sample text. Replace it from the admin panel with your introduction to ACBU: who you are, what you stand for and what members can expect.',
        quote: '“Replace this with the ACBU motto or a favourite line.”',
        photo1: '', photo2: '', photo3: '', photo4: '',
        historyText: 'Replace this with the story of how ACBU began and how it has grown over the years. Write it as ordinary paragraphs. No bullets or timeline needed.',
        stats: [
          { value: '00', label: 'Edit in admin' }, { value: '00', label: 'Edit in admin' }, { value: '00', label: 'Edit in admin' }, { value: '00', label: 'Edit in admin' }
        ],
        masters: [{ name: 'Sample Master', role: 'Master in Charge', bio: 'Short bio goes here.', photo: '' }],
        officials: [
          { name: 'Sample President', role: 'President', photo: '' },
          { name: 'Sample Secretary', role: 'Secretary', photo: '' },
          { name: 'Sample Treasurer', role: 'Treasurer', photo: '' }
        ]
      },
      banners: { news: '', projects: '', sports: '', resources: '', leaderboard: '', compere: '', member: '' },
      sports: {
        scores: [{ id: uid(), sport: 'Cricket', status: 'Upcoming', home: 'Ananda College', away: 'Opponent', homeLogo: '', awayLogo: '', homeScore: '', awayScore: '', winner: 'None', result: '', date: today(), time: '', venue: 'Venue', note: '', recap: '' }],
        posts: [{ id: uid(), sport: 'Rugby', title: 'Sample sports headline', caption: '', image: '', link: '', date: today() }]
      },
      news: [{ id: uid(), caption: 'Sample post. Add your latest social media posts from the admin panel.', image: '', link: '', platform: 'Instagram', date: today() }],
      projects: [{ id: uid(), title: 'Sample Project', status: 'Ongoing', description: 'Describe the project, its goals and how members can get involved.', image: '', link: '' }],
      resources: [{ id: uid(), title: 'Sample Resource', category: 'General', description: 'Add links to documents, recordings, guides and more.', link: '' }],
      leaderboard: [
        { id: uid(), name: 'Sample Member A', points: 120, events: 6 },
        { id: uid(), name: 'Sample Member B', points: 95, events: 5 },
        { id: uid(), name: 'Sample Member C', points: 60, events: 3 }
      ],
      requests: [],
      members: []
    };
  }

  let db, adminPriv = null;
  const adminCache = { members: [], requests: [] };

  function save() {
    if (FB_ON) { schedulePush(); return true; }
    try { localStorage.setItem(KEY, JSON.stringify(db)); return true; }
    catch { toast('Storage is full. Remove some images or export a backup.'); return false; }
  }
  function migrate() {
    if (db.site && /^welcome to our community$/i.test(db.site.tagline || '')) db.site.tagline = TAGLINE;
    if (!db.sports) db.sports = defaults().sports;
    delete db.sports.videos;
    (db.sports.scores || []).forEach(s => { if (/^Sample fixture\./.test(s.note || '')) s.note = ''; });
    (db.sports.posts || []).forEach(p => { if (/^Sample sports post\./.test(p.caption || '')) p.caption = ''; });
    db.banners = Object.assign(defaults().banners, db.banners || {});
    (db.hero || []).forEach(sl => {
      if (/^(welcome|latest)$/i.test(sl.eyebrow || '')) sl.eyebrow = '';
      if (['ACBU', 'Your latest highlight'].includes(sl.title)) sl.title = TAGLINE;
      if (/^(Sample banner text|Add as many banner slides)/.test(sl.text || '')) sl.text = '';
    });
    const a = db.about || (db.about = defaults().about);
    if (a.historyText === undefined) {
      const h = Array.isArray(a.history) ? a.history : [];
      const sample = !h.length || h.every(x => x.year === '0000');
      a.historyText = sample ? defaults().about.historyText : h.map(x => {
        const head = [x.year, x.title].filter(Boolean).join(' – ');
        return head && x.text ? head + ': ' + x.text : (head || x.text || '');
      }).filter(Boolean).join('\n\n');
    }
    delete a.history;
    if (a.photo1 === undefined) a.photo1 = a.introImage || '';
    if (a.photo2 === undefined) a.photo2 = '';
    if (a.photo3 === undefined) a.photo3 = '';
    if (a.photo4 === undefined) a.photo4 = '';
    delete a.introImage;
    if (a.vision === undefined) a.vision = DEFAULT_VISION;
    if (a.mission === undefined) a.mission = DEFAULT_MISSION;
  }
  async function init() {
    if (FB_ON) return initRemote();
    try { db = JSON.parse(localStorage.getItem(KEY)); } catch { db = null; }
    if (!db || !db.crypto) {
      db = Object.assign(defaults(), db && db.about ? db : {});
      if (HAS_CRYPTO) await setupCrypto(DEFAULT_ADMIN_PASSWORD);
    }
    if (db.site && /^welcome to our community$/i.test(db.site.tagline || '')) db.site.tagline = 'The Broadcasting Unit of Ananda College';
    if (!db.sports) db.sports = defaults().sports;
    migrate();
    save();
  }

  /* ---------- Sessions ---------- */
  function member() {
    try {
      const s = JSON.parse(sessionStorage.getItem(SESSION_KEY));
      const m = FB_ON ? (s && s.id ? { id: s.id } : null) : s && db.members.find(x => x.id === s.id && x.status === 'approved');
      return m ? { id: m.id, name: s.name } : null;
    } catch { return null; }
  }
  const isAdmin = () => !!adminPriv;

  async function loadAdminCache() {
    if (FB_ON && ['members', 'requests'].includes(state.adminTab)) { try { await loadAdminData(); } catch (err) { console.error(err); } }
    const open = async rec => { try { return await hybridOpen(adminPriv, rec); } catch { return null; } };
    adminCache.members = await Promise.all(db.members.map(async m => ({ m, p: await open(m.profile) })));
    adminCache.requests = await Promise.all(db.requests.map(async r => ({ r, p: await open(r.enc) })));
  }

  /* ---------- Routing ---------- */
  const app = $('#app');
  const state = { adminTab: 'hero', memberFocus: '' };
  let heroTimer = null;

  const routes = {
    about: { label: 'About', render: viewAbout },
    news: { label: 'News', render: viewNews },
    projects: { label: 'Projects', render: viewProjects },
    sports: { label: 'ACBU Sports', render: viewSports },
    resources: { label: 'ACBU Online Resources', auth: true, render: viewResources },
    leaderboard: { label: 'CDP Leaderboard', auth: true, render: viewLeaderboard },
    compere: { label: 'Request Comperes', render: viewCompere },
    member: { render: viewMember },
    admin: { render: viewAdmin }
  };

  const ICON_FB = '<svg viewBox="0 0 24 24"><path d="M14 8h3V4h-3a4 4 0 0 0-4 4v2H7v4h3v8h4v-8h3l1-4h-4V8z"/></svg>';
  const ICON_IG = '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r=".8"/></svg>';

  function buildNav(active) {
    const m = member();
    const items = Object.entries(routes).filter(([k, r]) => r.label && (!r.auth || m));
    $('#nav').classList.toggle('dense', items.length > 5);
    $('#nav').innerHTML = items.map(([k, r]) => `<a href="#${k}" class="${k === active ? 'active' : ''}">${esc(r.label)}</a>`).join('');
    const social = [['facebook', ICON_FB, 'Facebook'], ['instagram', ICON_IG, 'Instagram']]
      .filter(([k]) => db.site[k]).map(([k, svg, n]) => `<a class="social" href="${esc(safeUrl(db.site[k]))}" target="_blank" rel="noopener" aria-label="${n}">${svg}</a>`).join('');
    const acct = m
      ? `<a class="act-link ${active === 'member' ? 'active' : ''}" href="#member">${esc(m.name.split(' ')[0])}</a><a class="act-link" href="#member" data-action="logout">Log out</a>`
      : `<a class="act-link" href="#member" data-action="goLogin">Login</a><a class="btn sm" href="#member" data-action="goRegister">Register</a>`;
    $('#navActions').innerHTML = social + (isAdmin() ? `<a class="act-link ${active === 'admin' ? 'active' : ''}" href="#admin">Admin</a>` : '') + acct;
    $('#navWrap').classList.remove('open');
    $('#navToggle').setAttribute('aria-expanded', 'false');
    fitHeader();
  }
  function fitHeader() {
    const h = $('.site-header'), inner = $('.header-inner');
    h.classList.remove('collapsed');
    if (inner.scrollWidth > inner.clientWidth + 1) h.classList.add('collapsed');
  }

  function updateBrand() {
    $('#brandName').textContent = db.site.name;
    $('#brandTag').textContent = db.site.tagline || '';
    $('#footName').textContent = db.site.name;
    $('#footContact').innerHTML = db.site.contactEmail ? `Contact: <a href="mailto:${esc(db.site.contactEmail)}">${esc(db.site.contactEmail)}</a>` : '';
    $('#footYear').textContent = new Date().getFullYear();
    document.title = db.site.name;
  }

  const currentRoute = () => (location.hash || '#about').slice(1) || 'about';

  async function rerender() {
    const name = routes[currentRoute()] ? currentRoute() : 'about';
    clearInterval(heroTimer);
    if (name === 'admin' && isAdmin()) await loadAdminCache();
    buildNav(name);
    updateBrand();
    app.innerHTML = (HAS_CRYPTO ? '' : `<div class="wrap" style="padding-top:20px"><div class="note">Encryption is unavailable here. Open the site over https:// or http://localhost so sign-up and requests can work.</div></div>`) + routes[name].render();
    startHero();
    if (name === 'member' && state.memberFocus) { const el = document.getElementById(state.memberFocus); state.memberFocus = ''; if (el) setTimeout(() => window.scrollTo({ top: el.offsetTop - 100, behavior: 'smooth' }), 50); }
  }

  async function render() {
    const name = currentRoute();
    if (routes[name] && routes[name].auth && !member()) { toast('Please log in to view this page'); state.memberFocus = 'loginCard'; location.hash = '#member'; return; }
    await rerender();
    window.scrollTo(0, 0);
  }

  function startHero() {
    const slides = document.querySelectorAll('.hero-slide');
    if (slides.length < 2) return;
    heroTimer = setInterval(() => {
      const i = [...slides].findIndex(s => s.classList.contains('active'));
      setHero((i + 1) % slides.length);
    }, 6500);
  }
  function setHero(n) {
    document.querySelectorAll('.hero-slide').forEach((s, i) => s.classList.toggle('active', i === n));
    document.querySelectorAll('.hero-dot').forEach((d, i) => d.classList.toggle('active', i === n));
  }

  const secHead = (eyebrow, title, lead, h = 'h2') => `<div class="sec-head"><div class="eyebrow">${esc(eyebrow)}</div><${h}>${esc(title)}</${h}>${lead ? `<p class="lead">${esc(lead)}</p>` : ''}</div>`;
  const BANNER_KEYS = { news: 'News', projects: 'Projects', sports: 'ACBU Sports', resources: 'ACBU Online Resources', leaderboard: 'CDP Leaderboard', compere: 'Request Comperes', member: 'Member Login' };
  const pageTop = (eyebrow, title, lead, key, bt0) => key
    ? ((bt) => `<section class="page-banner ${bt ? '' : 'plain'}" ${safeImg(db.banners && db.banners[key]) ? `style="background-image:url('${esc(cssUrl(db.banners[key]))}')"` : ''}><div class="wrap">${bt ? `<h1 class="banner-title">${esc(bt.title)}</h1>${bt.sub ? `<p class="banner-sub">${esc(bt.sub)}</p>` : ''}` : ''}</div></section>${bt ? '' : `<div class="wrap page-intro">${secHead(eyebrow, title, lead, 'h2')}</div>`}`)(bt0 || { title: BANNER_KEYS[key] || title, sub: lead || (BANNER_KEYS[key] && BANNER_KEYS[key] !== title ? title : '') })
    : `<div class="wrap">${secHead(eyebrow, title, lead, 'h1')}</div>`;
  const photo = (src, name) => safeImg(src) ? `<img class="photo" src="${esc(src)}" alt="${esc(name)}" loading="lazy">` : `<div class="photo">${esc(initials(name))}</div>`;

  /* ---------- Views ---------- */
  function viewAbout() {
    const a = db.about;
    const slides = db.hero.length ? db.hero : [{ eyebrow: '', title: db.site.tagline || TAGLINE, text: '', image: '' }];
    const hero = `<section class="hero">
      ${slides.length > 1 ? `<div class="hero-dots-wrap wrap"><div class="hero-dots">${slides.map((s, i) => `<button class="hero-dot ${i === 0 ? 'active' : ''}" data-action="heroGo" data-i="${i}" aria-label="Slide ${i + 1}"></button>`).join('')}</div></div>` : ''}
      ${slides.map((s, i) => `<div class="hero-slide ${i === 0 ? 'active' : ''}" ${safeImg(s.image) ? `style="background-image:url('${esc(cssUrl(s.image))}')"` : ''}>
        <div class="wrap hero-text">${s.eyebrow ? `<div class="eyebrow gold">${esc(s.eyebrow)}</div>` : ''}<h1>${esc(s.title)}</h1>${s.text ? `<p>${esc(s.text)}</p>` : ''}
        <div class="hero-btns"><a class="btn" href="#news">News</a><a class="btn outline" href="#projects">Our projects</a><a class="btn outline" href="#sports">ACBU Sports</a><a class="btn outline" href="#compere">Request Comperes</a></div></div></div>`).join('')}
    </section>`;

    const intro = `<section class="sec"><div class="wrap split intro-split">
      <div class="collage">${[1, 2, 3, 4].map(n => `<div class="ph ph${n}" ${safeImg(a['photo' + n]) ? `style="background-image:url('${esc(cssUrl(a['photo' + n]))}')"` : ''}>${safeImg(a['photo' + n]) ? '' : 'Photo ' + n}</div>`).join('')}</div>
      <div><div class="eyebrow">What is ACBU</div><h2>${esc(a.introTitle)}</h2><div class="prose">${esc(a.intro)}</div>${a.quote ? `<blockquote>${esc(a.quote)}</blockquote>` : ''}</div>
    </div></section>`;

    const vm = (a.vision || a.mission) ? `<section class="sec vm-sec"><div class="wrap"><div class="vm-grid">${[['Our vision', a.vision], ['Our mission', a.mission]].filter(x => x[1]).map(x => `<div class="vm-card"><div class="vm-label">${x[0]}</div><p>${esc(x[1])}</p></div>`).join('')}</div></div></section>` : '';

    const history = `<section class="sec"><div class="wrap">${secHead('History', 'How we got here')}
      ${a.historyText ? `<div class="prose history-text">${esc(a.historyText)}</div>` : '<div class="empty">History coming soon.</div>'}</div></section>`;

    const masters = `<section class="sec" style="background:#fff"><div class="wrap">${secHead('Guidance', 'Masters in charge')}
      ${a.masters.length ? `<div class="grid people-row masters-row">${a.masters.map(m => `<div class="person">${photo(m.photo, m.name)}<h3>${esc(m.name)}</h3><div class="role">${esc(m.role)}</div><p>${esc(m.bio)}</p></div>`).join('')}</div>` : '<div class="empty">No masters listed yet.</div>'}</div></section>`;

    const officials = `<section class="sec"><div class="wrap">${secHead('Leadership', 'Board of officials')}
      ${a.officials.length ? `<div class="grid people-row officials-row">${a.officials.map(m => `<div class="person">${photo(m.photo, m.name)}<h3>${esc(m.name)}</h3><div class="role">${esc(m.role)}</div></div>`).join('')}</div>` : '<div class="empty">No officials listed yet.</div>'}</div></section>`;

    return hero + intro + vm + history + masters + officials;
  }

  function viewNews() {
    const posts = [...db.news].sort((a, b) => String(b.date).localeCompare(String(a.date)));
    if (!posts.length) return pageTop('News', 'Latest from our socials', '', 'news') + `<div class="wrap page" style="padding-top:0"><div class="empty">No posts yet.</div></div>`;
    const [first, ...rest] = posts;
    const link = p => p.link ? `<a class="post-link" href="${esc(safeUrl(p.link))}" target="_blank" rel="noopener">View original post &rarr;</a>` : '';
    return pageTop('News', 'Latest from our socials', 'Our newest posts from social media, in one place.', 'news') + `<div class="wrap page" style="padding-top:0">
      <div class="feature">${safeImg(first.image) ? `<img class="f-img" src="${esc(first.image)}" alt="">` : '<div class="f-img"></div>'}
        <div class="f-body"><span class="tag">Latest · ${esc(first.platform)}</span><p>${esc(first.caption)}</p><span class="muted">${esc(fmtDate(first.date))}</span>${link(first)}</div></div>
      ${rest.length ? `<div class="grid">${rest.map(p => `<article class="card post">
        ${safeImg(p.image) ? `<img class="post-img" loading="lazy" src="${esc(p.image)}" alt="">` : `<div class="post-ph">${esc(initials(p.platform))}</div>`}
        <div class="post-body"><div class="post-meta"><span>${esc(p.platform)}</span><span>${esc(fmtDate(p.date))}</span></div><p>${esc(p.caption)}</p>${link(p)}</div></article>`).join('')}</div>` : ''}
    </div>`;
  }

  function viewCompere() {
    const m = member();
    return pageTop('Request Comperes', 'Request a compere', 'Tell us about your event and the language you need. We will get back to you.', 'compere') + `
    <div class="wrap page" style="padding-top:0"><div class="card" style="padding:34px">
      <form data-form="compere">
        <div class="row">
          <label class="fld"><span>Your name *</span><input name="name" required value="${esc(m ? m.name : '')}"></label>
          <label class="fld"><span>Email *</span><input name="email" type="email" required></label>
          <label class="fld"><span>Phone / WhatsApp</span><input name="phone"></label>
        </div>
        <div class="row">
          <label class="fld"><span>Event name *</span><input name="event" required></label>
          <label class="fld"><span>Event type</span><select name="type"><option>Ceremony</option><option>Concert / Show</option><option>Competition</option><option>Corporate</option><option>School event</option><option>Other</option></select></label>
        </div>
        <div class="row"><div class="fld wide"><span>Language of compering *</span>
          <div class="seg">
            <label><input type="radio" name="language" value="Sinhala" required><span>සිංහල · Sinhala</span></label>
            <label><input type="radio" name="language" value="English"><span>English</span></label>
            <label><input type="radio" name="language" value="Sinhala & English"><span>Both · සිංහල &amp; English</span></label>
          </div></div></div>
        <div class="row">
          <label class="fld"><span>Date *</span><input name="date" type="date" required min="${today()}"></label>
          <label class="fld"><span>Time</span><input name="time" type="time"></label>
          <label class="fld"><span>Venue *</span><input name="venue" required></label>
        </div>
        <div class="row"><label class="fld wide"><span>Additional notes</span><textarea name="notes" rows="4" placeholder="Programme outline, dress code, number of comperes needed…"></textarea></label></div>
        <button class="btn maroon" type="submit">Submit request</button>
        <div class="form-msg" id="compereMsg"></div>
        <p class="secure-note">🔒 Your details are encrypted in your browser before they are stored. Only the ACBU admin can read them.</p>
      </form></div></div>`;
  }

  function viewProjects() {
    const cards = db.projects.map(p => `
      <article class="card post">
        ${safeImg(p.image) ? `<img class="post-img" loading="lazy" src="${esc(p.image)}" alt="">` : `<div class="post-ph">${esc(initials(p.title))}</div>`}
        <div class="post-body"><div class="post-meta"><span class="badge ${esc(String(p.status).toLowerCase())}">${esc(p.status)}</span></div>
          <h3>${esc(p.title)}</h3><p>${esc(p.description)}</p>
          ${p.link ? `<a class="post-link" href="${esc(safeUrl(p.link))}" target="_blank" rel="noopener">Learn more &rarr;</a>` : ''}</div>
      </article>`).join('');
    return pageTop('Projects', 'What we are working on', 'Our ongoing, upcoming and completed projects.', 'projects') + `<div class="wrap page" style="padding-top:0">${cards ? `<div class="grid">${cards}</div>` : '<div class="empty">No projects yet.</div>'}</div>`;
  }

  function viewMember() {
    const m = member();
    if (m) {
      return pageTop('Member portal', 'Welcome back', '', 'member') + `<div class="wrap page" style="padding-top:0"><div class="card welcome auth-box">
        <div class="mark">${esc(initials(m.name))}</div><h2>Hello, ${esc(m.name)}</h2>
        <p class="muted">You are logged in as an approved ACBU member.</p>
        <div class="actions"><a class="btn maroon" href="#resources">ACBU Online Resources</a><a class="btn dark" href="#leaderboard">CDP Leaderboard</a><a class="btn ghost" href="#member" data-action="logout">Log out</a></div></div></div>`;
    }
    return pageTop('Member portal', 'Log in or join ACBU', 'New accounts are reviewed and approved by an admin before they can log in.', 'member') + `
    <div class="wrap page" style="padding-top:0"><div class="grid two" style="align-items:start">
      <div class="card" id="loginCard"><h2>Member login</h2>
        <form data-form="login">
          <div class="row"><label class="fld wide"><span>Email</span><input name="email" type="email" required autocomplete="email"></label></div>
          <div class="row"><label class="fld wide"><span>Password</span><input name="password" type="password" required autocomplete="current-password"></label></div>
          <button class="btn maroon" type="submit">Log in</button><div class="form-msg" id="loginMsg"></div></form></div>
      <div class="card" id="signupCard"><h2>Join ACBU</h2>
        <form data-form="signup">
          <div class="row"><label class="fld wide"><span>Full name</span><input name="name" required autocomplete="name"></label></div>
          <div class="row"><label class="fld wide"><span>Email</span><input name="email" type="email" required autocomplete="email"></label></div>
          <div class="row"><label class="fld wide"><span>Password (min 8 characters)</span><input name="password" type="password" minlength="8" required autocomplete="new-password"></label></div>
          <button class="btn maroon" type="submit">Request membership</button><div class="form-msg" id="signupMsg"></div></form></div>
    </div><p class="secure-note" style="text-align:center">🔒 Passwords are salted and hashed (PBKDF2) and your details are encrypted before they are stored.</p></div>`;
  }

  /* ---------- Sports ---------- */
  const STATUS_LABEL = { 'Full time': 'Result', Live: 'Live', Upcoming: 'Upcoming' };
  const crest = (src, name) => safeImg(src) ? `<img class="team-logo" src="${esc(src)}" alt="" loading="lazy">` : `<span class="team-logo ph">${esc(initials(name))}</span>`;

  function scoreCard(m) {
    const st = String(m.status || 'Upcoming');
    const done = st === 'Full time', showScore = st !== 'Upcoming';
    const row = (side, name, lg, score) => `<div class="tm-row ${done && m.winner === side ? 'win' : ''}">${crest(lg, name)}<span class="tm-name">${esc(name)}</span>${showScore ? `<span class="tm-score">${esc(score || '–')}</span>` : ''}</div>`;
    const foot = [fmtDate(m.date), m.time, m.venue].filter(Boolean).map(esc).join(' · ');
    return `<article class="sc ${st === 'Live' ? 'is-live' : ''}">
      <div class="sc-top"><span class="sc-st ${esc(st.toLowerCase().replace(/\s+/g, ''))}">${st === 'Live' ? '<i class="live-dot"></i>' : ''}${esc(STATUS_LABEL[st] || st)}</span><span>${esc(m.sport)}</span></div>
      ${row('Home', m.home, m.homeLogo, m.homeScore)}${row('Away', m.away, m.awayLogo, m.awayScore)}
      ${m.result ? `<div class="sc-result">${esc(m.result)}</div>` : ''}
      ${foot ? `<div class="sc-foot">${foot}</div>` : ''}
      ${m.note ? `<p class="sc-note">${esc(m.note)}</p>` : ''}
      ${m.recap ? `<details class="sc-recap"><summary>Match recap</summary><div>${esc(m.recap)}</div></details>` : ''}
    </article>`;
  }

  function viewSports() {
    const sp = db.sports;
    const order = { Live: 0, Upcoming: 1, 'Full time': 2 };
    const scores = [...sp.scores].sort((a, b) => (order[a.status] ?? 3) - (order[b.status] ?? 3) || (a.status === 'Upcoming' ? String(a.date).localeCompare(String(b.date)) : String(b.date).localeCompare(String(a.date))));
    const posts = [...sp.posts].sort((a, b) => String(b.date).localeCompare(String(a.date)));
    const feat = posts.slice(0, 2), rest = posts.slice(2);
    const head = p => p.title || p.caption, sub = p => p.title ? p.caption : '';
    const wrapLink = (p, inner) => p.link ? `<a class="nf-link" href="${esc(safeUrl(p.link))}" target="_blank" rel="noopener">${inner}</a>` : inner;
    const picture = p => safeImg(p.image) ? `<img src="${esc(p.image)}" alt="" loading="lazy">` : esc(initials(p.sport));
    const featHtml = p => `<article class="nf">${wrapLink(p, `<div class="nf-img">${picture(p)}<span class="nf-tag">${esc(p.sport)}</span></div><h3 class="nf-title">${esc(head(p))}</h3>`)}${sub(p) ? `<p class="nf-sub">${esc(sub(p))}</p>` : ''}<div class="nf-meta">${esc(fmtDate(p.date))}</div></article>`;
    const listHtml = p => `<article class="nl">${wrapLink(p, `<div class="nl-img">${picture(p)}</div>`)}<div>${wrapLink(p, `<h4 class="nl-title">${esc(head(p))}</h4>`)}<div class="nf-meta">${esc(p.sport)} · ${esc(fmtDate(p.date))}</div></div></article>`;
    return pageTop('Sports', 'ACBU Sports', '', 'sports', { title: 'ACBU Sports', sub: 'Your one stop for all Ananda sports' }) + `<div class="wrap page" style="padding-top:0">
      <section class="latest"><span class="label-box">Latest updates</span>
        ${scores.length ? `<div class="score-strip">${scores.map(scoreCard).join('')}</div>` : ''}
        ${feat.length ? `<div class="feat-grid">${feat.map(featHtml).join('')}</div>` : ''}
        ${rest.length ? `<div class="news-list">${rest.map(listHtml).join('')}</div>` : ''}
        ${(!scores.length && !posts.length) ? '<div class="empty">Nothing here yet. Check back soon.</div>' : ''}
      </section></div>`;
  }

  function viewResources() {
    const cats = {};
    db.resources.forEach(r => { (cats[r.category || 'General'] ||= []).push(r); });
    const html = Object.entries(cats).map(([c, list]) => `<div class="res-group"><div class="eyebrow">${esc(c)}</div>
      <div class="grid">${list.map(r => `<div class="card res"><h3>${esc(r.title)}</h3><p>${esc(r.description)}</p>${r.link ? `<a class="btn small maroon" href="${esc(safeUrl(r.link))}" target="_blank" rel="noopener">Open</a>` : ''}</div>`).join('')}</div></div>`).join('');
    return pageTop('Members only', 'ACBU Online Resources', 'Learning material and tools for members.', 'resources') + `<div class="wrap page" style="padding-top:0">${html || '<div class="empty">No resources yet.</div>'}</div>`;
  }

  function viewLeaderboard() {
    const rows = [...db.leaderboard].sort((a, b) => b.points - a.points || b.events - a.events);
    return pageTop('Members only', 'CDP Leaderboard', 'See how members rank.', 'leaderboard') + `<div class="wrap page" style="padding-top:0">${rows.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Rank</th><th>Name</th><th>Events</th><th>Points</th></tr></thead>
      <tbody>${rows.map((r, i) => `<tr class="${i === 0 ? 'top1' : ''}"><td><span class="rank-chip ${i < 3 ? 'r' + (i + 1) : ''}">${i + 1}</span></td><td>${esc(r.name)}</td><td>${esc(r.events)}</td><td class="pts">${esc(r.points)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">The leaderboard is empty.</div>'}</div>`;
  }

  /* ---------- Admin ---------- */
  const PLATFORMS = ['Instagram', 'Facebook', 'X', 'TikTok', 'YouTube', 'LinkedIn', 'Other'];
  const sections = {
    hero: [{ path: 'hero', title: 'Home banner slides', noun: 'Slide', blank: () => ({ eyebrow: '', title: '', text: '', image: '' }), label: 'title',
      fields: [{ k: 'eyebrow', l: 'Small heading above title' }, { k: 'title', l: 'Title' }, { k: 'text', l: 'Text', t: 'textarea' }, { k: 'image', l: 'Background photo', t: 'image' }] }],
    about: [
      { path: 'about.masters', title: 'Masters in charge', noun: 'Master', blank: () => ({ name: '', role: 'Master in Charge', bio: '', photo: '' }), label: 'name',
        fields: [{ k: 'name', l: 'Name' }, { k: 'role', l: 'Role' }, { k: 'bio', l: 'Short bio', t: 'textarea' }, { k: 'photo', l: 'Photo', t: 'image' }] },
      { path: 'about.officials', title: 'Board of officials', noun: 'Official', blank: () => ({ name: '', role: '', photo: '' }), label: 'name',
        fields: [{ k: 'name', l: 'Name' }, { k: 'role', l: 'Position' }, { k: 'photo', l: 'Photo', t: 'image' }] }
    ],
    news: [{ path: 'news', title: 'Social media posts', noun: 'Post', front: true, blank: () => ({ id: uid(), caption: '', image: '', link: '', platform: 'Instagram', date: today() }), label: 'caption',
      fields: [{ k: 'platform', l: 'Platform', t: 'select', o: PLATFORMS }, { k: 'date', l: 'Date', t: 'date' }, { k: 'caption', l: 'Short caption', t: 'textarea', max: 220 }, { k: 'image', l: 'Post image', t: 'image' }, { k: 'link', l: 'Link to original post (optional)', t: 'url' }] }],
    sports: [
      { path: 'sports.scores', title: 'Games: live scores, logos and post-game recaps', noun: 'Game', front: true, blank: () => ({ id: uid(), sport: '', status: 'Upcoming', home: 'Ananda College', away: '', homeLogo: '', awayLogo: '', homeScore: '', awayScore: '', winner: 'None', result: '', date: today(), time: '', venue: '', note: '', recap: '' }), label: 'away',
        fields: [{ k: 'sport', l: 'Sport (e.g. Cricket, Rugby)' }, { k: 'status', l: 'Status', t: 'select', o: ['Upcoming', 'Live', 'Full time'] },
          { k: 'home', l: 'Home team / school' }, { k: 'away', l: 'Away team / school' },
          { k: 'homeLogo', l: 'Home school logo', t: 'image' }, { k: 'awayLogo', l: 'Away school logo', t: 'image' },
          { k: 'homeScore', l: 'Home score (e.g. 314/1 (47.2))' }, { k: 'awayScore', l: 'Away score' },
          { k: 'winner', l: 'Winner (bolds that team)', t: 'select', o: ['None', 'Home', 'Away'] },
          { k: 'result', l: 'Result line (e.g. ANANDA WON BY 9 WICKETS)' },
          { k: 'date', l: 'Date', t: 'date' }, { k: 'time', l: 'Time (e.g. 3:30 PM)' }, { k: 'venue', l: 'Venue' },
          { k: 'note', l: 'Live update (short)', t: 'textarea', max: 240 },
          { k: 'recap', l: 'Post-game recap / summary', t: 'textarea', rows: 6, max: 2000 }] },
      { path: 'sports.posts', title: 'Sports posts (shown in the Latest updates feed)', noun: 'Post', front: true, blank: () => ({ id: uid(), sport: '', title: '', caption: '', image: '', link: '', date: today() }), label: 'title',
        fields: [{ k: 'sport', l: 'Sport' }, { k: 'date', l: 'Date', t: 'date' }, { k: 'title', l: 'Headline', t: 'text' }, { k: 'caption', l: 'Short caption', t: 'textarea', max: 260 }, { k: 'image', l: 'Image', t: 'image' }, { k: 'link', l: 'Link (optional)', t: 'url' }] }
    ],
    projects: [{ path: 'projects', title: 'Projects', noun: 'Project', blank: () => ({ id: uid(), title: '', status: 'Ongoing', description: '', image: '', link: '' }), label: 'title',
      fields: [{ k: 'title', l: 'Title' }, { k: 'status', l: 'Status', t: 'select', o: ['Upcoming', 'Ongoing', 'Completed'] }, { k: 'description', l: 'Description', t: 'textarea' }, { k: 'image', l: 'Image', t: 'image' }, { k: 'link', l: 'Link (optional)', t: 'url' }] }],
    resources: [{ path: 'resources', title: 'ACBU online resources', noun: 'Resource', blank: () => ({ id: uid(), title: '', category: 'General', description: '', link: '' }), label: 'title',
      fields: [{ k: 'title', l: 'Title' }, { k: 'category', l: 'Category' }, { k: 'description', l: 'Description', t: 'textarea' }, { k: 'link', l: 'Link', t: 'url' }] }],
    leaderboard: [{ path: 'leaderboard', title: 'CDP leaderboard (ranked automatically by points)', noun: 'Entry', blank: () => ({ id: uid(), name: '', points: 0, events: 0 }), label: 'name',
      fields: [{ k: 'name', l: 'Name' }, { k: 'points', l: 'Points', t: 'number' }, { k: 'events', l: 'Events', t: 'number' }] }]
  };
  const ADMIN_TABS = [['hero', 'Home banner'], ['banners', 'Tab banners'], ['about', 'About'], ['news', 'News'], ['projects', 'Projects'], ['sports', 'ACBU Sports'], ['resources', 'Resources'], ['leaderboard', 'CDP Leaderboard'], ['requests', 'Compere Requests'], ['members', 'Members'], ['settings', 'Settings']];

  function fieldHtml(path, i, f, val) {
    const a = `data-path="${path}" ${i !== undefined ? `data-i="${i}" data-k="${f.k}"` : ''}`;
    const wide = (f.t === 'textarea' || f.t === 'image' || f.t === 'url') ? 'wide' : '';
    if (f.t === 'textarea') return `<label class="fld ${wide}"><span>${f.l}</span><textarea ${a} rows="${f.rows || 3}" ${f.max ? `maxlength="${f.max}"` : ''}>${esc(val)}</textarea></label>`;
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
      <h2>${esc(s.title)} <button class="btn small maroon" data-action="add" data-path="${s.path}">+ Add ${esc(s.noun.toLowerCase())}</button></h2>
      ${list.length ? list.map((item, i) => `<div class="a-row">
        <div class="a-row-head"><strong>${esc(s.noun)} ${i + 1}${item[s.label] ? ' · ' + esc(String(item[s.label]).slice(0, 40)) : ''}</strong>
          <div class="a-row-tools">
            <button class="btn small ghost" title="Move up" data-action="up" data-path="${s.path}" data-i="${i}">↑</button>
            <button class="btn small ghost" title="Move down" data-action="down" data-path="${s.path}" data-i="${i}">↓</button>
            <button class="btn small danger" data-action="del" data-path="${s.path}" data-i="${i}">Delete</button></div></div>
        <div class="row">${s.fields.map(f => fieldHtml(s.path, i, f, item[f.k])).join('')}</div></div>`).join('') : '<p class="muted">Nothing here yet.</p>'}
    </div>`;
  }

  function viewAdmin() {
    if (!isAdmin()) {
      return pageTop('Restricted', 'Admin access') + `<div class="wrap page" style="padding-top:0"><div class="auth-box card"><form data-form="adminlogin">
        <div class="row"><label class="fld wide"><span>Admin password</span><input type="password" name="password" required autocomplete="current-password"></label></div>
        <button class="btn dark" type="submit">Unlock admin panel</button><div class="form-msg" id="authMsg"></div></form></div></div>`;
    }
    const t = state.adminTab;
    const pendingM = db.members.filter(m => m.status === 'pending').length;
    const pendingR = db.requests.filter(r => r.status === 'Pending').length;
    let body = '';

    if (t === 'about') {
      body = `<div class="a-section card"><h2>Introduction</h2><div class="row">
        ${fieldHtml('about.introTitle', undefined, { l: 'Heading' }, db.about.introTitle)}
        ${fieldHtml('about.quote', undefined, { l: 'Highlighted quote / motto' }, db.about.quote)}
        ${fieldHtml('about.intro', undefined, { l: 'Introduction to ACBU', t: 'textarea', rows: 8 }, db.about.intro)}
        ${fieldHtml('about.vision', undefined, { l: 'Vision of ACBU', t: 'textarea', rows: 3 }, db.about.vision)}
        ${fieldHtml('about.mission', undefined, { l: 'Mission of ACBU', t: 'textarea', rows: 4 }, db.about.mission)}
        ${[1, 2, 3, 4].map(n => fieldHtml('about.photo' + n, undefined, { l: 'About photo ' + n, t: 'image' }, db.about['photo' + n])).join('')}
        ${fieldHtml('about.historyText', undefined, { l: 'History (plain text, use blank lines for paragraphs)', t: 'textarea', rows: 10 }, db.about.historyText)}</div></div>` + sections.about.map(listEditor).join('');
    } else if (sections[t]) {
      body = sections[t].map(listEditor).join('');
    } else if (t === 'banners') {
      body = `<div class="a-section card"><h2>Banner image for each tab</h2>
        <p class="muted">Use a wide photo (about 1600 × 500). Leave a tab empty to keep the maroon design. The About tab banner is edited under "Home banner".</p>
        <div class="row">${Object.entries(BANNER_KEYS).map(([k, l]) => fieldHtml('banners.' + k, undefined, { l: l + ' banner', t: 'image' }, db.banners[k])).join('')}</div></div>`;
    } else if (t === 'requests') {
      const rows = [...adminCache.requests].reverse();
      body = `<div class="a-section card"><h2>Compere requests (${rows.length})</h2>` + (rows.length ? rows.map(({ r, p }) => {
        if (!p) return `<div class="a-row"><strong>Unreadable request</strong> <button class="btn small danger" data-action="rDel" data-id="${r.id}">Delete</button></div>`;
        return `<div class="a-row"><div class="a-row-head"><strong>${esc(p.event)} · ${esc(fmtDate(p.date))}</strong>
          <div class="a-row-tools"><select data-rstatus="${r.id}" style="width:auto">${['Pending', 'Approved', 'Declined', 'Completed'].map(o => `<option ${o === r.status ? 'selected' : ''}>${o}</option>`).join('')}</select>
          <button class="btn small danger" data-action="rDel" data-id="${r.id}">Delete</button></div></div>
          <div class="req-detail"><div><b>Name:</b> ${esc(p.name)}</div><div><b>Email:</b> <a href="mailto:${esc(p.email)}">${esc(p.email)}</a></div><div><b>Phone:</b> ${esc(p.phone || '—')}</div>
          <div><b>Language:</b> ${esc(p.language)}</div><div><b>Type:</b> ${esc(p.type)}</div><div><b>Time:</b> ${esc(p.time || '—')}</div>
          <div><b>Venue:</b> ${esc(p.venue)}</div><div><b>Submitted:</b> ${esc(fmtDate(r.created))}</div></div>
          ${p.notes ? `<p class="muted"><b>Notes:</b> ${esc(p.notes)}</p>` : ''}</div>`;
      }).join('') : '<p class="muted">No requests yet.</p>') + '</div>';
    } else if (t === 'members') {
      const rows = [...adminCache.members].sort((a, b) => (a.m.status === 'pending' ? 0 : 1) - (b.m.status === 'pending' ? 0 : 1));
      body = `<div class="a-section card"><h2>Members (${rows.length})</h2><p class="muted">New sign-ups cannot log in until you approve them.</p>` + (rows.length ? `<div class="table-wrap"><table>
        <thead><tr><th>Name</th><th>Email</th><th>Requested</th><th>Status</th><th></th></tr></thead><tbody>${rows.map(({ m, p }) => `<tr>
          <td>${esc(p ? p.name : '(unreadable)')}</td><td>${esc(p ? p.email : '')}</td><td>${esc(fmtDate(m.joined))}</td>
          <td><span class="badge ${esc(m.status)}">${esc(m.status)}</span></td>
          <td><div class="a-row-tools">${m.status !== 'approved' ? `<button class="btn small good" data-action="mApprove" data-id="${m.id}">Approve</button>` : ''}
            ${m.status === 'pending' ? `<button class="btn small ghost" data-action="mReject" data-id="${m.id}">Reject</button>` : ''}
            ${m.status === 'approved' ? `<button class="btn small ghost" data-action="mReject" data-id="${m.id}">Revoke</button>` : ''}
            <button class="btn small danger" data-action="mDel" data-id="${m.id}">Remove</button></div></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No members yet.</p>') + '</div>';
    } else {
      body = `<div class="a-section card"><h2>Site details</h2><div class="row">
        ${fieldHtml('site.name', undefined, { l: 'Site name' }, db.site.name)}${fieldHtml('site.tagline', undefined, { l: 'Tagline' }, db.site.tagline)}
        ${fieldHtml('site.contactEmail', undefined, { l: 'Contact email (footer)' }, db.site.contactEmail)}
        ${fieldHtml('site.facebook', undefined, { l: 'Facebook page URL', t: 'url' }, db.site.facebook)}${fieldHtml('site.instagram', undefined, { l: 'Instagram URL', t: 'url' }, db.site.instagram)}</div></div>
      <div class="a-section card"><h2>Change admin password</h2>
        <p class="muted">This password protects the key that unlocks member details and compere requests. If you forget it, that encrypted data cannot be recovered.</p>
        <form data-form="adminpass"><div class="row">
          <label class="fld"><span>Current password</span><input type="password" name="old" required></label>
          <label class="fld"><span>New password (min 8)</span><input type="password" name="next" minlength="8" required></label></div>
          <button class="btn dark" type="submit">Update password</button><div class="form-msg" id="passMsg"></div></form></div>
      <div class="a-section card"><h2>Backup</h2>
        <p class="muted">${FB_ON ? 'Site content is stored online and shown to every visitor. Export a copy now and then. Backups keep member data encrypted.' : 'Everything lives in this browser. Export regularly. Backups keep member data encrypted.'}</p>
        <div class="actions" style="justify-content:flex-start">
          <button class="btn maroon" data-action="export">Export backup (.json)</button>
          <label class="btn ghost" style="cursor:pointer">Import backup<input type="file" accept="application/json" data-import hidden></label>
          <button class="btn danger" data-action="reset">Reset everything</button></div></div>`;
    }

    return pageTop('Restricted', 'Admin panel', 'Edit everything shown on the site. Changes save automatically.') + `<div class="wrap page" style="padding-top:0">
      ${db.crypto && db.crypto.defaultPw ? `<div class="note"><b>Change the default admin password now</b> (Settings tab). Anyone who knows the default could unlock the encrypted data.</div>` : ''}
      <div class="admin-tabs">${ADMIN_TABS.map(([k, l]) => `<button class="pill ${t === k ? 'active' : ''}" data-action="adminTab" data-tab="${k}">${l}${(k === 'members' && pendingM) ? ` (${pendingM})` : ''}${(k === 'requests' && pendingR) ? ` (${pendingR})` : ''}</button>`).join('')}
        <button class="pill" data-action="adminlogout" style="margin-left:auto">Lock &amp; log out</button></div>${body}</div>`;
  }

  /* ---------- Events ---------- */
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-action]');
    if (!b) return;
    const a = b.dataset.action, path = b.dataset.path, i = +b.dataset.i, id = b.dataset.id;
    const stay = () => { if (currentRoute() === 'member') { e.preventDefault(); rerender(); } };
    switch (a) {
      case 'goLogin': state.memberFocus = 'loginCard'; stay(); break;
      case 'goRegister': state.memberFocus = 'signupCard'; stay(); break;
      case 'adminTab': state.adminTab = b.dataset.tab; rerender(); break;
      case 'heroGo': clearInterval(heroTimer); setHero(i); break;
      case 'logout': sessionStorage.removeItem(SESSION_KEY); toast('Logged out'); if (currentRoute() === 'member') { e.preventDefault(); } else { location.hash = '#member'; } rerender(); break;
      case 'adminlogout': adminPriv = null; if (FB_ON && fb) fb.a.signOut(fb.auth).catch(() => {}); db.members = FB_ON ? [] : db.members; db.requests = FB_ON ? [] : db.requests; adminCache.members = []; adminCache.requests = []; toast('Admin locked'); location.hash = '#about'; rerender(); break;
      case 'add': {
        const s = Object.values(sections).flat().find(x => x.path === path);
        const list = get(path); s.front ? list.unshift(s.blank()) : list.push(s.blank());
        save(); rerender(); break;
      }
      case 'del': if (confirm('Delete this item? This cannot be undone.')) { get(path).splice(i, 1); save(); rerender(); } break;
      case 'up': case 'down': {
        const list = get(path), j = a === 'up' ? i - 1 : i + 1;
        if (j >= 0 && j < list.length) { [list[i], list[j]] = [list[j], list[i]]; save(); rerender(); }
        break;
      }
      case 'mApprove': case 'mReject': {
        const m = db.members.find(x => x.id === id);
        if (m) { m.status = a === 'mApprove' ? 'approved' : 'rejected'; if (!(await remote('update', 'members', id, { status: m.status }))) return; if (!FB_ON) save(); toast(a === 'mApprove' ? 'Member approved' : 'Member access removed'); rerender(); }
        break;
      }
      case 'mDel': if (confirm('Remove this member permanently?')) { if (!(await remote('delete', 'members', id))) return; db.members = db.members.filter(x => x.id !== id); if (!FB_ON) save(); rerender(); } break;
      case 'rDel': if (confirm('Delete this request permanently?')) { if (!(await remote('delete', 'requests', id))) return; db.requests = db.requests.filter(x => x.id !== id); if (!FB_ON) save(); rerender(); } break;
      case 'export': {
        const blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
        const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = `acbu-backup-${today()}.json`; link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        break;
      }
      case 'reset':
        if (FB_ON) {
          if (confirm('Reset all site content to the sample data? Members, requests and the admin password are kept.')) {
            db = Object.assign(defaults(), { members: db.members, requests: db.requests, crypto: db.crypto }); save(); toast('Content reset'); rerender();
          }
          break;
        }
        if (confirm('Reset ALL content, members and requests to the sample data? The admin password returns to the default.')) {
          db = defaults(); await setupCrypto(DEFAULT_ADMIN_PASSWORD); adminPriv = null; save();
          sessionStorage.removeItem(SESSION_KEY); toast('Reset complete'); location.hash = '#about'; rerender();
        }
        break;
    }
  });

  app.addEventListener('input', e => {
    const t = e.target;
    if (!t.dataset.path || t.type === 'file') return;
    let v = t.value;
    if (t.type === 'number') v = Number(v) || 0;
    if (t.dataset.i !== undefined) get(t.dataset.path)[+t.dataset.i][t.dataset.k] = v; else setPath(t.dataset.path, v);
    save();
    if (t.dataset.path.startsWith('site.')) updateBrand();
  });

  document.addEventListener('change', async e => {
    const t = e.target;
    if (t.dataset.rstatus) {
      const r = db.requests.find(x => x.id === t.dataset.rstatus);
      if (r) { r.status = t.value; if (FB_ON) await remote('update', 'requests', r.id, { status: r.status }); else save(); }
      return;
    }
    if (t.dataset.path && t.tagName === 'SELECT' && t.dataset.i !== undefined) { rerender(); return; }
    if (t.dataset.upload !== undefined && t.files && t.files[0]) {
      try {
        const k = t.dataset.k || ''; const isLogo = /logo/i.test(k);
        const url = await fileToDataUrl(t.files[0], isLogo ? 240 : k === 'photo' ? 500 : 1600, isLogo);
        if (t.dataset.i !== undefined) get(t.dataset.path)[+t.dataset.i][t.dataset.k] = url; else setPath(t.dataset.path, url);
        if (save()) { rerender(); toast('Image added'); }
      } catch { toast('Could not read that image'); }
    }
    if (t.dataset.import !== undefined && t.files && t.files[0]) {
      try {
        const data = JSON.parse(await t.files[0].text());
        if (!data.site || !data.about || (!FB_ON && !data.crypto)) throw new Error('bad');
        if (FB_ON) { db = Object.assign(defaults(), data, { members: db.members, requests: db.requests, crypto: db.crypto }); migrate(); save(); toast('Backup imported and published'); rerender(); return; }
        db = Object.assign(defaults(), data); migrate(); pubKeyCache = null; adminPriv = null; save();
        toast('Backup imported. Log in again with that backup\'s admin password.'); location.hash = '#about'; rerender();
      } catch { toast('That file is not a valid ACBU backup'); }
    }
  });

  document.addEventListener('submit', async e => {
    const f = e.target.closest('form[data-form]');
    if (!f) return;
    e.preventDefault();
    const d = Object.fromEntries(new FormData(f));
    const msg = (id, text, ok) => { const m = $('#' + id); if (m) { m.textContent = text; m.className = 'form-msg ' + (ok ? 'ok' : 'bad'); } };
    if (!HAS_CRYPTO) return msg({ compere: 'compereMsg', signup: 'signupMsg', login: 'loginMsg' }[f.dataset.form] || 'authMsg', 'Encryption is unavailable. Open the site over https:// or http://localhost.', false);
    if (FB_ON && f.dataset.form !== 'adminlogin' && f.dataset.form !== 'adminpass' && (!remoteOk || !db.crypto)) return msg({ compere: 'compereMsg', signup: 'signupMsg', login: 'loginMsg' }[f.dataset.form] || 'authMsg', 'This is not available yet. Please try again later.', false);
    const btn = f.querySelector('button[type=submit]'); if (btn) btn.disabled = true;
    try {
      switch (f.dataset.form) {
        case 'compere': {
          const { name, email, phone, event, type, language, date, time, venue, notes } = d;
          const rec = { status: 'Pending', created: today(), enc: await hybridSeal({ name, email, phone, event, type, language, date, time, venue, notes }) };
          if (FB_ON) await fb.f.addDoc(fb.f.collection(fb.db, 'requests'), rec); else db.requests.push({ id: uid(), ...rec });
          if (FB_ON || save()) { f.reset(); msg('compereMsg', 'Thank you! Your request has been received and encrypted. We will contact you soon.', true); }
          break;
        }
        case 'signup': {
          const eid = await emailId(d.email);
          if (FB_ON ? (await fb.f.getDoc(fdoc('members', eid))).exists() : db.members.some(m => m.emailId === eid)) return msg('signupMsg', 'An account with that email already exists.', false);
          const salt = rand(16), salt2 = rand(16);
          const mrec = {
            id: FB_ON ? eid : uid(), emailId: eid, status: 'pending', joined: today(),
            salt: b64(salt), verifier: await pwVerifier(d.password, salt),
            salt2: b64(salt2), self: await aesSeal(await pwKey(d.password, salt2), { name: d.name.trim() }),
            profile: await hybridSeal({ name: d.name.trim(), email: d.email.trim().toLowerCase() })
          };
          if (FB_ON) await fb.f.setDoc(fdoc('members', eid), mrec); else db.members.push(mrec);
          if (FB_ON || save()) { f.reset(); msg('signupMsg', 'Request sent! An admin must approve your account before you can log in.', true); }
          break;
        }
        case 'login': {
          const eid = await emailId(d.email);
          let found = null;
          if (FB_ON) { const snap = await fb.f.getDoc(fdoc('members', eid)); found = snap.exists() ? { ...snap.data(), id: snap.id } : null; } else found = db.members.find(x => x.emailId === eid);
          if (!found || found.verifier !== await pwVerifier(d.password, unb64(found.salt))) return msg('loginMsg', 'Incorrect email or password.', false);
          if (found.status === 'pending') return msg('loginMsg', 'Your account is awaiting admin approval.', false);
          if (found.status !== 'approved') return msg('loginMsg', 'This membership was not approved. Please contact ACBU.', false);
          const self = await aesOpen(await pwKey(d.password, unb64(found.salt2)), found.self);
          sessionStorage.setItem(SESSION_KEY, JSON.stringify({ id: found.id, name: self.name }));
          toast('Welcome, ' + self.name); await rerender(); break;
        }
        case 'adminlogin':
          if (FB_ON) {
            if (!remoteOk) return msg('authMsg', 'The server could not be reached. Refresh the page and try again.', false);
            try { await fb.a.signInWithEmailAndPassword(fb.auth, FB_CFG.adminEmail, d.password); }
            catch (err) { console.error(err); return msg('authMsg', 'Incorrect password.', false); }
            const ps = await fb.f.getDoc(fdoc('private', 'crypto'));
            if (!ps.exists()) { await setupCrypto(d.password); db.crypto.defaultPw = false; await publishCrypto(); }
            else { db.crypto = Object.assign({ defaultPw: false }, db.crypto || {}, ps.data()); pubKeyCache = null; }
            if (!(await unlockAdmin(d.password))) return msg('authMsg', 'Incorrect password.', false);
            await loadAdminData();
          } else if (!(await unlockAdmin(d.password))) return msg('authMsg', 'Incorrect password.', false);
          toast('Admin unlocked'); await rerender(); break;
        case 'adminpass': {
          if (!(await unlockAdmin(d.old))) return msg('passMsg', 'Current password is incorrect.', false);
          const privJwk = await aesOpen(await pwKey(d.old, unb64(db.crypto.salt)), db.crypto.wrapped);
          const salt = rand(16);
          if (FB_ON) {
            await fb.a.reauthenticateWithCredential(fb.auth.currentUser, fb.a.EmailAuthProvider.credential(FB_CFG.adminEmail, d.old));
            await fb.a.updatePassword(fb.auth.currentUser, d.next);
          }
          db.crypto.salt = b64(salt); db.crypto.wrapped = await aesSeal(await pwKey(d.next, salt), privJwk); db.crypto.defaultPw = false;
          if (FB_ON) await publishCrypto(); else save(); f.reset(); msg('passMsg', 'Password updated.', true); break;
        }
      }
    } catch (err) {
      console.error(err); msg({ compere: 'compereMsg', adminpass: 'passMsg', signup: 'signupMsg', login: 'loginMsg' }[f.dataset.form] || 'authMsg', 'Something went wrong. Please try again.', false);
    } finally { if (btn) btn.disabled = false; }
  });

  /* ---------- Hidden admin access ---------- */
  // 1) open index.html#admin   2) press Ctrl+Shift+A   3) click the footer year 5 times
  document.addEventListener('keydown', e => { if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'a') { e.preventDefault(); location.hash = '#admin'; } });
  let clicks = 0, clickTimer;
  $('#footYear').addEventListener('click', () => {
    clicks++; clearTimeout(clickTimer); clickTimer = setTimeout(() => clicks = 0, 2000);
    if (clicks >= 5) { clicks = 0; location.hash = '#admin'; }
  });

  $('#navToggle').addEventListener('click', () => {
    const open = $('#navWrap').classList.toggle('open');
    $('#navToggle').setAttribute('aria-expanded', open);
  });
  window.addEventListener('hashchange', render);
  window.addEventListener('resize', fitHeader);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(fitHeader);

  init().then(render);
})();
