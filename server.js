'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), zlib = require('zlib');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex'); // 미설정 시 재시작하면 로그인이 풀림
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUBLIC = path.join(__dirname, 'public');
const PHOTO_DIR = path.join(path.dirname(DATA_FILE), 'photos'); // DB 없이(로컬 시험) 돌릴 때만 씀
const PHOTO_KEEP_DAYS = 90; // 작업 사진 보관 기간 (무료 DB 용량 때문에)
const PHOTO_MAX = 4.5e6, PHOTOS_PER_TASK = 10;
const TOKEN_TTL = 14 * 24 * 3600 * 1000;
const HELPER_TTL = 90 * 24 * 3600 * 1000; // 헬퍼는 비밀번호가 없어서 한 번 로그인하면 오래 유지

const webpush = require('web-push');

let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false },
  });
}

/* ---------- 비밀번호/토큰 ---------- */
const hashPin = pin => { const s = crypto.randomBytes(8).toString('hex'); return `${s}$${crypto.scryptSync(String(pin), s, 32).toString('hex')}`; };
const checkPin = (pin, h) => {
  const [s, x] = String(h || '').split('$'); if (!s || !x) return false;
  const a = crypto.scryptSync(String(pin), s, 32), b = Buffer.from(x, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
// 주민등록번호·계좌번호는 DB에 암호문으로만 저장 (SECRET 환경변수에서 키를 만듦. SECRET을 바꾸면 복호화할 수 없음)
const PII_KEY = crypto.createHash('sha256').update('pii:' + SECRET).digest();
const encPII = t => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', PII_KEY, iv); const e = Buffer.concat([c.update(String(t), 'utf8'), c.final()]); return [iv, c.getAuthTag(), e].map(b => b.toString('base64')).join('.'); };
const decPII = v => { try { const [iv, tag, e] = String(v || '').split('.').map(x => Buffer.from(x, 'base64')); const d = crypto.createDecipheriv('aes-256-gcm', PII_KEY, iv); d.setAuthTag(tag); return Buffer.concat([d.update(e), d.final()]).toString('utf8'); } catch { return ''; } };
const b64 = b => Buffer.from(b).toString('base64url');
const sign = p => { const body = b64(JSON.stringify(p)); return `${body}.${crypto.createHmac('sha256', SECRET).update(body).digest('base64url')}`; };
function verify(t) {
  const [body, sig] = String(t || '').split('.'); if (!body || !sig) return null;
  const ok = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (sig.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(ok))) return null;
  try { const p = JSON.parse(Buffer.from(body, 'base64url')); return p.exp > Date.now() ? p : null; } catch { return null; }
}

/* ---------- 데이터 ---------- */
let db;
async function loadDb() {
  let d = null;
  if (pool) {
    await pool.query('create table if not exists kv (k text primary key, v jsonb not null)');
    await pool.query('create table if not exists photos (id text primary key, rid text not null, created_at bigint not null, mime text not null, data bytea not null)'); // 작업 사진
    const r = await pool.query("select v from kv where k='db'"); d = r.rows[0] && r.rows[0].v;
  } else if (fs.existsSync(DATA_FILE)) d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  db = d || { settings: { name: '봄찬', lat: null, lng: null, radius: 150, minWage: 10320, adminPin: hashPin(process.env.ADMIN_PIN || '0000') }, workers: [], records: [] };
  let changed = false;
  if (!db.items) { db.items = []; changed = true; }
  if (!db.settings.tasks) { db.settings.tasks = DEFAULT_TASKS.map(n => Object.assign(newTask(n), TASK_META[n] || {})); changed = true; } // 기존 데이터에도 기본 작업 목록 추가
  db.settings.tasks.forEach(t => { if (!('kind' in t)) { Object.assign(t, { kind: '' }, TASK_META[t.name] || {}); changed = true; } }); // 이전 버전 작업에 종류 부여
  if (!db.pushSubs) { db.pushSubs = []; changed = true; }
  if (!db.settings.vapid) { db.settings.vapid = webpush.generateVAPIDKeys(); changed = true; } // 푸시 알림용 서버 키 (처음 한 번만 만들고 보관)
  webpush.setVapidDetails(process.env.PUBLIC_URL || 'https://bompunch.onrender.com', db.settings.vapid.publicKey, db.settings.vapid.privateKey);
  if (!db.applications) { db.applications = []; changed = true; }
  if (!db.settings.recruit) { db.settings.recruit = { open: true, title: '봄찬 물류 알바 모집', desc: '근무지·시간·시급은 지원해 주시면 문자나 전화로 안내드려요.' }; changed = true; }
  if (purgeApps()) changed = true;
  if (!(db.settings.taskVer >= 2)) { // 밀크런·쉽먼트는 여러 품목 선택, 밀크런 이슈는 특이사항 입력으로 전환 (한 번만)
    db.settings.tasks.forEach(t => {
      if ((t.name === '밀크런' || t.name === '쉽먼트') && t.kind === 'item') t.kind = 'multi';
      if (t.name === '밀크런 이슈' && !t.kind) t.kind = 'memo';
    });
    db.settings.taskVer = 2; changed = true;
  }
  if (!db.milkruns) { db.milkruns = []; changed = true; }
  if (!db.runsShipped) { db.runsShipped = {}; changed = true; }
  if (!db.plans) { db.plans = {}; changed = true; } // 날짜별 계획
  if (!db.contracts) { db.contracts = []; changed = true; } // 헬퍼가 서명한 계약서
  if (!db.payments) { db.payments = {}; changed = true; } // 헬퍼 주별 결제완료 체크 { '헬퍼id|월요일날짜': {at, amount} }
  if (!db.settings.workStd) { db.settings.workStd = { '롯데출고': 0.8, '대신출고': 9.5 }; changed = true; } // 수량 1당 걸리는 분 (OPS 계획 화면의 예상 시간에서 맞춤)
  if (!(db.settings.taskVer >= 3)) { // 헬퍼에게 필요 없는 작업 버튼 제거 (한 번만). 지난 기록은 작업 이름이 남아 그대로 보임
    const drop = new Set(REMOVED_TASKS);
    db.settings.tasks = db.settings.tasks.filter(t => !drop.has(t.name));
    db.settings.taskVer = 3; changed = true;
  }
  if (db.settings.taskVer === 3) { // 밀크런은 등록된 밀크런 목록(센터·상차일별)에서 골라 시작 (한 번만)
    db.settings.tasks.forEach(t => { if (t.name === '밀크런' && t.kind === 'multi') t.runs = true; });
    db.settings.taskVer = 4; changed = true;
  }
  if (db.settings.taskVer === 4) { // 밀크런·그로스를 따로: 밀크런 버튼은 밀크런 목록, 새 그로스 버튼은 그로스 목록 (한 번만)
    db.settings.tasks.forEach(t => { if (t.runs === true) t.runs = 'milkrun'; });
    if (!db.settings.tasks.some(t => t.name === '그로스')) {
      const i = db.settings.tasks.findIndex(t => t.name === '밀크런');
      db.settings.tasks.splice(i < 0 ? db.settings.tasks.length : i + 1, 0, Object.assign(newTask('그로스'), TASK_META['그로스']));
    }
    db.milkruns.forEach(r => { if (!r.type) r.type = 'milkrun'; });
    db.settings.taskVer = 5; changed = true;
  }
  if (!db.runsAt) { db.runsAt = { milkrun: db.milkrunsAt || null, growth: null }; changed = true; }
  if (changed) save();
}
/* ---------- 작업 사진 (DB 의 photos 표, 로컬 시험 때는 파일) ---------- */
async function putPhoto(id, rid, mime, buf) {
  if (pool) return pool.query('insert into photos(id,rid,created_at,mime,data) values($1,$2,$3,$4,$5)', [id, rid, Date.now(), mime, buf]);
  await fs.promises.mkdir(PHOTO_DIR, { recursive: true });
  await fs.promises.writeFile(path.join(PHOTO_DIR, id), buf); await fs.promises.writeFile(path.join(PHOTO_DIR, id + '.mime'), mime);
}
async function getPhoto(id) {
  if (pool) { const r = await pool.query('select mime, data from photos where id=$1', [id]); return r.rows[0] || null; }
  try { return { mime: await fs.promises.readFile(path.join(PHOTO_DIR, id + '.mime'), 'utf8'), data: await fs.promises.readFile(path.join(PHOTO_DIR, id)) }; } catch { return null; }
}
async function delPhotos(ids) {
  if (!ids.length) return;
  if (pool) return pool.query('delete from photos where id = any($1)', [ids]);
  for (const id of ids) { await fs.promises.rm(path.join(PHOTO_DIR, id), { force: true }); await fs.promises.rm(path.join(PHOTO_DIR, id + '.mime'), { force: true }); }
}
// 퇴근 버튼을 안 눌러도 그날 오후 4시(AUTO_OUT_TIME)가 되면 4시에 퇴근 처리. 4시 이후에 출근했는데 안 누른 기록은 출근 14시간 뒤 출근+8시간에 마감. 둘 다 autoClosed 표시
const AUTO_OUT_TIME = '16:00';
const AUTO_CLOSE_AFTER = 14 * 3600e3, AUTO_CLOSE_SHIFT = 8 * 3600e3;
async function closeStale(now = Date.now()) {
  let n = 0;
  for (const r of db.records) {
    if (r.out) continue;
    const cut = Date.parse(r.date + 'T' + AUTO_OUT_TIME + ':00+09:00');
    let out;
    if (r.in < cut && now >= cut) out = cut;                                   // 오후 4시 퇴근 처리
    else if (now - r.in >= AUTO_CLOSE_AFTER) out = r.in + AUTO_CLOSE_SHIFT;    // 4시 이후 출근 → 14시간 뒤 마감
    else continue;
    (r.segments || []).forEach(sg => { if (!sg.end) sg.end = Math.max(sg.start, out); });
    r.out = out; r.outLoc = null; r.autoClosed = true; n++;
  }
  if (n) await save();
  return n;
}
const photoIdsOf = recs => recs.flatMap(r => (r.segments || []).flatMap(s => (s.photos || []).map(p => p.id)));
async function purgePhotos() { // 보관 기간이 지난 사진 정리
  const lim = Date.now() - PHOTO_KEEP_DAYS * 864e5, old = [];
  db.records.forEach(r => (r.segments || []).forEach(s => { if (s.photos) { s.photos.forEach(p => { if (p.at <= lim) old.push(p.id); }); s.photos = s.photos.filter(p => p.at > lim); } }));
  if (old.length) { await delPhotos(old); await save(); }
  if (pool) await pool.query('delete from photos where created_at < $1', [lim]);
}
// 올린 파일이 진짜 사진인지 앞부분으로 확인
function sniffImage(b) {
  if (b.length > 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'image/jpeg';
  if (b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))) return 'image/png';
  if (b.length > 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}
let chain = Promise.resolve();
function save() {
  const json = JSON.stringify(db);
  chain = chain.then(() => pool
    ? pool.query("insert into kv(k,v) values('db',$1) on conflict(k) do update set v=$1", [json])
    : fs.promises.writeFile(DATA_FILE, json)).catch(e => console.error('save failed', e));
  return chain;
}

/* ---------- 유틸 ---------- */
const kstDate = ts => new Date(ts + 9 * 3600e3).toISOString().slice(0, 10);
const dist = (a, b, c, d) => { const R = 6371000, t = x => x * Math.PI / 180, dl = t(c - a), dn = t(d - b);
  const h = Math.sin(dl / 2) ** 2 + Math.cos(t(a)) * Math.cos(t(c)) * Math.sin(dn / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(h)); };
const E = (status, msg) => Object.assign(new Error(msg), { status });
const fails = new Map();
function throttle(ip) { const f = fails.get(ip); if (f && f.n >= 10 && Date.now() - f.t < 15 * 60e3) throw E(429, '시도가 너무 많습니다. 15분 뒤 다시 해주세요.'); }
function fail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t > 15 * 60e3) fails.set(ip, { n: 1, t: Date.now() }); else f.n++; }
const pubWorker = w => ({ id: w.id, name: w.name, wage: w.wage });
// 관리자에게만 보이는 정보: 헬퍼가 직접 가입하며 적은 연락처·계좌·주민번호
const adminWorker = w => w.kind === 'helper' ? { ...pubWorker(w), kind: 'helper', phone: w.phone, bank: w.bank, acct: decPII(w.acct), rrn: decPII(w.rrn), at: w.at, contract: (c => c ? { at: c.at, admin: !!c.adminSig } : null)(contractOf(w.id)) } : pubWorker(w);
const BANKS = ['국민', '신한', '우리', '하나', '농협', '기업', '카카오뱅크', '토스뱅크', '케이뱅크', '새마을금고', '우체국', 'SC제일', '신협', '수협', '부산', '대구', '광주', '경남', '전북', '제주', '기타'];
function rrnOk(d) { // 13자리, 생년월일 모양, 성별 자리(1~8) 확인
  if (!/^\d{13}$/.test(d)) return false;
  const mo = +d.slice(2, 4), da = +d.slice(4, 6), g = +d[6];
  return mo >= 1 && mo <= 12 && da >= 1 && da <= 31 && g >= 1 && g <= 8;
}
const validPin = p => /^\d{4,8}$/.test(String(p));
const DEFAULT_TASKS = ['롯데출고', '대신출고', '선작업', '밀크런', '그로스', '용차 준비', '현장정비'];
// 밀크런과 그로스는 목록·버튼·기록을 따로 둠
const RUN_TYPES = { milkrun: '밀크런', growth: '그로스' };
const REMOVED_TASKS = ['용차/밀크런 출고', '밀크런 이슈', '쉽먼트', '입고', '운영관리']; // 2026-12 헬퍼용으로 정리하며 뺀 작업
const BREAK = { id: 'break', name: '휴게' };
// kind: 'item' = 품목 1개 + 수량, 'multi' = 품목 여러 개 + 각각 수량, 'memo' = 특이사항 입력, 'sub' = 세부 작업 선택, '' = 일반
const newTask = (name, kind, subs) => ({ id: 't' + crypto.randomBytes(5).toString('hex'), name, kind: kind || '', ...(subs && subs.length ? { subs } : {}) });
const TASK_META = { '선작업': { kind: 'item' }, '밀크런': { kind: 'multi', runs: 'milkrun' }, '그로스': { kind: 'multi', runs: 'growth' }, '쉽먼트': { kind: 'multi' }, '밀크런 이슈': { kind: 'memo' }, '운영관리': { kind: 'sub', subs: ['회의', '사무업무', '쿠팡서류'] } };
/* ---------- 헬퍼 계약서 (비수기 헬퍼 계약서 양식) ---------- */
const CONTRACT = {
  ver: 1, title: '임시 헬퍼 고용계약서', company: '주식회사 봄찬', addr: '경기도 용인시 처인구 양지읍 한터로439번길 40-21',
  steps: [['근무 시작', '담당자에게 오늘 작업 내용을 확인'], ['작업 진행', '작업시간·수량·업무 내용을 정확히 기록'], ['근무 종료', '담당자 확인 후 급여와 재출근 여부 결정']],
  pay: [['급여 방식', '전 업무 시급제'], ['기본 시급', '{wage}원'], ['적용 업무', '물류센터 내 모든 업무'], ['급여 계산', '실제 근무시간 × {wage}원']],
  stop: ['규정된 속도로 작업이 진행되지 않을 때', '정해진 시간 내 완료가 어렵다고 판단될 때'], stopNote: '당일 업무 성과에 따라 재출근 여부가 결정됩니다.',
  intro: '주식회사 봄찬(이하 “갑”)과 {name}(이하 “을”)은 다음과 같이 계약을 체결한다.',
  articles: [
    ['제1조 목적', '본 계약은 “갑”이 “을”에게 의뢰한 물류센터 업무와 관련하여 필요한 사항을 정하는 것을 목적으로 한다.'],
    ['제2조 계약기간', '계약기간은 {from} ~ {to}로 하며, 갑과 을의 합의에 따라 연장할 수 있다.'],
    ['제3조 계약금액', '모든 업무는 시간당 급여로 적용하며, 기본 시급은 {wage}원으로 한다.'],
    ['제4조 계약 해지 및 귀가조치', '다음 각 호에 해당하는 경우 계약을 해지하고 즉시 귀가조치할 수 있다.\n① 규정된 속도로 작업 진행이 이루어지지 않을 때\n② 정해진 시간 내 작업 완료가 불가능하다고 판단될 때'],
    ['제5조 손해배상', '“을”의 귀책사유로 계약이 불이행되거나 “갑”에 손해를 야기한 경우, “을”은 “갑”이 제시한 손해배상의 책임을 진다.'],
  ],
};
// 휴게 자동 차감: 휴게 버튼을 안 눌렀을 때 쓰는 규칙. 기본은 봄찬 기준: 4시간 이상 30분, 7시간 이상 120분(쉬는시간+점심시간 2시간 → 8시간 근무 = 실근무 6시간)
const breakRule = () => db.settings.breakRule || [{ h: 4, m: 30 }, { h: 7, m: 120 }];
const contractWage = () => Number(db.settings.contractWage) || 12000;
const contractOf = wid => db.contracts.find(c => c.wid === wid);
const needsContract = auth => { if (auth.role !== 'worker') return false; const w = db.workers.find(x => x.id === auth.wid); return !!(w && w.kind === 'helper' && !contractOf(w.id)); };
const sigOk = v => { const m = /^data:image\/png;base64,([A-Za-z0-9+\/=]+)$/.exec(String(v || '')); if (!m || v.length > 150000) return false; const b = Buffer.from(m[1], 'base64'); return b.length > 200 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])); };
// 계약서에 헬퍼가 적는 부분(기간·주소·동의·서명)을 검사
function contractFields(body) {
  const from = String(body.from || ''), to = String(body.to || ''), addr = String(body.addr || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to))) throw E(400, '계약기간 시작일과 종료일을 골라 주세요.');
  if (to < from) throw E(400, '종료일이 시작일보다 빠릅니다.');
  if (addr.length < 5 || addr.length > 120) throw E(400, '주소를 5자 이상 입력해 주세요.');
  if (body.agree !== true) throw E(400, '계약 내용을 확인하고 개인정보 수집·이용에 동의해 주세요.');
  if (!sigOk(body.sig)) throw E(400, '서명을 해 주세요.');
  return { from, to, addr, sig: body.sig };
}
// 서명한 계약서를 보관 (관리자 서명이 등록돼 있으면 같이 찍음). 시급은 계약서 금액으로 맞춤
function addContract(w, f, ip) {
  const wage = contractWage(), at = Date.now();
  const hash = crypto.createHash('sha256').update(JSON.stringify([CONTRACT.ver, w.name, w.phone, w.bank, decPII(w.acct), decPII(w.rrn), f.addr, f.from, f.to, wage, at, crypto.createHash('sha256').update(f.sig).digest('hex')])).digest('hex');
  const c = { id: 'c' + crypto.randomBytes(6).toString('hex'), wid: w.id, at, ver: CONTRACT.ver, name: w.name, phone: w.phone, addr: f.addr, from: f.from, to: f.to, wage, bank: w.bank, acct: w.acct, rrn: w.rrn, sig: f.sig, ip, hash };
  if (db.settings.adminSig) { c.adminSig = db.settings.adminSig; c.adminAt = at; }
  db.contracts.push(c); w.wage = wage;
  return c;
}
const mask = (t, keep) => t ? t.slice(0, keep) + '*'.repeat(Math.max(0, t.length - keep)) : '';
const contractView = c => ({ id: c.id, wid: c.wid, at: c.at, ver: c.ver, name: c.name, phone: c.phone, addr: c.addr, from: c.from, to: c.to, wage: c.wage, bank: c.bank, acct: decPII(c.acct), rrn: decPII(c.rrn), sig: c.sig, adminSig: c.adminSig || null, adminAt: c.adminAt || null, ip: c.ip, hash: c.hash });
/* ---------- 알바 지원 ---------- */
const APP_STATUS = ['new', 'contacted', 'hired', 'hold'];
const APP_KEEP_DAYS = 180; // 지원자 정보 보관 기간 (지원 화면의 동의 문구와 같아야 함)
function purgeApps() { const lim = Date.now() - APP_KEEP_DAYS * 864e5, n = db.applications.length; db.applications = db.applications.filter(a => a.at > lim); return n !== db.applications.length; }
// 전화번호: 전각 숫자(０１０)를 일반 숫자로, 숫자만 남기고, +82 10… 형식은 010…으로 바꿈
const normPhone = v => { let d = String(v || '').normalize('NFKC').replace(/\D/g, ''); if (/^82/.test(d)) d = d.replace(/^820?/, '0'); return d; };
function phoneError(d) {
  if (d.length < 10) return `연락처 숫자가 모자라요. (지금 ${d.length}자리 · 예: 010-1234-5678)`;
  if (d.length > 11) return `연락처 숫자가 너무 많아요. (지금 ${d.length}자리 · 예: 010-1234-5678)`;
  return '010으로 시작하는 휴대폰 번호를 입력해 주세요. (예: 010-1234-5678)';
}
const applyHits = new Map();
function applyLimit(ip) { const now = Date.now(), a = (applyHits.get(ip) || []).filter(t => now - t < 3600e3); if (a.length >= 15) throw E(429, '잠시 뒤에 다시 시도해 주세요.'); a.push(now); applyHits.set(ip, a); }
// 문자 발송 (솔라피). 환경 변수 SOLAPI_API_KEY, SOLAPI_API_SECRET, SMS_FROM(등록된 발신번호), NOTIFY_PHONE(받는 번호)이 모두 있어야 보냄
async function sendSms(text) {
  const { SOLAPI_API_KEY: k, SOLAPI_API_SECRET: s, SMS_FROM: from, NOTIFY_PHONE: to } = process.env;
  if (!k || !s || !from || !to) return 'off';
  try {
    const date = new Date().toISOString(), salt = crypto.randomBytes(16).toString('hex');
    const signature = crypto.createHmac('sha256', s).update(date + salt).digest('hex');
    const r = await fetch('https://api.solapi.com/messages/v4/send', {
      method: 'POST', signal: AbortSignal.timeout(10000),
      headers: { 'Content-Type': 'application/json', Authorization: `HMAC-SHA256 apiKey=${k}, date=${date}, salt=${salt}, signature=${signature}` },
      body: JSON.stringify({ message: { to: to.replace(/\D/g, ''), from: from.replace(/\D/g, ''), text } }),
    });
    if (!r.ok) console.error('sms failed', r.status);
    return r.ok ? 'sent' : 'failed';
  } catch (e) { console.error('sms error', e.name); return 'failed'; }
}
// 관리자 폰에 푸시 알림 보내기. 만료된 기기(404/410)는 목록에서 지움
async function sendPush(payload) {
  const subs = db.pushSubs.slice(); let ok = 0, dropped = false;
  await Promise.all(subs.map(async s => {
    try { await webpush.sendNotification(s, JSON.stringify(payload), { TTL: 86400, timeout: 10000 }); ok++; }
    catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) { db.pushSubs = db.pushSubs.filter(x => x.endpoint !== s.endpoint); dropped = true; }
      else console.error('push failed', e.statusCode || e.code);
    }
  }));
  if (dropped) await save();
  return ok;
}
/* ---------- 계획 (날짜별 차수·업무·담당) ---------- */
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/, DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const PLAN_KEEP_DAYS = 60;
const hex = n => crypto.randomBytes(n).toString('hex');
// 관리자가 보낸 계획을 정리. 완료 표시는 기존 것을 유지함 (헬퍼가 그 사이에 찍은 완료가 지워지지 않게)
function cleanPlan(input, old) {
  const prev = new Map(); ((old && old.slots) || []).forEach(sl => sl.items.forEach(it => prev.set(it.id, it)));
  const slots = (Array.isArray(input.slots) ? input.slots : []).slice(0, 12).map((sl, i) => ({
    id: /^s[0-9a-f]{8}$/.test(sl.id) ? sl.id : 's' + hex(4),
    avail: Object.fromEntries(Object.entries(sl.avail && typeof sl.avail === 'object' ? sl.avail : {}).filter(([w, m]) => db.workers.some(x => x.id === w) && Number.isFinite(Number(m)) && String(m).trim() !== '').map(([w, m]) => [w, Math.max(0, Math.min(1440, Math.round(Number(m))))])), // 헬퍼별 이 차수의 가용 분 (비우면 차수 길이)
    name: String(sl.name || '').trim().slice(0, 20) || `${i + 1}차`,
    from: TIME_RE.test(sl.from) ? sl.from : '', to: TIME_RE.test(sl.to) ? sl.to : '',
    items: (Array.isArray(sl.items) ? sl.items : []).slice(0, 40).map(it => {
      const id = /^q[0-9a-f]{8}$/.test(it.id) ? it.id : 'q' + hex(4), min = Math.round(Number(it.min));
      return { id, task: String(it.task || '').trim().slice(0, 30), title: String(it.title || '').trim().slice(0, 80), qty: String(it.qty || '').trim().slice(0, 30),
        min: min > 0 ? Math.min(600, min) : null, wids: [...new Set(Array.isArray(it.wids) ? it.wids : [])].filter(w => db.workers.some(x => x.id === w)).slice(0, 10),
        itemId: db.items.some(x => x.id === it.itemId) ? it.itemId : '', runId: db.milkruns.some(x => x.id === it.runId) ? it.runId : '',
        memo: String(it.memo || '').trim().slice(0, 120), done: prev.has(id) ? prev.get(id).done : null };
    }).filter(it => it.task || it.title),
  }));
  // 오늘 헬퍼 인원수 (비우면 null = 등록된 헬퍼 전원으로 계산)
  const cn = input.count === '' || input.count == null ? NaN : Math.round(Number(input.count)), count = cn >= 0 && cn <= 99 ? cn : null;
  return { note: String(input.note || '').trim().slice(0, 300), count, slots };
}
// 화면에 보낼 모양: 담당자 이름, 내 일 여부를 붙임
// 예상 분: 직접 적은 값이 우선, 없으면 수량(예: 52장)의 숫자 × 그 작업의 기준(수량 1당 분)
function autoMin(it) {
  const std = Number((db.settings.workStd || {})[it.task]), n = parseFloat(String((String(it.qty || '').replace(/,/g, '').match(/\d+(\.\d+)?/) || [''])[0]));
  return std > 0 && n > 0 ? Math.max(1, Math.round(n * std)) : null;
}
const effMin = it => it.min || autoMin(it) || 0;
// 헬퍼별·차수별 가용 시간: 가용(기본은 차수 길이) − 실제 한 시간 − 아직 안 한 계획(예상 분) = 남음 (넘으면 마이너스)
function planLoad(date, plan) {
  const now = Date.now(), isToday = date === kstDate(now), recs = db.records.filter(r => r.date === date), N = Number.isInteger(plan.count) ? plan.count : null;
  const segEnd = (s, r) => s.end || (r.out || (isToday ? now : s.start));
  const mins = (s, r, a, b) => Math.max(0, Math.round((Math.min(segEnd(s, r), b) - Math.max(s.start, a)) / 60000)); // 차수 시간대와 겹치는 분
  const spentBy = (it, list) => list.reduce((t, r) => t + (r.segments || []).filter(s => s.planId === it.id).reduce((u, s) => u + Math.max(0, Math.round((segEnd(s, r) - s.start) / 60000)), 0), 0); // 이미 시작해서 쓴 시간
  return plan.slots.map(sl => {
    if (!sl.from || !sl.to) return { id: sl.id, len: 0, rows: [] };
    const a = Date.parse(`${date}T${sl.from}:00+09:00`), b = Date.parse(`${date}T${sl.to}:00+09:00`), len = Math.max(0, Math.round((b - a) / 60000));
    const all = db.workers.map(w => {
      const avail = sl.avail && sl.avail[w.id] != null ? sl.avail[w.id] : len;
      const mine = recs.filter(r => r.wid === w.id);
      const actual = mine.reduce((t, r) => t + (r.segments || []).filter(s => s.task !== 'break').reduce((u, s) => u + mins(s, r, a, b), 0), 0);
      let planned = 0, pending = 0;
      sl.items.forEach(it => {
        if (!it.wids.includes(w.id)) return;
        const m = effMin(it), spent = spentBy(it, mine);
        planned += (it.done && spent > 0) ? spent : m; // 끝난 업무는 실제 걸린 시간으로 반영
        if (it.done) return;
        pending += Math.max(0, m - spent);
      });
      return { wid: w.id, name: w.name, avail, planned, actual, pending, left: avail - actual - pending };
    });
    if (N == null) return { id: sl.id, len, rows: all }; // 인원수를 안 적었으면 등록된 헬퍼 전원
    // 인원수를 적었으면: 일이 배정됐거나 일한 사람 + '그 외 헬퍼(인원수 − 그 사람들)' 한 줄
    const used = all.filter(r => r.planned > 0 || r.actual > 0 || (sl.avail && sl.avail[r.wid] != null));
    const extra = Math.max(0, N - used.length);
    const pool = sl.items.filter(it => !it.wids.length && !it.done).reduce((t, it) => t + Math.max(0, effMin(it) - spentBy(it, recs)), 0); // 담당을 안 정한 업무
    const rows = used.slice();
    if (extra > 0 || pool > 0) rows.push({ wid: '', name: extra > 0 ? `그 외 헬퍼 ${extra}명` : '담당 없는 업무', avail: extra * len, planned: pool, actual: 0, pending: pool, left: extra * len - pool });
    return { id: sl.id, len, rows };
  });
}
// 품목 위치(로케이션): 설정에 { 품목이름: '2동 2B-12' } 로 저장. 선작업 업무에 연결된 품목(또는 내용에 적힌 품목 이름)의 위치를 찾음
function locOf(it) {
  if (it.task !== '선작업') return null;
  const L = db.settings.locs || {}, nm = (db.items.find(x => x.id === it.itemId) || {}).name;
  if (nm && L[nm]) return { name: nm, place: L[nm] };
  if (L[it.title]) return { name: it.title, place: L[it.title] };
  let best = ''; for (const k of Object.keys(L)) if (k.length > best.length && it.title && it.title.includes(k)) best = k;
  return best ? { name: best, place: L[best] } : null;
}
function planView(plan, auth, date) {
  if (!plan) return { note: '', count: null, slots: [], load: [] };
  const nm = id => { const w = db.workers.find(x => x.id === id); return w ? w.name : '?'; };
  const recs = date ? db.records.filter(r => r.date === date) : [], now = Date.now();
  const spentOf = id => recs.reduce((t, r) => t + (r.segments || []).filter(s => s.planId === id).reduce((u, s) => u + Math.max(0, Math.round(((s.end || r.out || now) - s.start) / 60000)), 0), 0);
  return { note: plan.note, count: Number.isInteger(plan.count) ? plan.count : null, load: date ? planLoad(date, plan) : [], slots: plan.slots.map(sl => ({ ...sl, items: sl.items.map(it => ({ ...it, loc: locOf(it), emin: effMin(it), auto: !it.min && !!autoMin(it), spent: spentOf(it.id), names: it.wids.map(nm), mine: !!auth.wid && it.wids.includes(auth.wid), done: it.done ? { at: it.done.at, by: it.done.by === 'admin' ? '관리자' : nm(it.done.by) } : null })) })) };
}
// 계획 업무를 하던 작업을 마치면 그 업무를 완료로 표시
function markPlanDone(planId, by) {
  for (const d of Object.keys(db.plans)) for (const sl of db.plans[d].slots) for (const it of sl.items) if (it.id === planId && !it.done) { it.done = { at: Date.now(), by }; return true; }
  return false;
}
const planOfToday = () => db.plans[kstDate(Date.now())];
const closeSeg = (r, t) => { const s = (r.segments || []).find(x => !x.end); if (s) s.end = t; };
const hasJob = s => !!(s && (s.item || s.items || s.memo !== undefined)); // 수량이나 특이사항을 적는 작업
// 수량·특이사항을 저장할 대상: 지금 하는 작업, 휴게 중이면 쉬기 직전 작업
function jobSeg(segs) {
  const cur = segs.find(x => !x.end); if (!cur) return null;
  if (hasJob(cur)) return cur;
  if (cur.task === 'break' && cur.resume) { const p = segs[segs.indexOf(cur) - 1]; if (hasJob(p)) return p; }
  return null;
}
const segKey = s => [(s.item && s.item.id) || '', (s.items || []).map(x => x.id).sort().join(), s.sub || ''].join('|');
const toQty = v => { const q = Number(v); if (String(v).trim() === '' || !Number.isInteger(q) || q < 0 || q > 1e6) throw E(400, '수량은 0 이상의 정수로 입력해 주세요.'); return q; };
// 밀크런 목록의 품목을 봄펀치 품목에 맞춤: 코드 → 이름 → 공백 뺀 이름 순. 없으면 이름으로 임시 품목을 만듦
function matchItem(name, code) {
  const sq = s => String(s || '').replace(/\s+/g, '');
  const it = (code && db.items.find(x => x.code === code)) || db.items.find(x => x.name === name) || db.items.find(x => sq(x.name) === sq(name));
  return it ? { id: it.id, name: it.name, code: it.code } : { id: 'x' + crypto.createHash('sha1').update(name).digest('hex').slice(0, 10), name, code: code || '' };
}
// 밀크런: 어제 이후 상차분만. 그로스: 준비완료 전인 건 전부 (OPS에서 준비완료되면 다음 등록 때 빠짐)
// 출고완료 표시는 (종류|날짜|센터) 로 따로 저장해서, OPS에서 목록을 다시 옮겨 와도 유지됨
const runKey = r => (r.type || 'milkrun') + '|' + r.date + '|' + r.center;
const upcomingRuns = (type, all) => { const from = kstDate(Date.now() - 864e5); return db.milkruns.filter(r => (r.type || 'milkrun') === type && (type === 'growth' || r.date >= from) && (all || !db.runsShipped[runKey(r)])).map(r => all ? { ...r, shipped: db.runsShipped[runKey(r)] || null } : r).sort((a, b) => a.date.localeCompare(b.date) || a.center.localeCompare(b.center)); };
const findItem = id => { const it = db.items.find(x => x.id === id); if (!it) throw E(400, '품목을 선택해 주세요.'); return { id: it.id, name: it.name, code: it.code }; };

function state(auth) {
  const s = db.settings;
  if (auth.role === 'admin') return { role: 'admin', settings: { name: s.name, radius: s.radius, minWage: s.minWage, hasLoc: s.lat != null, breakRule: breakRule() }, tasks: s.tasks, itemCount: db.items.length, recruit: s.recruit, locsText: Object.entries(s.locs || {}).map(([k, v]) => k + '\t' + v).join('\n'), locCount: Object.keys(s.locs || {}).length, payments: db.payments, workStd: s.workStd || {}, hasAdminSig: !!s.adminSig, contractWage: contractWage(), applications: db.applications, pushCount: db.pushSubs.length, milkruns: upcomingRuns('milkrun', true), growths: upcomingRuns('growth', true), runsAt: db.runsAt, smsOn: !!(process.env.SOLAPI_API_KEY && process.env.SOLAPI_API_SECRET && process.env.SMS_FROM && process.env.NOTIFY_PHONE), workers: db.workers.map(adminWorker), records: db.records };
  const me = db.workers.find(w => w.id === auth.wid); if (!me) throw E(401, '계정을 찾을 수 없습니다.');
  return { role: 'worker', settings: { name: s.name, radius: s.radius, hasLoc: s.lat != null, breakRule: breakRule() }, tasks: s.tasks, me: { ...pubWorker(me), needContract: me.kind === 'helper' && !contractOf(me.id) }, plan: planView(planOfToday(), auth, kstDate(Date.now())), planDate: kstDate(Date.now()), records: db.records.filter(r => r.wid === me.id) };
}

/* ---------- API ---------- */
async function api(req, url, body, ip, raw) {
  const route = `${req.method} ${url.pathname}`;
  if (route === 'POST /api/login') {
    throttle(ip);
    let ok = null;
    if (body.admin) { if (checkPin(body.pin, db.settings.adminPin)) ok = { role: 'admin' }; }
    else if (body.helper) { const ph = normPhone(body.phone), w = db.workers.find(x => x.kind === 'helper' && x.name === String(body.name || '').trim() && x.phone === ph); if (w) ok = { role: 'worker', wid: w.id, ttl: HELPER_TTL }; if (!ok) { fail(ip); throw E(401, '이름 또는 휴대폰 번호가 맞지 않아요. 처음이면 "처음이에요"를 눌러 가입해 주세요.'); } }
    else { const w = db.workers.find(x => x.name === String(body.name || '').trim() && x.kind !== 'helper'); if (w && checkPin(body.pin, w.pin)) ok = { role: 'worker', wid: w.id }; }
    if (!ok) { fail(ip); throw E(401, '이름 또는 PIN이 올바르지 않습니다.'); }
    const { ttl, ...claims } = ok; return { token: sign({ ...claims, exp: Date.now() + (ttl || TOKEN_TTL) }) };
  }
  if (route === 'GET /api/contract/template') return { ...CONTRACT, wage: contractWage(), today: kstDate(Date.now()), banks: BANKS }; // 로그인 전에도 계약서 문구는 볼 수 있음
  if (route === 'POST /api/helper/contract') { // 헬퍼 첫 시작: 계약서를 작성(이름·휴대폰·주민번호·은행·계좌·주소·기간)하고 서명하면 계정이 만들어짐. 비밀번호 없음
    applyLimit(ip);
    if (body.hp) return { ok: true };
    const name = String(body.name || '').trim(), phone = normPhone(body.phone), bank = String(body.bank || '').trim();
    const acct = String(body.acct || '').replace(/\D/g, ''), rrn = String(body.rrn || '').normalize('NFKC').replace(/\D/g, '');
    if (!name || name.length > 20) throw E(400, '이름을 20자 이내로 입력해 주세요.');
    if (!/^01[016789]\d{7,8}$/.test(phone)) throw E(400, phoneError(phone));
    if (!BANKS.includes(bank)) throw E(400, '은행을 골라 주세요.');
    if (acct.length < 8 || acct.length > 20) throw E(400, `계좌번호를 확인해 주세요. (숫자 ${acct.length}자리)`);
    if (!rrnOk(rrn)) throw E(400, '주민등록번호 13자리를 확인해 주세요. (예: 000000-0000000)');
    const f = contractFields(body);
    if (db.workers.some(w => w.kind === 'helper' && w.phone === phone)) throw E(409, '이미 가입된 번호예요. 처음 화면에서 이름과 휴대폰 번호로 로그인해 주세요.');
    if (db.workers.some(w => w.name === name)) throw E(409, '같은 이름이 이미 있어요. 이름 뒤에 구분을 붙여 주세요. (예: 김철수2)');
    const w = { id: 'w' + crypto.randomBytes(6).toString('hex'), name, wage: contractWage(), pin: null, kind: 'helper', phone, bank, acct: encPII(acct), rrn: encPII(rrn), at: Date.now() };
    db.workers.push(w); addContract(w, f, ip); await save();
    sendPush({ title: '✍️ 새 헬퍼 계약서', body: `${name}님이 계약서를 작성하고 서명했어요`, tab: 'workers' }).catch(() => {});
    return { token: sign({ role: 'worker', wid: w.id, exp: Date.now() + HELPER_TTL }) };
  }
  if (route === 'GET /api/recruit') { const r = db.settings.recruit; return { open: !!r.open, title: r.title, desc: r.desc }; } // 로그인 없이 볼 수 있는 모집 공고
  if (route === 'POST /api/apply') { // 로그인 없이 지원
    applyLimit(ip);
    if (body.hp) return { ok: true }; // 봇이 채우는 숨은 칸: 조용히 무시
    if (!db.settings.recruit.open) throw E(409, '지금은 모집 중이 아닙니다.');
    const name = String(body.name || '').trim(), phone = normPhone(body.phone);
    const days = String(body.days || '').trim(), note = String(body.note || '').trim();
    if (!name || name.length > 20) throw E(400, '이름을 20자 이내로 입력해 주세요.');
    if (!/^01[016789]\d{7,8}$/.test(phone)) throw E(400, phoneError(phone));
    if (days.length > 100 || note.length > 300) throw E(400, '내용이 너무 깁니다.');
    if (body.agree !== true) throw E(400, '개인정보 수집·이용에 동의해 주세요.');
    purgeApps();
    if (db.applications.some(a => a.phone === phone && Date.now() - a.at < 864e5)) return { ok: true, dup: true }; // 같은 번호로 하루 안에 다시 오면 한 번만 접수
    const app = { id: 'a' + crypto.randomBytes(6).toString('hex'), at: Date.now(), name, phone, days, note, status: 'new', sms: 'off' };
    db.applications.push(app);
    const fmt = phone.length === 11 ? `${phone.slice(0, 3)}-${phone.slice(3, 7)}-${phone.slice(7)}` : `${phone.slice(0, 3)}-${phone.slice(3, 6)}-${phone.slice(6)}`;
    app.sms = await sendSms(`[봄펀치] 알바 지원 ${name} ${fmt}${days ? ' / ' + days.slice(0, 30) : ''}`); // 문자가 실패해도 지원은 접수됨
    await save();
    sendPush({ title: '🙋 새 알바 지원', body: `${name}님이 지원했어요${days ? ' · ' + days.slice(0, 30) : ''}`, tab: 'apps' }).catch(() => {}); // 잠금 화면에 보이므로 전화번호는 넣지 않음
    return { ok: true };
  }
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); const auth = m && verify(m[1]);
  if (!auth) throw E(401, '로그인이 필요합니다.');
  if (route === 'GET /api/state') return state(auth);

  if (route === 'GET /api/contract') { // 계약서 문구 (+ 헬퍼 본인이 가입 때 적은 정보, 주민번호·계좌는 가려서)
    const out = { ...CONTRACT, wage: contractWage(), today: kstDate(Date.now()) };
    if (auth.role === 'worker') { const w = db.workers.find(x => x.id === auth.wid); if (w && w.kind === 'helper') out.me = { name: w.name, phone: w.phone, bank: w.bank, acct: mask(decPII(w.acct), 4), rrn: mask(decPII(w.rrn), 6), signed: !!contractOf(w.id) }; }
    return out;
  }
  if (route === 'POST /api/contract/sign') {
    const w = auth.role === 'worker' && db.workers.find(x => x.id === auth.wid);
    if (!w || w.kind !== 'helper') throw E(403, '헬퍼만 서명할 수 있습니다.');
    if (contractOf(w.id)) throw E(409, '이미 서명한 계약서가 있습니다.');
    const f = contractFields(body);
    addContract(w, f, ip); await save();
    sendPush({ title: '✍️ 계약서 서명', body: `${w.name}님이 계약서에 서명했어요`, tab: 'workers' }).catch(() => {});
    return { ok: true };
  }
  if (route === 'POST /api/punch') {
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    if (needsContract(auth)) throw E(403, '먼저 계약서에 서명해 주세요.');
    const s = db.settings; let loc = null;
    if (s.lat != null) {
      const lat = Number(body.lat), lng = Number(body.lng);
      if (!isFinite(lat) || !isFinite(lng)) throw E(400, '위치 정보가 필요합니다.');
      const d = dist(lat, lng, s.lat, s.lng), acc = Math.min(Number(body.acc) || 0, 50);
      if (d - acc > s.radius) throw E(403, `근무지에서 ${Math.round(d)}m 떨어져 있어요. (허용 ${s.radius}m)`);
      loc = { lat, lng, d: Math.round(d) };
    }
    await closeStale();
    const now = Date.now(), open = db.records.find(r => r.wid === auth.wid && !r.out);
    if (body.kind === 'in') {
      if (open) throw E(409, '이미 출근 상태입니다.');
      db.records.push({ id: 'r' + crypto.randomBytes(6).toString('hex'), wid: auth.wid, date: kstDate(now), in: now, out: null, inLoc: loc, outLoc: null, manual: false, segments: [] });
    } else if (body.kind === 'out') {
      if (!open) throw E(409, '출근 기록이 없습니다.');
      const cs = (open.segments || []).find(x => !x.end); if (cs && cs.planId) markPlanDone(cs.planId, auth.wid);
      closeSeg(open, now); open.out = now; open.outLoc = loc;
    } else throw E(400, '잘못된 요청입니다.');
    await save(); return { at: now };
  }

  if (route === 'POST /api/task') {
    if (needsContract(auth)) throw E(403, '먼저 계약서에 서명해 주세요.'); // 작업 시작/전환 (taskId 'stop' 이면 작업 종료)
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    const open = db.records.find(r => r.wid === auth.wid && !r.out);
    if (!open) throw E(409, '먼저 출근해 주세요.');
    open.segments = open.segments || [];
    const cur = open.segments.find(x => !x.end), now = Date.now();
    if (body.taskId === 'stop') { if (!cur) throw E(409, '진행 중인 작업이 없습니다.'); if (cur.planId) markPlanDone(cur.planId, auth.wid); closeSeg(open, now); await save(); return { at: now }; }
    if (body.taskId === 'resume') { // 휴게 끝내고, 쉬기 전에 하던 작업(품목 포함)을 그대로 이어서 시작
      if (!cur || cur.task !== 'break' || !cur.resume) throw E(409, '이어서 할 작업이 없습니다.');
      const r = cur.resume, seg = { task: r.task, name: r.name, start: now, end: null, cont: true }; // cont: 휴게 전 작업에서 이어짐
      if (r.item) { seg.item = r.item; seg.qty = null; }
      if (r.items) seg.items = r.items.map(x => ({ ...x, qty: null }));
      if (r.run) seg.run = r.run;
      if (r.memo) seg.memo = '';
      if (r.sub) seg.sub = r.sub;
      if (r.planId) seg.planId = r.planId;
      closeSeg(open, now); open.segments.push(seg); await save(); return { at: now };
    }
    const t = body.taskId === 'break' ? BREAK : db.settings.tasks.find(x => x.id === body.taskId);
    if (!t) throw E(404, '작업을 찾을 수 없습니다.');
    const seg = { task: t.id, name: t.name, start: now, end: null };
    if (t.id === 'break' && cur && cur.task !== 'break') { // 쉬기 전에 하던 작업을 기억해 둠
      seg.resume = { task: cur.task, name: cur.name, ...(cur.planId ? { planId: cur.planId } : {}), ...(cur.item ? { item: cur.item } : {}),
        ...(cur.items ? { items: cur.items.map(({ qty, ...x }) => x) } : {}), ...(cur.run ? { run: cur.run } : {}), ...(cur.memo !== undefined ? { memo: true } : {}), ...(cur.sub ? { sub: cur.sub } : {}) };
    }
    if (t.kind === 'item') {
      seg.item = findItem(body.itemId); seg.qty = null;
    } else if (t.kind === 'multi' && body.milkrunId) { // 등록된 밀크런을 고르면 그 품목이 모두 선택됨 (계획 수량 포함)
      const type = t.runs === 'growth' ? 'growth' : 'milkrun';
      const run = db.milkruns.find(r => r.id === body.milkrunId && (r.type || 'milkrun') === type);
      if (!run) throw E(404, `${RUN_TYPES[type]} 건을 찾을 수 없습니다. 목록을 다시 열어 주세요.`);
      seg.items = run.items.map(x => ({ ...matchItem(x.name, x.code), plan: x.qty, qty: null }));
      seg.run = { id: run.id, type, date: run.date, center: run.center };
    } else if (t.kind === 'multi') {
      const ids = [...new Set(Array.isArray(body.itemIds) ? body.itemIds : [])];
      if (!ids.length || ids.length > 20) throw E(400, '품목을 1개에서 20개까지 선택해 주세요.');
      seg.items = ids.map(id => ({ ...findItem(id), qty: null }));
    } else if (t.kind === 'memo') {
      seg.memo = '';
    } else if (t.kind === 'sub') {
      if (!(t.subs || []).includes(body.sub)) throw E(400, '세부 작업을 선택해 주세요.');
      seg.sub = body.sub; seg.name = `${t.name} · ${body.sub}`;
    }
    if (cur && cur.task === t.id && segKey(cur) === segKey(seg)) throw E(409, `이미 ${seg.name} 중입니다.`);
    if (body.planId && t.id !== 'break') { // 계획의 업무에서 시작: 오늘 계획에 있는 업무여야 함
      const ok = (planOfToday() ? planOfToday().slots : []).some(sl => sl.items.some(it => it.id === body.planId));
      if (!ok) throw E(404, '오늘 계획에서 이 업무를 찾을 수 없습니다. 화면을 새로고침해 주세요.');
      seg.planId = body.planId;
    }
    if (cur && cur.planId && t.id !== 'break') markPlanDone(cur.planId, auth.wid); // 휴게가 아니라 다른 작업으로 넘어가면 하던 계획 업무는 끝난 것으로 봄
    closeSeg(open, now); open.segments.push(seg);
    await save(); return { at: now };
  }
  if (route === 'POST /api/task/qty') { // 품목 작업의 수량 저장 (품목 1개: qty, 여러 개: qtys {품목id: 수량})
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    const open = db.records.find(r => r.wid === auth.wid && !r.out);
    const target = jobSeg((open && open.segments) || []);
    if (!target || !(target.item || target.items)) throw E(409, '품목 작업 중에만 수량을 입력할 수 있습니다.');
    if (target.items) {
      const list = Object.entries(body.qtys || {}).map(([id, v]) => [target.items.find(x => x.id === id), toQty(v)]);
      if (!list.length || list.some(([x]) => !x)) throw E(400, '수량을 확인해 주세요.');
      list.forEach(([x, q]) => { x.qty = q; });
    } else target.qty = toQty(body.qty);
    await save(); return {};
  }
  if (route === 'POST /api/task/memo') { // 특이사항 저장
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    const open = db.records.find(r => r.wid === auth.wid && !r.out);
    const target = jobSeg((open && open.segments) || []);
    if (!target || target.memo === undefined) throw E(409, '특이사항을 적는 작업 중이 아닙니다.');
    const memo = String(body.memo || '').trim();
    if (memo.length > 500) throw E(400, '특이사항은 500자까지 적을 수 있습니다.');
    target.memo = memo; await save(); return {};
  }
  if (route === 'GET /api/items') { const L = db.settings.locs || {}; return { items: db.items.map(i => L[i.name] ? { ...i, loc: L[i.name] } : i) }; }
  if (route === 'GET /api/plan') { // 그 날짜의 계획 (직원·관리자 모두 볼 수 있음)
    const date = url.searchParams.get('date'); if (!DATE_RE.test(date || '')) throw E(400, '날짜를 확인하세요.');
    return { date, plan: planView(db.plans[date], auth, date) };
  }
  if (route === 'POST /api/plan/done') { // 직원이 계획 업무를 직접 완료로 표시 (본인 담당이거나 담당이 없는 업무만)
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    const it = (planOfToday() ? planOfToday().slots : []).flatMap(sl => sl.items).find(x => x.id === body.itemId);
    if (!it) throw E(404, '업무를 찾을 수 없습니다.');
    if (it.wids.length && !it.wids.includes(auth.wid)) throw E(403, '다른 사람 담당 업무입니다.');
    if (!it.done) it.done = { at: Date.now(), by: auth.wid };
    await save(); return {};
  }
  if (route === 'POST /api/photos') { // 밀크런·그로스 작업 사진 올리기 (본문은 사진 파일 그대로)
    if (auth.role !== 'worker') throw E(403, '직원 계정만 사용할 수 있습니다.');
    const rid = url.searchParams.get('rid'), start = Number(url.searchParams.get('start'));
    const rec = db.records.find(r => r.id === rid && r.wid === auth.wid); if (!rec) throw E(404, '근무 기록을 찾을 수 없습니다.');
    if (rec.out && Date.now() - rec.out > 12 * 3600e3) throw E(409, '퇴근한 지 오래된 기록에는 사진을 올릴 수 없습니다.');
    const seg = (rec.segments || []).find(s => s.start === start); if (!seg || !seg.run) throw E(404, '사진을 올릴 작업을 찾을 수 없습니다.');
    seg.photos = seg.photos || [];
    if (seg.photos.length >= PHOTOS_PER_TASK) throw E(400, `사진은 작업마다 ${PHOTOS_PER_TASK}장까지 올릴 수 있습니다.`);
    const mime = sniffImage(raw); if (!mime) throw E(400, '사진 파일만 올릴 수 있습니다.');
    const id = 'p' + crypto.randomBytes(8).toString('hex');
    await putPhoto(id, rec.id, mime, raw);
    seg.photos.push({ id, at: Date.now() }); await save(); return { id, count: seg.photos.length };
  }
  const pm = /^(GET|DELETE) \/api\/photos\/(p[0-9a-f]{16})$/.exec(route);
  if (pm) { // 사진 보기·지우기: 관리자 또는 올린 본인
    const id = pm[2], rec = db.records.find(r => (r.segments || []).some(s => (s.photos || []).some(p => p.id === id)));
    if (!rec) throw E(404, '사진을 찾을 수 없습니다.');
    if (auth.role !== 'admin' && rec.wid !== auth.wid) throw E(403, '권한이 없습니다.');
    if (pm[1] === 'GET') { const p = await getPhoto(id); if (!p) throw E(404, '사진을 찾을 수 없습니다.'); return { __file: p }; }
    if (auth.role !== 'admin' && rec.out && Date.now() - rec.out > 12 * 3600e3) throw E(409, '오래된 사진은 관리자만 지울 수 있습니다.');
    rec.segments.forEach(s => { if (s.photos) s.photos = s.photos.filter(p => p.id !== id); });
    await delPhotos([id]); await save(); return {};
  }
  if (route === 'GET /api/milkruns') return { runs: upcomingRuns(url.searchParams.get('type') === 'growth' ? 'growth' : 'milkrun') };

  if (auth.role !== 'admin') throw E(403, '권한이 없습니다.');
  let mm;
  if (route === 'POST /api/admin/tasks') {
    const name = String(body.name || '').trim();
    if (!name || name.length > 20 || name === BREAK.name) throw E(400, '작업 이름을 확인하세요. (20자 이내, "휴게"는 기본 제공)');
    if (db.settings.tasks.length >= 30) throw E(400, '작업은 최대 30개까지 만들 수 있습니다.');
    if (db.settings.tasks.some(t => t.name === name)) throw E(409, '같은 이름의 작업이 이미 있습니다.');
    const kind = ['item', 'multi', 'memo', 'sub'].includes(body.kind) ? body.kind : '';
    const subs = kind === 'sub' ? [...new Set(String(body.subs || '').split(',').map(s => s.trim()).filter(Boolean))].slice(0, 10).map(s => s.slice(0, 20)) : [];
    if (kind === 'sub' && !subs.length) throw E(400, '세부 작업을 쉼표로 구분해 입력하세요. (예: 회의,사무업무)');
    db.settings.tasks.push(newTask(name, kind, subs)); await save(); return {};
  }
  if (route === 'POST /api/admin/items') { // 품목 목록 전체 교체. 한 줄에 품목 하나, 탭/쉼표 뒤는 코드(선택)
    const seen = new Set(), items = [];
    for (const line of String(body.text || '').split(/\r?\n/)) {
      const [n, c] = line.split(/\t|,/).map(s => s.trim()); if (!n) continue;
      const name = n.slice(0, 80), code = (c || '').slice(0, 40), key = name + '\u0000' + code; if (seen.has(key)) continue; seen.add(key);
      items.push({ id: 'i' + crypto.createHash('sha1').update(key).digest('hex').slice(0, 10), name, code });
      if (items.length > 5000) throw E(400, '품목은 최대 5000개까지 넣을 수 있습니다.');
    }
    db.items = items; await save(); return { count: items.length };
  }
  if ((mm = /^DELETE \/api\/admin\/tasks\/(\w+)$/.exec(route))) {
    db.settings.tasks = db.settings.tasks.filter(t => t.id !== mm[1]); await save(); return {}; // 지난 기록은 작업 이름이 남아 있어 그대로 보임
  }
  if (route === 'POST /api/admin/workers') {
    const name = String(body.name || '').trim(), wage = parseInt(body.wage, 10);
    if (!name || name.length > 20 || !validPin(body.pin) || !(wage > 0)) throw E(400, '이름, PIN(숫자 4~8자리), 시급을 확인하세요.');
    if (db.workers.some(w => w.name === name)) throw E(409, '같은 이름의 직원이 이미 있습니다.');
    db.workers.push({ id: 'w' + crypto.randomBytes(6).toString('hex'), name, wage, pin: hashPin(body.pin) });
    await save(); return {};
  }
  if ((mm = /^(PATCH|DELETE) \/api\/admin\/workers\/(\w+)$/.exec(route))) {
    const w = db.workers.find(x => x.id === mm[2]); if (!w) throw E(404, '직원을 찾을 수 없습니다.');
    if (mm[1] === 'DELETE') { const gone = db.records.filter(r => r.wid === w.id); db.workers = db.workers.filter(x => x !== w); db.records = db.records.filter(r => r.wid !== w.id); db.contracts = db.contracts.filter(c => c.wid !== w.id); for (const k of Object.keys(db.payments)) if (k.startsWith(w.id + '|')) delete db.payments[k]; await delPhotos(photoIdsOf(gone)); }
    else {
      if (body.pin != null) { if (!validPin(body.pin)) throw E(400, 'PIN은 숫자 4~8자리입니다.'); w.pin = hashPin(body.pin); }
      if (body.wage != null) { const x = parseInt(body.wage, 10); if (!(x > 0)) throw E(400, '시급을 확인하세요.'); w.wage = x; }
    }
    await save(); return {};
  }
  if (route === 'PUT /api/admin/milkruns') { // 밀크런·그로스 목록 등록 (OPS에서 옮겨 옴). type 별로 따로, 보낸 목록이 그 종류의 현재 목록 전체가 됨
    const type = body.type === 'growth' ? 'growth' : body.type === 'milkrun' ? 'milkrun' : null;
    if (!type) throw E(400, 'type 은 milkrun 또는 growth 여야 합니다.');
    const list = Array.isArray(body.runs) ? body.runs : null;
    if (!list || list.length > 200) throw E(400, `${RUN_TYPES[type]} 목록을 확인하세요.`);
    const runs = list.map(r => {
      const date = String(r.date || ''), center = String(r.center || '').trim().slice(0, 60), note = String(r.note || '').trim().slice(0, 200);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !center) throw E(400, '날짜와 센터를 확인하세요.');
      const items = (Array.isArray(r.items) ? r.items : []).slice(0, 40).map(x => ({ name: String(x.name || '').trim().slice(0, 80), code: String(x.code || '').trim().slice(0, 40), qty: Math.max(0, Math.min(1e6, parseInt(x.qty, 10) || 0)) })).filter(x => x.name);
      if (!items.length) throw E(400, `${center}: 품목이 없습니다.`);
      return { id: (type === 'growth' ? 'g' : 'm') + crypto.createHash('sha1').update(type + date + center + JSON.stringify(items)).digest('hex').slice(0, 10), type, date, center, note, items };
    });
    db.milkruns = db.milkruns.filter(r => (r.type || 'milkrun') !== type).concat(runs);
    db.runsAt[type] = Date.now(); await save(); return { type, count: runs.length };
  }
  if (route === 'POST /api/admin/run-shipped') { // 출고완료 표시/해제 → 헬퍼 선택 목록에서 빠짐
    const r = db.milkruns.find(x => x.id === body.id); if (!r) throw E(404, '목록에 없는 건입니다. 새로고침해 주세요.');
    if (body.shipped) db.runsShipped[runKey(r)] = Date.now(); else delete db.runsShipped[runKey(r)];
    const old = kstDate(Date.now() - 60 * 864e5); for (const k of Object.keys(db.runsShipped)) if (k.split('|')[1] < old) delete db.runsShipped[k];
    await save(); return { shipped: !!body.shipped };
  }
  if (route === 'DELETE /api/admin/milkruns') {
    const type = url.searchParams.get('type') === 'growth' ? 'growth' : 'milkrun';
    db.milkruns = db.milkruns.filter(r => (r.type || 'milkrun') !== type); db.runsAt[type] = Date.now(); await save(); return {};
  }
  if (route === 'PUT /api/admin/plan') { // 그 날짜 계획 저장
    const date = String(body.date || ''); if (!DATE_RE.test(date)) throw E(400, '날짜를 확인하세요.');
    const plan = cleanPlan(body.plan || {}, db.plans[date]);
    if (!plan.slots.length && !plan.note) delete db.plans[date]; else db.plans[date] = plan;
    const lim = kstDate(Date.now() - PLAN_KEEP_DAYS * 864e5); Object.keys(db.plans).forEach(d => { if (d < lim) delete db.plans[d]; }); // 오래된 계획 정리
    await save(); return { date, plan: planView(db.plans[date], auth, date) };
  }
  if (route === 'POST /api/admin/plan/copy') { // 다른 날 계획을 가져옴 (완료 표시는 빼고). 가져올 날이 비어 있을 때만
    const from = String(body.from || ''), to = String(body.to || '');
    if (!DATE_RE.test(from) || !DATE_RE.test(to)) throw E(400, '날짜를 확인하세요.');
    if (!db.plans[from] || !db.plans[from].slots.length) throw E(404, `${from} 에는 복사할 계획이 없습니다.`);
    if (db.plans[to] && db.plans[to].slots.length) throw E(409, '그 날짜에는 이미 계획이 있습니다.');
    const src = JSON.parse(JSON.stringify(db.plans[from]));
    src.slots.forEach(sl => { sl.id = 's' + hex(4); sl.avail = {}; sl.items.forEach(it => { it.id = 'q' + hex(4); it.done = null; }); }); // 가용 시간 수정은 그날 사정이라 가져오지 않음
    db.plans[to] = { note: '', slots: src.slots }; await save(); return { date: to, plan: planView(db.plans[to], auth, to) };
  }
  if (route === 'POST /api/admin/plan/done') { // 관리자가 완료 표시를 켜거나 끔
    const it = ((db.plans[String(body.date || '')] || { slots: [] }).slots).flatMap(sl => sl.items).find(x => x.id === body.itemId);
    if (!it) throw E(404, '업무를 찾을 수 없습니다.');
    it.done = body.done ? (it.done || { at: Date.now(), by: 'admin' }) : null; await save(); return {};
  }
  if (route === 'PUT /api/admin/breakrule') { // 휴게 자동 차감 규칙 (두 단계)
    const r = Array.isArray(body.rule) ? body.rule.slice(0, 2).map(x => ({ h: Number(x.h), m: Math.round(Number(x.m)) })) : [];
    if (r.length !== 2 || r.some(x => !(x.h >= 1 && x.h <= 24) || !(x.m >= 0 && x.m <= 240))) throw E(400, '시간(1~24)과 분(0~240)을 확인해 주세요.');
    if (!(r[1].h > r[0].h)) throw E(400, '두 번째 기준 시간이 첫 번째보다 커야 해요.');
    db.settings.breakRule = r; await save(); return { rule: r };
  }
  if (route === 'PUT /api/admin/locations') { // 품목 위치 전체 교체. 한 줄에 '품목이름 [탭] 위치'
    const L = {};
    for (const line of String(body.text || '').split(/\r?\n/)) {
      const i = line.indexOf('\t'); if (i < 0) continue;
      const n = line.slice(0, i).trim().slice(0, 80), p = line.slice(i + 1).trim().slice(0, 60);
      if (n && p) L[n] = p;
      if (Object.keys(L).length > 5000) throw E(400, '품목 위치는 최대 5000개까지 넣을 수 있습니다.');
    }
    db.settings.locs = L; await save(); return { count: Object.keys(L).length };
  }
  if (route === 'POST /api/admin/pay') { // 헬퍼 주별 결제완료 체크 (실제 송금은 관리자가 직접 하고 여기서는 표시만)
    const w = db.workers.find(x => x.id === body.wid); if (!w) throw E(404, '헬퍼를 찾을 수 없습니다.');
    const week = String(body.week || ''); if (!/^\d{4}-\d{2}-\d{2}$/.test(week) || Number.isNaN(Date.parse(week))) throw E(400, '주를 확인해 주세요.');
    const key = w.id + '|' + week;
    if (body.paid) { const amount = Math.round(Number(body.amount)); if (!(amount >= 0 && amount <= 1e9)) throw E(400, '금액을 확인해 주세요.'); db.payments[key] = { at: Date.now(), amount }; }
    else delete db.payments[key];
    await save(); return { payments: db.payments };
  }
  if (route === 'POST /api/admin/signature') { // 관리자(감독자) 서명 등록: 이후 헬퍼가 서명할 때 자동으로 같이 찍힘
    if (body.clear) { delete db.settings.adminSig; await save(); return { ok: true }; }
    if (!sigOk(body.sig)) throw E(400, '서명을 해 주세요.');
    db.settings.adminSig = body.sig; await save(); return { ok: true };
  }
  if ((mm = /^GET \/api\/admin\/contract\/(\w+)$/.exec(route))) { const c = contractOf(mm[1]); if (!c) throw E(404, '서명한 계약서가 없습니다.'); return { contract: contractView(c), tpl: { ...CONTRACT } }; }
  if ((mm = /^POST \/api\/admin\/contract\/(\w+)\/countersign$/.exec(route))) { // 이미 서명된 계약서에 관리자 서명 추가
    const c = contractOf(mm[1]); if (!c) throw E(404, '서명한 계약서가 없습니다.');
    if (!db.settings.adminSig) throw E(400, '먼저 설정 탭에서 관리자 서명을 등록해 주세요.');
    c.adminSig = db.settings.adminSig; c.adminAt = Date.now(); await save(); return { ok: true };
  }
  if (route === 'PUT /api/admin/workstd') { // 작업 기준(수량 1당 분). 비우거나 0이면 기준 없음
    const std = {}; for (const [k, v] of Object.entries(body.std && typeof body.std === 'object' ? body.std : {})) {
      const n = Number(v); if (String(k).length > 30) continue; if (String(v).trim() === '' || !(n > 0)) continue; std[k] = Math.min(600, Math.round(n * 100) / 100);
    }
    db.settings.workStd = std; await save(); return { std };
  }
  if (route === 'GET /api/admin/push/key') return { publicKey: db.settings.vapid.publicKey, count: db.pushSubs.length };
  if (route === 'POST /api/admin/push/subscribe') { // 이 기기에서 알림 받기
    const s = body.subscription, k = s && s.keys;
    if (!s || typeof s.endpoint !== 'string' || !/^https:\/\//.test(s.endpoint) || s.endpoint.length > 600 || !k || typeof k.p256dh !== 'string' || typeof k.auth !== 'string') throw E(400, '알림 정보가 올바르지 않습니다.');
    db.pushSubs = db.pushSubs.filter(x => x.endpoint !== s.endpoint);
    db.pushSubs.push({ endpoint: s.endpoint, keys: { p256dh: k.p256dh, auth: k.auth } });
    if (db.pushSubs.length > 10) db.pushSubs = db.pushSubs.slice(-10); // 기기는 최대 10대
    await save(); return { count: db.pushSubs.length };
  }
  if (route === 'POST /api/admin/push/unsubscribe') { db.pushSubs = db.pushSubs.filter(x => x.endpoint !== body.endpoint); await save(); return { count: db.pushSubs.length }; }
  if (route === 'POST /api/admin/push/test') return { sent: await sendPush({ title: '🔔 봄펀치 알림 테스트', body: '이 알림이 보이면 새 알바 지원도 이렇게 알려드려요.', tab: 'apps' }) };
  if (route === 'PUT /api/admin/recruit') { // 모집 공고
    const r = db.settings.recruit;
    if (body.open != null) r.open = !!body.open;
    if (body.title != null) r.title = String(body.title).trim().slice(0, 40) || r.title;
    if (body.desc != null) r.desc = String(body.desc).trim().slice(0, 300);
    await save(); return {};
  }
  if ((mm = /^(PATCH|DELETE) \/api\/admin\/applications\/(\w+)$/.exec(route))) {
    const a = db.applications.find(x => x.id === mm[2]); if (!a) throw E(404, '지원 내역을 찾을 수 없습니다.');
    if (mm[1] === 'DELETE') db.applications = db.applications.filter(x => x !== a);
    else { if (!APP_STATUS.includes(body.status)) throw E(400, '상태를 확인하세요.'); a.status = body.status; }
    await save(); return {};
  }
  if (route === 'POST /api/admin/records') { // 누락된 기록 수동 입력
    const w = db.workers.find(x => x.id === body.wid); if (!w) throw E(404, '직원을 선택하세요.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(body.date) || !/^\d{2}:\d{2}$/.test(body.in) || !/^\d{2}:\d{2}$/.test(body.out)) throw E(400, '날짜와 시간을 확인하세요.');
    const a = Date.parse(`${body.date}T${body.in}:00+09:00`); let b = Date.parse(`${body.date}T${body.out}:00+09:00`);
    if (isNaN(a) || isNaN(b)) throw E(400, '날짜와 시간을 확인하세요.'); if (b <= a) b += 86400e3;
    db.records.push({ id: 'r' + crypto.randomBytes(6).toString('hex'), wid: w.id, date: body.date, in: a, out: b, inLoc: null, outLoc: null, manual: true, segments: [] });
    await save(); return {};
  }
  if (route === 'POST /api/admin/records/delete') { // 여러 기록 한 번에 삭제
    const ids = new Set((Array.isArray(body.ids) ? body.ids : []).map(String));
    if (!ids.size || ids.size > 5000) throw E(400, '삭제할 기록을 골라 주세요.');
    const gone = db.records.filter(r => ids.has(r.id));
    db.records = db.records.filter(r => !ids.has(r.id)); await save(); await delPhotos(photoIdsOf(gone)); return { count: gone.length };
  }
  if ((mm = /^DELETE \/api\/admin\/records\/(\w+)$/.exec(route))) {
    const gone = db.records.filter(r => r.id === mm[1]);
    db.records = db.records.filter(r => r.id !== mm[1]); await save(); await delPhotos(photoIdsOf(gone)); return {}; // 기록의 사진도 함께 지움
  }
  if (route === 'PUT /api/admin/settings') {
    const s = db.settings;
    if (body.name != null) s.name = String(body.name).trim().slice(0, 30) || '봄찬';
    if (body.radius != null) s.radius = Math.max(20, Math.min(5000, parseInt(body.radius, 10) || 150));
    if (body.minWage != null) s.minWage = parseInt(body.minWage, 10) || s.minWage;
    if (body.adminPin) { if (!validPin(body.adminPin)) throw E(400, '관리자 PIN은 숫자 4~8자리입니다.'); s.adminPin = hashPin(body.adminPin); }
    if (body.lat != null && body.lng != null && isFinite(body.lat) && isFinite(body.lng)) { s.lat = Number(body.lat); s.lng = Number(body.lng); }
    await save(); return {};
  }
  throw E(404, 'not found');
}

/* ---------- HTTP ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.css': 'text/css' };
function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname); if (p === '/') p = '/index.html';
  const f = path.join(PUBLIC, path.normalize(p));
  if (!f.startsWith(PUBLIC + path.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) { res.writeHead(404); return res.end('Not found'); }
  const ext = path.extname(f), headers = { 'content-type': TYPES[ext] || 'application/octet-stream', 'cache-control': (p === '/sw.js' || p.endsWith('.html')) ? 'no-cache' : 'public, max-age=300' };
  if (TYPES[ext] && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) { // 글자 파일은 압축해서 보내 폰에서 더 빨리 받게 함
    res.writeHead(200, { ...headers, 'content-encoding': 'gzip', vary: 'Accept-Encoding' });
    return fs.createReadStream(f).pipe(zlib.createGzip()).pipe(res);
  }
  res.writeHead(200, headers);
  fs.createReadStream(f).pipe(res);
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('x-content-type-options', 'nosniff');
  if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url);
  const send = (c, o) => { res.writeHead(c, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); res.end(JSON.stringify(o)); };
  try {
    const isPhoto = req.method === 'POST' && url.pathname === '/api/photos'; // 사진은 본문이 파일 그대로이고 더 큼
    const chunks = []; let size = 0;
    for await (const c of req) { size += c.length; if (size > (isPhoto ? PHOTO_MAX : 1e5)) throw E(413, isPhoto ? '사진이 너무 큽니다.' : '요청이 너무 큽니다.'); chunks.push(c); }
    const raw = Buffer.concat(chunks);
    let body = {}; if (!isPhoto && raw.length) { try { body = JSON.parse(raw.toString('utf8')); } catch { throw E(400, '잘못된 요청입니다.'); } }
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
    const out = await api(req, url, body, ip, raw);
    if (out && out.__file) { res.writeHead(200, { 'content-type': out.__file.mime, 'cache-control': 'private, max-age=86400' }); return res.end(out.__file.data); }
    send(200, out);
  } catch (e) {
    if (!e.status) console.error(e);
    if (e.status === 413) res.setHeader('connection', 'close'); // 다 받지 않은 본문이 남은 연결은 다시 쓰지 않게
    send(e.status || 500, { error: e.status ? e.message : '서버 오류가 발생했습니다.' });
  }
});
loadDb().then(() => {
  server.listen(PORT, () => console.log('bompunch on :' + PORT, pool ? '(postgres)' : '(file)'));
  const tidy = () => purgePhotos().catch(e => console.error('photo purge failed', e.message));
  const sweep = () => closeStale().then(n => { if (n) console.log('auto-closed', n, 'stale records'); }).catch(e => console.error('auto close failed', e.message));
  sweep(); setInterval(sweep, 5 * 60e3); // 퇴근 안 찍은 기록은 5분마다 확인해서 자동 마감
  tidy(); setInterval(tidy, 6 * 3600e3); // 90일 지난 사진은 6시간마다 정리
})
  .catch(e => { console.error(e); process.exit(1); });
