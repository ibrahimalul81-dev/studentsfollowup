/* Al-Yasin · Students Follow-up — shared helpers (encryption + formatting).
   Each student's report is encrypted with a key derived from that student's private code.
   The teacher's full copy is encrypted with the teacher's password. */
const AY = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const ALPH = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const STUDENT_ITER = 100000, TEACHER_ITER = 250000;
  const REPO_FALLBACK = { owner: "ibrahimalul81-dev", repo: "studentsfollowup", branch: "main" };

  const b64 = buf => { const b = new Uint8Array(buf); let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("");

  const normCode = c => (c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  function newCode(){
    const r = crypto.getRandomValues(new Uint8Array(8)); let s = "";
    for (const x of r) s += ALPH[x % ALPH.length];
    return s.slice(0, 4) + "-" + s.slice(4);
  }

  async function studentKey(code){
    const base = await crypto.subtle.importKey("raw", enc.encode(normCode(code)), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({name: "PBKDF2", salt: enc.encode("al-yasin-followup-v1"), iterations: STUDENT_ITER, hash: "SHA-256"}, base, 384);
    const key = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
    return { id: hex(bits.slice(32, 48)), key };
  }
  async function passKey(pw, saltB64, iter){
    const base = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({name: "PBKDF2", salt: unb64(saltB64), iterations: iter || TEACHER_ITER, hash: "SHA-256"}, base, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  }
  async function seal(key, obj){
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, enc.encode(JSON.stringify(obj)));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function open(key, box){
    const pt = await crypto.subtle.decrypt({name: "AES-GCM", iv: unb64(box.iv)}, key, unb64(box.ct));
    return JSON.parse(dec.decode(pt));
  }
  const newSalt = () => b64(crypto.getRandomValues(new Uint8Array(16)));

  function repo(){
    const h = location.hostname, seg = location.pathname.split("/").filter(Boolean);
    if (/\.github\.io$/i.test(h)) return { owner: h.split(".")[0], repo: seg[0] || h, branch: REPO_FALLBACK.branch };
    return REPO_FALLBACK;
  }
  async function fetchData(){
    const res = await fetch("data.json?t=" + Date.now(), {cache: "no-store"});
    if (!res.ok) throw new Error("data " + res.status);
    return res.json();
  }

  const STATUS = { present: "حاضر", absent: "غائب", late: "متأخر", excused: "غياب بعذر" };
  const KINDS = { exam: "اختبار", quiz: "اختبار قصير", homework: "واجب", project: "مشروع", participation: "مشاركة" };
  const GRADES = { "10": "Grade 10 · الصف العاشر", "11": "Grade 11 · الصف الحادي عشر", "12": "Grade 12 · الصف الثاني عشر" };

  const today = () => { const d = new Date(); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 10); };
  function fmtDate(iso, opts){
    if (!iso) return "";
    try { return new Date(iso + (iso.length === 10 ? "T12:00:00" : "")).toLocaleDateString("ar", opts || {weekday: "short", day: "numeric", month: "long"}); } catch(e){ return iso; }
  }
  const pct = (a, b) => b ? Math.round(a / b * 100) : 0;

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  function toast(msg){
    let t = document.getElementById("toast");
    if (!t){ t = el("div", "toast"); t.id = "toast"; t.append(el("span")); document.body.append(t); }
    t.firstChild.textContent = msg; t.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => { t.hidden = true; }, 2600);
  }

  return { normCode, newCode, studentKey, passKey, seal, open, newSalt, repo, fetchData, STATUS, KINDS, GRADES, today, fmtDate, pct, el, toast, TEACHER_ITER };
})();
