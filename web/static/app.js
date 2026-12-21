'use strict';

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ================= Lossless Byte <-> Text Codec =================
 * Pure UTF-8 text requests use native UTF-8 so Unicode (e.g. Turkish ğüşiöç) works naturally.
 * Binary requests (file uploads: PNG/JPEG/PDF/ZIP, NUL bytes, hex edits) use a 256-entry
 * 1-to-1 reversible BMP mapping immune to HTML <textarea> CRLF/control normalization,
 * displaying the full binary body inline (‰PNG, ÿØÿà, ␀, ␍) just like Burp Repeater.
 */
const utf8Enc = new TextEncoder();
const utf8DecFatal = new TextDecoder('utf-8', { fatal: true });
const utf8DecLoose = new TextDecoder('utf-8');

const CP1252_80_9F = [
    0x20AC, 0x2591, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x2592, 0x017D, 0x2593,
    0x2588, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x2580, 0x017E, 0x0178
];
const B2C = new Array(256);
const C2B = new Map();
for (let b = 0; b < 256; b++) {
    let cp;
    if (b === 0x09 || b === 0x0A) cp = b;
    else if (b < 0x20) cp = 0x2400 + b;          // ␀..␟ (0x0D -> ␍ so textarea never strips CR)
    else if (b < 0x7F) cp = b;                   // printable ASCII
    else if (b === 0x7F) cp = 0x2421;            // ␡
    else if (b < 0xA0) cp = CP1252_80_9F[b - 0x80];
    else if (b === 0xA0) cp = 0x2423;            // ␣ visible NBSP
    else if (b === 0xAD) cp = 0x2584;            // ▄ visible soft-hyphen (avoids zero-width caret drift)
    else cp = b;                                 // Latin-1 printable
    const ch = String.fromCharCode(cp);
    B2C[b] = ch;
    C2B.set(cp, b);
}

function isCleanTextBytes(u8) {
    for (let i = 0; i < u8.length; i++) {
        const b = u8[i];
        if (b === 0x09 || b === 0x0A) continue;
        if (b === 0x0D) {
            if (i + 1 < u8.length && u8[i + 1] === 0x0A) continue;
            return false; // lone CR: preserve via binary-safe mode
        }
        if (b < 0x20 || b === 0x7F) return false;
    }
    try { utf8DecFatal.decode(u8); return true; }
    catch { return false; }
}

function bytesToSafeText(u8) {
    const chunks = [];
    let s = '';
    for (let i = 0; i < u8.length; i++) {
        s += B2C[u8[i]];
        if (s.length >= 32768) { chunks.push(s); s = ''; }
    }
    if (s) chunks.push(s);
    return chunks.join('');
}

function safeTextToBytes(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
        const cp = str.charCodeAt(i);
        const mapped = C2B.get(cp);
        if (mapped !== undefined) out.push(mapped);
        else {
            const ch = String.fromCodePoint(str.codePointAt(i));
            if (ch.length === 2) i++;
            const enc = utf8Enc.encode(ch);
            for (let k = 0; k < enc.length; k++) out.push(enc[k]);
        }
    }
    return new Uint8Array(out);
}

function textModeBytesFromTextarea(str) {
    // Convert HTTP header lines (before \n\n) to standard \r\n; keep body UTF-8 bytes intact
    const idx = str.indexOf('\n\n');
    if (idx < 0) return utf8Enc.encode(str.replace(/\r?\n/g, '\r\n'));
    const head = str.slice(0, idx).replace(/\r?\n/g, '\r\n') + '\r\n\r\n';
    const body = str.slice(idx + 2);
    return utf8Enc.encode(head + body);
}

function u8ToB64(u8) {
    let bin = '';
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
        bin += String.fromCharCode.apply(null, u8.subarray(i, i + step));
    }
    return btoa(bin);
}

function b64ToU8(b64) {
    if (!b64) return new Uint8Array(0);
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
}

function findHeaderEnd(u8) {
    for (let i = 0; i < u8.length; i++) {
        if (u8[i] === 0x0A) {
            if (i + 1 < u8.length && u8[i + 1] === 0x0A) return i + 2;
            if (i + 2 < u8.length && u8[i + 1] === 0x0D && u8[i + 2] === 0x0A) return i + 3;
        }
    }
    return -1;
}

/* ================= Global State ================= */
const UNSAVED_KEY = '__unsaved__';
const AUTO_IMPORT_RE = /^\s*(?:#[^\n]*\n\s*)*(?:(?:\$|PS\s+[^>]*>|>)\s*)?(?:curl(?:\.exe)?\b|(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+)/i;

let saved = [], selId = null;
const sessions = new Map();    // saved.id (or UNSAVED_KEY) -> { hist: [], cur: -1, seq: 0, inflight: 0, draft: {...} }
let totalInflight = 0;
let addingCurl = false;
let reqMode = 'raw';           // 'raw' | 'hex'
let view = 'pretty';           // 'pretty' | 'raw' | 'headers' | 'hex' | 'render'
let reqBytes = new Uint8Array(0);
let reqIsBinary = false;
let pendingUploadFiles = [];

// Text search state
let reqSearchHits = [], reqSearchIdx = -1;
let respSearchHits = [], respSearchIdx = -1;

/* ================= API & Toast ================= */
async function api(path, opt = {}) {
    const r = await fetch('/api/' + path, { cache: 'no-store', ...opt, headers: { 'Content-Type': 'application/json', 'X-Curlp': '1' } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
}
const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body) });

let toastTimer;
function toast(msg, bad) {
    const t = $('toast');
    t.textContent = msg; t.className = 'toast show' + (bad ? ' bad' : '');
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.className = 'toast', 3500);
}

function setTheme(t) {
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem('curlp-theme', t); } catch { /* ignore */ }
}

const sCls = c => c >= 500 ? 's5' : c >= 400 ? 's4' : c >= 300 ? 's3' : c >= 200 ? 's2' : 's1';
const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB';

/* ================= Syntax Highlighting (JSON, XML/HTML, Form, Multipart, Control chars) ================= */
const CTL_RE = /[\u2400-\u241f\u2421\u2423]/g;
const hlCtl = s => esc(s).replace(CTL_RE, '<span class="t-ctl">$&</span>');

const JSON_RE = /"(?:\\.|[^"\\\n])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
function jsonHL(s) {
    let out = '', last = 0, m;
    JSON_RE.lastIndex = 0;
    while ((m = JSON_RE.exec(s))) {
        out += esc(s.slice(last, m.index));
        const tok = m[0];
        if (m[1]) out += `<span class="j-k">${esc(tok.slice(0, tok.length - m[1].length))}</span>${esc(m[1])}`;
        else out += `<span class="${tok[0] === '"' ? 'j-s' : tok === 'null' ? 'j-n' : /^(true|false)$/.test(tok) ? 'j-b' : 'j-d'}">${esc(tok)}</span>`;
        last = m.index + tok.length;
    }
    return out + esc(s.slice(last));
}

const TAG_RE = /<!--[\s\S]*?-->|<\/?[A-Za-z][\w:.-]*(?:"[^"]*"|'[^']*'|[^'">])*>|<![A-Za-z][^>]*>|<\?[\s\S]*?\?>/g;
function xmlHL(s) {
    let out = '', last = 0, m;
    TAG_RE.lastIndex = 0;
    while ((m = TAG_RE.exec(s))) {
        out += esc(s.slice(last, m.index)); last = m.index + m[0].length;
        const t = m[0];
        if (t.startsWith('<!--')) { out += `<span class="x-c">${esc(t)}</span>`; continue; }
        const p = /^(<\/?)([^\s/>]+)([\s\S]*?)(\/?>)$/.exec(t);
        if (!p) { out += esc(t); continue; }
        const attrs = esc(p[3]).replace(/([\w:.-]+)(=)(&quot;.*?&quot;|&#39;.*?&#39;)/g, '<span class="x-a">$1</span>$2<span class="x-v">$3</span>');
        out += `<span class="x-p">${esc(p[1])}</span><span class="x-t">${esc(p[2])}</span>${attrs}<span class="x-p">${esc(p[4])}</span>`;
    }
    return out + esc(s.slice(last));
}

function formHL(s) {
    return s.split('&').map(p => {
        const k = p.indexOf('=');
        return k < 0 ? hlCtl(p) : `<span class="t-hn">${hlCtl(p.slice(0, k))}</span><span class="t-pu">=</span><span class="j-s">${hlCtl(p.slice(k + 1))}</span>`;
    }).join('<span class="t-pu">&amp;</span>');
}

function multipartHL(body, boundary) {
    const marker = '--' + boundary;
    return body.split('\n').map(line => {
        const clean = line.endsWith('\u240d') ? line.slice(0, -1) : line;
        const cr = line.endsWith('\u240d') ? '<span class="t-ctl">\u240d</span>' : '';
        if (clean === marker || clean === marker + '--') {
            return `<span class="t-bnd">${esc(clean)}</span>${cr}`;
        }
        if (/^(Content-Disposition|Content-Type|Content-Transfer-Encoding)\s*:/i.test(clean)) {
            const k = clean.indexOf(':');
            const hval = esc(clean.slice(k + 1)).replace(/\b(name|filename)=(&quot;.*?&quot;)/g, '<span class="x-a">$1</span>=<span class="j-s">$2</span>');
            return `<span class="t-hn">${esc(clean.slice(0, k))}</span><span class="t-pu">:</span><span class="t-hv">${hval}</span>${cr}`;
        }
        return hlCtl(line);
    }).join('\n');
}

function prettyJson(s) {
    JSON.parse(s);
    let out = '', ind = 0, inStr = false, bs = false;
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (inStr) { out += c; if (bs) bs = false; else if (c === '\\') bs = true; else if (c === '"') inStr = false; continue; }
        if (/\s/.test(c)) continue;
        if (c === '"') { inStr = true; out += c; }
        else if (c === '{' || c === '[') {
            let j = i + 1; while (j < s.length && /\s/.test(s[j])) j++;
            if (s[j] === (c === '{' ? '}' : ']')) { out += c + s[j]; i = j; }
            else { ind++; out += c + '\n' + '  '.repeat(ind); }
        }
        else if (c === '}' || c === ']') { ind--; out += '\n' + '  '.repeat(ind) + c; }
        else if (c === ',') out += ',\n' + '  '.repeat(ind);
        else if (c === ':') out += ': ';
        else out += c;
    }
    return out;
}

const looksJson = s => /^\s*[\[{]/.test(s) && s.length < 300000;
const hdrHL = (n, v) => `<span class="t-hn">${esc(n)}</span><span class="t-pu">:</span> <span class="t-hv">${esc(v)}</span>`;

function splitEditorHeadBody(text) {
    const m = /\u240d?\n\u240d?\n/.exec(text);
    if (!m) return { head: text, sep: '', body: '' };
    return { head: text.slice(0, m.index), sep: m[0], body: text.slice(m.index + m[0].length) };
}

function hlRequest(text) {
    const { head, sep, body } = splitEditorHeadBody(text);
    const lines = head.split('\n'), first = lines.shift() ?? '';
    const fClean = first.endsWith('\u240d') ? first.slice(0, -1) : first;
    const fCr = first.endsWith('\u240d') ? '<span class="t-ctl">\u240d</span>' : '';
    const m = /^(\S+)(\s+)(\S+)(.*)$/.exec(fClean);
    let out = (m ? `<span class="t-m">${esc(m[1])}</span>${m[2]}<span class="t-p">${esc(m[3])}</span><span class="t-v">${esc(m[4])}</span>` : hlCtl(fClean)) + fCr;
    out += lines.map(l => {
        const clean = l.endsWith('\u240d') ? l.slice(0, -1) : l;
        const cr = l.endsWith('\u240d') ? '<span class="t-ctl">\u240d</span>' : '';
        const k = clean.indexOf(':');
        return '\n' + (k > 0 ? `<span class="t-hn">${esc(clean.slice(0, k))}</span><span class="t-pu">:</span><span class="t-hv">${hlCtl(clean.slice(k + 1))}</span>${cr}` : hlCtl(clean) + cr);
    }).join('');

    if (!sep) return out;
    out += hlCtl(sep);

    const mpMatch = /^content-type:\s*multipart\/[^;\n]+;\s*boundary=["']?([^"';\s\u240d]+)/im.exec(head);
    if (mpMatch && body.length < 600000) return out + multipartHL(body, mpMatch[1]);
    if (body.length < 300000) {
        if (looksJson(body)) return out + jsonHL(body);
        if (/^content-type:\s*application\/x-www-form-urlencoded/im.test(head)) return out + formHL(body);
        if (/^\s*</.test(body)) return out + xmlHL(body);
    }
    return out + hlCtl(body);
}

/* ================= Virtualized Hex Widget (Editable for Request, Read-Only for Response) ================= */
const ROW_H = 21;
const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

function parseHexInput(str) {
    const clean = str.replace(/0x|\\x|[,;\s\r\n]/gi, '');
    if (!clean || clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
}

function formatBytesForCopy(u8, fmt) {
    if (!u8 || !u8.length) return '';
    switch (fmt) {
        case 'hex': return Array.from(u8, b => HEX_LUT[b]).join(' ');
        case 'rawhex': return Array.from(u8, b => HEX_LUT[b]).join('');
        case 'ascii': return utf8DecLoose.decode(u8);
        case 'b64': return u8ToB64(u8);
        case 'esc': return Array.from(u8, b => '\\x' + HEX_LUT[b]).join('');
        case 'c': return Array.from(u8, b => '0x' + HEX_LUT[b]).join(', ');
        default: return Array.from(u8, b => HEX_LUT[b]).join(' ');
    }
}

class HexWidget {
    constructor(cfg) {
        this.readonly = !!cfg.readonly;
        this.vp = $(cfg.vpId);
        this.spacer = $(cfg.spacerId);
        this.rowsEl = $(cfg.rowsId);
        this.onEdit = cfg.onEdit || (() => {});
        this.onStatus = cfg.onStatus || (() => {});

        this.bytes = new Uint8Array(0);
        this.baseline = new Uint8Array(0);
        this.headEnd = -1;
        this.cursor = 0;
        this.anchor = 0;
        this.col = 'hex';     // 'hex' | 'asc'
        this.nibble = 0;      // 0 (high) | 1 (low)
        this.insertMode = false;
        this.dragging = false;

        this.undoStack = [];
        this.redoStack = [];
        this.hits = [];       // [{start, len}]
        this.hitIdx = -1;

        this._bind();
    }

    setBytes(u8, { resetHistory = false, keepCursor = false } = {}) {
        this.bytes = new Uint8Array(u8);
        this.headEnd = findHeaderEnd(this.bytes);
        if (resetHistory) {
            this.baseline = new Uint8Array(u8);
            this.undoStack = [];
            this.redoStack = [];
        }
        const maxPos = Math.max(0, this.readonly ? this.bytes.length - 1 : this.bytes.length);
        if (!keepCursor) {
            this.cursor = 0;
            this.anchor = 0;
        } else {
            this.cursor = Math.min(this.cursor, maxPos);
            this.anchor = Math.min(this.anchor, maxPos);
        }
        this.nibble = 0;
        this._layout();
        this.render();
        this.onStatus();
    }

    selRange() {
        if (!this.bytes.length) return [0, -1];
        const a = Math.min(this.anchor, this.cursor);
        const b = Math.min(this.bytes.length - 1, Math.max(this.anchor, this.cursor));
        return a <= b ? [a, b] : [0, -1];
    }

    selectedOrAllBytes() {
        if (!this.bytes.length) return new Uint8Array(0);
        const [a, b] = this.selRange();
        if (a < b) return this.bytes.slice(a, b + 1);
        return this.bytes;
    }

    selectedBytesStrict() {
        if (!this.bytes.length) return new Uint8Array(0);
        const [a, b] = this.selRange();
        return a <= b ? this.bytes.slice(a, b + 1) : new Uint8Array(0);
    }

    pushUndo() {
        this.undoStack.push({ bytes: new Uint8Array(this.bytes), cursor: this.cursor, anchor: this.anchor });
        if (this.undoStack.length > 80) this.undoStack.shift();
        this.redoStack = [];
    }

    undo() {
        if (this.readonly || !this.undoStack.length) return;
        this.redoStack.push({ bytes: new Uint8Array(this.bytes), cursor: this.cursor, anchor: this.anchor });
        const st = this.undoStack.pop();
        this.bytes = st.bytes;
        this.headEnd = findHeaderEnd(this.bytes);
        this.cursor = st.cursor;
        this.anchor = st.anchor;
        this.nibble = 0;
        this._layout();
        this.scrollToCursor();
        this.render();
        this.onEdit(this.bytes);
        this.onStatus();
    }

    redo() {
        if (this.readonly || !this.redoStack.length) return;
        this.undoStack.push({ bytes: new Uint8Array(this.bytes), cursor: this.cursor, anchor: this.anchor });
        const st = this.redoStack.pop();
        this.bytes = st.bytes;
        this.headEnd = findHeaderEnd(this.bytes);
        this.cursor = st.cursor;
        this.anchor = st.anchor;
        this.nibble = 0;
        this._layout();
        this.scrollToCursor();
        this.render();
        this.onEdit(this.bytes);
        this.onStatus();
    }

    _commitEdit(nextBytes, nextCursor, nextAnchor = nextCursor) {
        this.bytes = nextBytes;
        this.headEnd = findHeaderEnd(this.bytes);
        const maxPos = Math.max(0, this.bytes.length);
        this.cursor = Math.max(0, Math.min(maxPos, nextCursor));
        this.anchor = Math.max(0, Math.min(maxPos, nextAnchor));
        this._layout();
        this.scrollToCursor();
        this.render();
        this.onEdit(this.bytes);
        this.onStatus();
    }

    insertBytesAtCursor(ins) {
        if (this.readonly || !ins || !ins.length) return;
        this.pushUndo();
        const pos = Math.min(this.cursor, this.bytes.length);
        const out = new Uint8Array(this.bytes.length + ins.length);
        out.set(this.bytes.subarray(0, pos), 0);
        out.set(ins, pos);
        out.set(this.bytes.subarray(pos), pos + ins.length);
        this.nibble = 0;
        this._commitEdit(out, pos + ins.length);
    }

    overwriteOrInsertSeq(seq) {
        if (this.readonly || !seq || !seq.length) return;
        const [a, b] = this.selRange();
        const hasRange = a < b;
        this.pushUndo();
        if (this.insertMode || hasRange || this.cursor >= this.bytes.length) {
            const delStart = hasRange ? a : Math.min(this.cursor, this.bytes.length);
            const delEnd = hasRange ? b + 1 : delStart;
            const out = new Uint8Array(this.bytes.length - (delEnd - delStart) + seq.length);
            out.set(this.bytes.subarray(0, delStart), 0);
            out.set(seq, delStart);
            out.set(this.bytes.subarray(delEnd), delStart + seq.length);
            this.nibble = 0;
            this._commitEdit(out, delStart + seq.length);
        } else {
            const endLen = Math.max(this.bytes.length, this.cursor + seq.length);
            const out = new Uint8Array(endLen);
            out.set(this.bytes, 0);
            out.set(seq, this.cursor);
            this.nibble = 0;
            this._commitEdit(out, this.cursor + seq.length);
        }
    }

    fillSelection(byteVal) {
        if (this.readonly || !this.bytes.length) return;
        const [a, b] = this.selRange();
        if (a > b) return;
        this.pushUndo();
        const out = new Uint8Array(this.bytes);
        for (let i = a; i <= b; i++) out[i] = byteVal & 0xff;
        this.nibble = 0;
        this._commitEdit(out, b, a);
    }

    deleteSelection(backwards = false) {
        if (this.readonly || !this.bytes.length) return;
        const [a, b] = this.selRange();
        let delStart = a, delEnd = b + 1;
        if (a === b) {
            if (backwards) {
                if (this.cursor <= 0) return;
                delStart = this.cursor - 1;
                delEnd = this.cursor;
            } else {
                if (this.cursor >= this.bytes.length) return;
                delStart = this.cursor;
                delEnd = this.cursor + 1;
            }
        }
        this.pushUndo();
        const out = new Uint8Array(this.bytes.length - (delEnd - delStart));
        out.set(this.bytes.subarray(0, delStart), 0);
        out.set(this.bytes.subarray(delEnd), delStart);
        this.nibble = 0;
        this._commitEdit(out, delStart);
    }

    search(query, mode) {
        this.hits = [];
        this.hitIdx = -1;
        const q = query.trim();
        if (!q || !this.bytes.length) { this.render(); return { total: 0, cur: 0 }; }
        let needle;
        if (mode === 'hex') {
            needle = parseHexInput(q);
            if (!needle || !needle.length) { this.render(); return { total: 0, cur: 0, invalid: true }; }
        } else {
            needle = utf8Enc.encode(query);
        }
        const hay = this.bytes;
        const nLen = needle.length;
        const lowerAscii = mode !== 'hex';
        for (let i = 0; i <= hay.length - nLen; i++) {
            let ok = true;
            for (let k = 0; k < nLen; k++) {
                let hb = hay[i + k], nb = needle[k];
                if (lowerAscii && hb >= 65 && hb <= 90) hb += 32;
                if (lowerAscii && nb >= 65 && nb <= 90) nb += 32;
                if (hb !== nb) { ok = false; break; }
            }
            if (ok) {
                this.hits.push({ start: i, len: nLen });
                if (this.hits.length >= 5000) break;
            }
        }
        if (this.hits.length) {
            this.hitIdx = 0;
            this._focusHit(0);
        } else {
            this.render();
        }
        return { total: this.hits.length, cur: this.hits.length ? 1 : 0 };
    }

    stepHit(dir) {
        if (!this.hits.length) return { total: 0, cur: 0 };
        this.hitIdx = (this.hitIdx + dir + this.hits.length) % this.hits.length;
        this._focusHit(this.hitIdx);
        return { total: this.hits.length, cur: this.hitIdx + 1 };
    }

    _focusHit(idx) {
        const h = this.hits[idx];
        if (!h) return;
        this.anchor = h.start;
        this.cursor = h.start + h.len - 1;
        this.nibble = 0;
        this.scrollToOffset(h.start);
        this.render();
        this.onStatus();
    }

    gotoOffset(raw) {
        const s = raw.trim().toLowerCase();
        if (!s) return false;
        const n = s.startsWith('0x') || /[a-f]/.test(s) ? parseInt(s.replace(/^0x/, ''), 16) : parseInt(s, 10);
        if (Number.isNaN(n) || n < 0) return false;
        const maxPos = Math.max(0, this.readonly ? this.bytes.length - 1 : this.bytes.length);
        this.cursor = this.anchor = Math.min(n, maxPos);
        this.nibble = 0;
        this.scrollToCursor();
        this.render();
        this.onStatus();
        this.vp.focus();
        return true;
    }

    scrollToCursor() { this.scrollToOffset(this.cursor); }

    scrollToOffset(off) {
        const row = Math.floor(off / 16);
        const top = row * ROW_H;
        const vh = this.vp.clientHeight || 300;
        if (top < this.vp.scrollTop) this.vp.scrollTop = top;
        else if (top + ROW_H * 2 > this.vp.scrollTop + vh) this.vp.scrollTop = Math.max(0, top - vh + ROW_H * 2);
    }

    _layout() {
        const totalSlots = this.bytes.length + (this.readonly ? 0 : 1);
        const totalRows = Math.max(1, Math.ceil(totalSlots / 16));
        this.spacer.style.height = (totalRows * ROW_H + 10) + 'px';
    }

    _hitStateAt(idx) {
        if (!this.hits.length) return 0;
        // Binary search hits
        let lo = 0, hi = this.hits.length - 1;
        while (lo <= hi) {
            const mid = (lo + hi) >> 1;
            const h = this.hits[mid];
            if (idx < h.start) hi = mid - 1;
            else if (idx >= h.start + h.len) lo = mid + 1;
            else return mid === this.hitIdx ? 2 : 1;
        }
        return 0;
    }

    render() {
        const len = this.bytes.length;
        const totalSlots = len + (this.readonly ? 0 : 1);
        const totalRows = Math.max(1, Math.ceil(totalSlots / 16));
        const st = this.vp.scrollTop;
        const vh = this.vp.clientHeight || 420;
        const firstRow = Math.max(0, Math.floor(st / ROW_H) - 4);
        const lastRow = Math.min(totalRows - 1, Math.ceil((st + vh) / ROW_H) + 4);

        this.rowsEl.style.transform = `translateY(${firstRow * ROW_H}px)`;

        if (len === 0 && this.readonly) {
            this.rowsEl.innerHTML = '<div class="hex-row muted">No bytes to display.</div>';
            return;
        }

        const [selA, selB] = this.selRange();
        const hasFocus = document.activeElement === this.vp;
        let html = '';

        for (let r = firstRow; r <= lastRow; r++) {
            const base = r * 16;
            let hCells = '', aCells = '';
            for (let c = 0; c < 16; c++) {
                const idx = base + c;
                const g8 = c === 7 ? ' g8' : '';
                if (idx < len) {
                    const b = this.bytes[idx];
                    const isCur = idx === this.cursor;
                    const inSel = idx >= selA && idx <= selB && selA !== selB;
                    const hit = this._hitStateAt(idx);
                    const isMod = !this.readonly && (idx >= this.baseline.length || this.baseline[idx] !== b);
                    const isHdr = this.headEnd > 0 && idx < this.headEnd;

                    let bCls = 'hb' + g8;
                    let aCls = 'ha';
                    if (b === 0) bCls += ' z';
                    if (b < 32 || b >= 127) aCls += ' np';
                    if (isHdr) { bCls += ' hdr-b'; aCls += ' hdr-b'; }
                    if (isMod) { bCls += ' mod'; aCls += ' mod'; }
                    if (hit === 2) { bCls += ' hit-cur'; aCls += ' hit-cur'; }
                    else if (hit === 1) { bCls += ' hit'; aCls += ' hit'; }
                    if (inSel) { bCls += ' sel'; aCls += ' sel'; }
                    if (isCur) {
                        if (this.col === 'hex') {
                            bCls += hasFocus ? ' cur-focus' + (this.nibble === 1 ? ' nib1' : '') : ' cur';
                            aCls += ' cur';
                        } else {
                            aCls += hasFocus ? ' cur-focus' : ' cur';
                            bCls += ' cur';
                        }
                    }
                    const ch = b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : '.';
                    hCells += `<span class="${bCls}" data-i="${idx}">${HEX_LUT[b]}</span>`;
                    aCells += `<span class="${aCls}" data-i="${idx}">${ch}</span>`;
                } else if (!this.readonly && idx === len) {
                    const isCur = this.cursor === len;
                    const bCls = 'hb z' + g8 + (isCur ? (this.col === 'hex' && hasFocus ? ' cur-focus' : ' cur') : '');
                    const aCls = 'ha np' + (isCur ? (this.col === 'asc' && hasFocus ? ' cur-focus' : ' cur') : '');
                    hCells += `<span class="${bCls}" data-i="${idx}">__</span>`;
                    aCells += `<span class="${aCls}" data-i="${idx}">_</span>`;
                } else {
                    hCells += `<span class="hb${g8}">  </span>`;
                    aCells += `<span class="ha"> </span>`;
                }
            }
            html += `<div class="hex-row"><span class="hr-off">${base.toString(16).padStart(8, '0')}</span><span class="hr-bytes">${hCells}</span><span class="hr-asc">${aCells}</span></div>`;
        }
        this.rowsEl.innerHTML = html;
    }

    _bind() {
        this.vp.addEventListener('scroll', () => this.render());
        this.vp.addEventListener('focus', () => this.render());
        this.vp.addEventListener('blur', () => this.render());

        this.vp.addEventListener('mousedown', e => {
            const cell = e.target.closest('[data-i]');
            this.vp.focus();
            if (!cell) return;
            e.preventDefault();
            const idx = +cell.dataset.i;
            this.col = cell.classList.contains('ha') ? 'asc' : 'hex';
            this.nibble = 0;
            if (e.shiftKey) this.cursor = idx;
            else { this.anchor = idx; this.cursor = idx; }
            this.dragging = true;
            this.render();
            this.onStatus();
        });

        this.vp.addEventListener('mousemove', e => {
            if (!this.dragging) return;
            const cell = e.target.closest('[data-i]');
            if (!cell) return;
            const idx = +cell.dataset.i;
            if (idx !== this.cursor) {
                this.cursor = idx;
                this.nibble = 0;
                this.render();
                this.onStatus();
            }
        });

        window.addEventListener('mouseup', () => { this.dragging = false; });

        this.vp.addEventListener('paste', e => {
            if (this.readonly) return;
            const text = e.clipboardData?.getData('text');
            if (!text) return;
            e.preventDefault();
            if (this.col === 'hex') {
                const parsed = parseHexInput(text);
                if (parsed && parsed.length) { this.overwriteOrInsertSeq(parsed); toast(`Pasted ${parsed.length} hex byte(s)`); return; }
            }
            const enc = utf8Enc.encode(text);
            this.overwriteOrInsertSeq(enc);
            toast(`Pasted ${enc.length} byte(s)`);
        });

        this.vp.addEventListener('keydown', e => {
            const maxPos = Math.max(0, this.readonly ? this.bytes.length - 1 : this.bytes.length);
            const move = (next, extend) => {
                e.preventDefault();
                this.cursor = Math.max(0, Math.min(maxPos, next));
                if (!extend) this.anchor = this.cursor;
                this.nibble = 0;
                this.scrollToCursor();
                this.render();
                this.onStatus();
            };

            if ((e.ctrlKey || e.metaKey) && e.key !== 'Enter') {
                const k = e.key.toLowerCase();
                if (k === 'a') {
                    e.preventDefault();
                    if (this.bytes.length) { this.anchor = 0; this.cursor = this.bytes.length - 1; this.render(); this.onStatus(); }
                    return;
                }
                if (k === 'c') {
                    e.preventDefault();
                    const slice = this.selectedOrAllBytes();
                    const fmt = this.col === 'asc' ? 'ascii' : 'hex';
                    navigator.clipboard.writeText(formatBytesForCopy(slice, fmt)).then(() => toast(`Copied ${slice.length} B as ${fmt.toUpperCase()}`));
                    return;
                }
                if (!this.readonly && k === 'z') { e.preventDefault(); if (e.shiftKey) this.redo(); else this.undo(); return; }
                if (!this.readonly && k === 'y') { e.preventDefault(); this.redo(); return; }
                if (e.key === 'Home') { move(0, e.shiftKey); return; }
                if (e.key === 'End') { move(maxPos, e.shiftKey); return; }
                return;
            }

            if (e.key === 'Tab') {
                e.preventDefault();
                this.col = this.col === 'hex' ? 'asc' : 'hex';
                this.nibble = 0;
                this.render();
                this.onStatus();
                return;
            }
            if (e.key === 'ArrowLeft') { move(this.cursor - 1, e.shiftKey); return; }
            if (e.key === 'ArrowRight') { move(this.cursor + 1, e.shiftKey); return; }
            if (e.key === 'ArrowUp') { move(this.cursor - 16, e.shiftKey); return; }
            if (e.key === 'ArrowDown') { move(this.cursor + 16, e.shiftKey); return; }
            if (e.key === 'Home') { move(this.cursor - (this.cursor % 16), e.shiftKey); return; }
            if (e.key === 'End') { move(Math.min(maxPos, this.cursor - (this.cursor % 16) + 15), e.shiftKey); return; }
            if (e.key === 'PageUp') { move(this.cursor - 16 * 16, e.shiftKey); return; }
            if (e.key === 'PageDown') { move(this.cursor + 16 * 16, e.shiftKey); return; }

            if (this.readonly) return;

            if (e.key === 'Insert') {
                e.preventDefault();
                this.insertMode = !this.insertMode;
                this.nibble = 0;
                updateHexModeUI();
                this.onStatus();
                return;
            }
            if (e.key === 'Delete') { e.preventDefault(); this.deleteSelection(false); return; }
            if (e.key === 'Backspace') {
                e.preventDefault();
                if (this.nibble === 1) { this.nibble = 0; this.render(); return; }
                this.deleteSelection(true);
                return;
            }

            if (this.col === 'hex' && /^[0-9a-fA-F]$/.test(e.key)) {
                e.preventDefault();
                const nib = parseInt(e.key, 16);
                const [a, b] = this.selRange();
                if (a < b) {
                    // Replace selected range with newly typed byte
                    this.pushUndo();
                    const out = new Uint8Array(this.bytes.length - (b - a));
                    out.set(this.bytes.subarray(0, a), 0);
                    out[a] = nib << 4;
                    out.set(this.bytes.subarray(b + 1), a + 1);
                    this.nibble = 1;
                    this._commitEdit(out, a);
                    return;
                }
                if (this.nibble === 0) {
                    this.pushUndo();
                    if (this.insertMode || this.cursor >= this.bytes.length) {
                        const pos = Math.min(this.cursor, this.bytes.length);
                        const out = new Uint8Array(this.bytes.length + 1);
                        out.set(this.bytes.subarray(0, pos), 0);
                        out[pos] = nib << 4;
                        out.set(this.bytes.subarray(pos), pos + 1);
                        this.nibble = 1;
                        this._commitEdit(out, pos);
                    } else {
                        const out = new Uint8Array(this.bytes);
                        out[this.cursor] = (out[this.cursor] & 0x0f) | (nib << 4);
                        this.nibble = 1;
                        this._commitEdit(out, this.cursor);
                    }
                } else {
                    const out = new Uint8Array(this.bytes);
                    out[this.cursor] = (out[this.cursor] & 0xf0) | nib;
                    this.nibble = 0;
                    this._commitEdit(out, Math.min(out.length, this.cursor + 1));
                }
                return;
            }

            if (this.col === 'asc') {
                if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey) {
                    e.preventDefault();
                    this.overwriteOrInsertSeq(new Uint8Array([0x0a]));
                    return;
                }
                if (e.key.length === 1 && !e.altKey) {
                    e.preventDefault();
                    this.overwriteOrInsertSeq(utf8Enc.encode(e.key));
                }
            }
        });
    }

    inspectorHTML() {
        const len = this.bytes.length;
        if (!len) return `<span>0 B</span>`;
        const [a, b] = this.selRange();
        const selLen = a <= b ? (b - a + 1) : 0;
        const pos = Math.min(this.cursor, len - 1);
        const v = this.bytes[pos];
        const i8 = v > 127 ? v - 256 : v;
        let extra = '';
        if (pos + 1 < len) {
            const u16le = this.bytes[pos] | (this.bytes[pos + 1] << 8);
            extra += `<span>u16LE: ${u16le}</span>`;
        }
        if (pos + 3 < len) {
            const dv = new DataView(this.bytes.buffer, this.bytes.byteOffset + pos, 4);
            extra += `<span>u32LE: ${dv.getUint32(0, true)}</span>`;
        }
        const ch = v >= 32 && v < 127 ? `'${esc(String.fromCharCode(v))}'` : `0x${HEX_LUT[v]}`;
        return `<span>Offset: <b>0x${this.cursor.toString(16).padStart(6, '0')}</b> (${this.cursor})</span>` +
            (selLen > 1 ? `<span>Sel: <b>${selLen} B</b></span>` : '') +
            `<span>Hex: <b>0x${HEX_LUT[v]}</b></span>` +
            `<span>u8: ${v} / i8: ${i8}</span>` +
            `<span>Bin: ${v.toString(2).padStart(8, '0')}</span>` +
            extra +
            `<span>Char: ${ch}</span>` +
            `<span class="right">Total: <b>${fmtSize(len)}</b> (${len.toLocaleString()} B)</span>`;
    }
}

let reqHex, respHex;

/* ================= Per-Request Session & Draft Management ================= */
function defaultRequestTemplate() {
    return {
        target: 'https://example.com',
        raw: 'GET / HTTP/1.1\nHost: example.com\nAccept: */*\n\n',
        insecure: true,
        follow: false,
        exact_bytes: false,
        timeout: 30
    };
}

function makeSessionFromSaved(p) {
    const src = p || defaultRequestTemplate();
    const bytes = src.raw_b64 ? b64ToU8(src.raw_b64) : textModeBytesFromTextarea(src.raw || '');
    return {
        hist: [],
        cur: -1,
        seq: 0,
        inflight: 0,
        draft: {
            target: src.target || '',
            reqBytes: new Uint8Array(bytes),
            insecure: src.insecure !== undefined ? !!src.insecure : true,
            follow: !!src.follow,
            exact_bytes: !!src.exact_bytes,
            timeout: src.timeout || 30
        }
    };
}

function activeKey() {
    return (selId && saved.some(x => x.id === selId)) ? selId : UNSAVED_KEY;
}

function getSession(key = activeKey()) {
    if (!sessions.has(key)) {
        const sv = key !== UNSAVED_KEY ? saved.find(x => x.id === key) : null;
        sessions.set(key, makeSessionFromSaved(sv));
    }
    return sessions.get(key);
}

function currentSession() {
    return getSession(activeKey());
}

function currentEntry() {
    const s = currentSession();
    return (s.cur >= 0 && s.cur < s.hist.length) ? s.hist[s.cur] : null;
}

function saveCurrentDraft(key = activeKey()) {
    const sess = sessions.get(key);
    if (!sess) return;
    sess.draft = {
        target: $('target').value.trim(),
        reqBytes: new Uint8Array(reqBytes),
        insecure: $('optTls').checked,
        follow: $('optRedir').checked,
        exact_bytes: $('optExact').checked,
        timeout: +$('optTimeout').value || 30
    };
}

function resetUploadStaging() {
    pendingUploadFiles = [];
    if ($('upFileInput')) $('upFileInput').value = '';
    if ($('upFileSummary')) $('upFileSummary').textContent = 'No file chosen (or drag & drop onto Request)';
    if ($('upFilename')) $('upFilename').value = '';
    if ($('upMime')) $('upMime').value = '';
    if ($('uploadDrawer')) $('uploadDrawer').classList.add('hidden');
}

function activateSession(key = activeKey()) {
    const sess = getSession(key);
    const d = sess.draft;
    $('target').value = d.target || '';
    $('optTls').checked = !!d.insecure;
    $('optRedir').checked = !!d.follow;
    $('optExact').checked = !!d.exact_bytes;
    $('optTimeout').value = d.timeout || 30;
    resetUploadStaging();
    loadRequestBytes(d.reqBytes, true, true);
    respSearchHits = [];
    respSearchIdx = -1;
    renderResp();
    updateNav();
    renderSaved();
}

/* ================= Request State Sync (Raw <-> Bytes <-> Hex Editor) ================= */
function loadRequestBytes(u8, resetHistory = true, resetScroll = false) {
    reqBytes = new Uint8Array(u8);
    reqIsBinary = !isCleanTextBytes(reqBytes);
    syncTextareaFromBytes(resetScroll);
    if (reqHex) {
        reqHex.setBytes(reqBytes, { resetHistory, keepCursor: !resetHistory });
        if (resetScroll) reqHex.vp.scrollTop = 0;
    }
    updateMethodTagFromBytes();
    updateReqStatus();
    saveCurrentDraft();
    if (!$('reqFindBar').classList.contains('hidden')) runReqTextSearch(false);
}

function syncTextareaFromBytes(resetScroll = false) {
    const ta = $('reqText');
    if (reqIsBinary) {
        ta.value = bytesToSafeText(reqBytes);
    } else {
        ta.value = utf8DecLoose.decode(reqBytes).replace(/\r\n/g, '\n');
    }
    if (resetScroll) {
        ta.scrollTop = 0;
        ta.scrollLeft = 0;
        $('reqHl').scrollTop = 0;
        $('reqHl').scrollLeft = 0;
        $('reqGutter').scrollTop = 0;
    }
    renderRawEditorHighlight();
}

function onRawTextareaInput() {
    const val = $('reqText').value;
    if (reqIsBinary || CTL_RE.test(val)) {
        reqBytes = safeTextToBytes(val);
        reqIsBinary = !isCleanTextBytes(reqBytes);
    } else {
        reqBytes = textModeBytesFromTextarea(val);
        reqIsBinary = false;
    }
    if (reqHex) reqHex.setBytes(reqBytes, { resetHistory: false, keepCursor: true });
    renderRawEditorHighlight();
    updateMethodTagFromBytes();
    updateReqStatus();
    saveCurrentDraft();
    if (!$('reqFindBar').classList.contains('hidden')) runReqTextSearch(false);
}

function renderRawEditorHighlight() {
    const v = $('reqText').value;
    $('reqHl').innerHTML = hlRequest(v) + '\n';
    updateLineGutter(v);
}

function updateLineGutter(text) {
    const g = $('reqGutter');
    if (!$('lnReq').checked) { g.classList.add('hidden'); return; }
    g.classList.remove('hidden');
    const lines = text.split('\n');
    const wrap = $('wrapReq').checked;
    // Estimate wrapped rows per line using character column width when Wrap is active
    let cols = 0;
    if (wrap) {
        const edW = ($('reqText').clientWidth || 500) - 28;
        cols = Math.max(16, Math.floor(edW / 7.55));
    }
    let out = '';
    for (let i = 0; i < lines.length; i++) {
        out += (i + 1) + '\n';
        if (wrap && cols > 0 && lines[i].length > cols) {
            const extra = Math.ceil(lines[i].length / cols) - 1;
            for (let w = 0; w < extra; w++) out += '\n';
        }
    }
    g.textContent = out;
    g.scrollTop = $('reqText').scrollTop;
}

function updateMethodTagFromBytes() {
    const sample = utf8DecLoose.decode(reqBytes.subarray(0, 48));
    const meth = ((/^\s*([A-Za-z]+)/.exec(sample) || [])[1] || '—').toUpperCase();
    $('methodTag').textContent = meth;
    $('methodTag').className = 'mth m-' + meth.replace(/[^A-Z]/g, '');
}

function updateHexModeUI() {
    if (!reqHex) return;
    const b = $('hexModeBtn');
    b.textContent = reqHex.insertMode ? 'INS' : 'OVR';
    b.classList.toggle('ins', reqHex.insertMode);
    $('hexUndoBtn').disabled = !reqHex.undoStack.length;
    $('hexRedoBtn').disabled = !reqHex.redoStack.length;
}

function updateReqStatus() {
    const bar = $('reqStatus');
    if (reqMode === 'hex' && reqHex) {
        updateHexModeUI();
        bar.innerHTML = `<span class="pill ${reqIsBinary ? 'bin' : 'utf8'}">${reqHex.col.toUpperCase()} · ${reqHex.insertMode ? 'INSERT' : 'OVERWRITE'}</span>` + reqHex.inspectorHTML();
        return;
    }
    const ta = $('reqText');
    const pos = ta.selectionStart || 0;
    const selLen = Math.abs((ta.selectionEnd || 0) - pos);
    const before = ta.value.slice(0, pos);
    const ln = (before.match(/\n/g) || []).length + 1;
    const col = pos - before.lastIndexOf('\n');
    const hEnd = findHeaderEnd(reqBytes);
    const bodyLen = hEnd >= 0 ? reqBytes.length - hEnd : 0;
    bar.innerHTML =
        `<span class="pill ${reqIsBinary ? 'bin' : 'utf8'}" title="${reqIsBinary ? 'Lossless binary byte-preserving mode: full upload bytes are shown and sent untouched' : 'Standard UTF-8 text mode'}">${reqIsBinary ? 'BINARY · BYTE-SAFE' : 'UTF-8'}</span>` +
        `<span>Ln ${ln}, Col ${col}</span>` +
        (selLen ? `<span>Sel: <b>${selLen}</b> chars</span>` : '') +
        `<span>Body: <b>${fmtSize(bodyLen)}</b> (${bodyLen.toLocaleString()} B)</span>` +
        `<span class="right">Total: <b>${fmtSize(reqBytes.length)}</b> (${reqBytes.length.toLocaleString()} B)</span>`;
}

function setReqMode(m) {
    reqMode = m;
    document.querySelectorAll('#reqTabs button').forEach(b => b.classList.toggle('active', b.dataset.m === m));
    $('rawEditorWrap').classList.toggle('hidden', m !== 'raw');
    $('reqHexWrap').classList.toggle('hidden', m !== 'hex');
    $('reqRawTools').classList.toggle('hidden', m !== 'raw');
    $('lnReqWrap').classList.toggle('hidden', m !== 'raw');
    $('wrapReqWrap').classList.toggle('hidden', m !== 'raw');
    if (m === 'hex') {
        reqHex.setBytes(reqBytes, { resetHistory: false, keepCursor: true });
        setTimeout(() => { reqHex.render(); reqHex.vp.focus(); }, 0);
    } else {
        syncTextareaFromBytes();
    }
    updateReqStatus();
}

/* ================= File Upload Builder & Drag-and-Drop ================= */
const MIME_MAP = {
    png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
    svg: 'image/svg+xml', ico: 'image/x-icon', pdf: 'application/pdf', zip: 'application/zip',
    gz: 'application/gzip', json: 'application/json', xml: 'application/xml', html: 'text/html',
    htm: 'text/html', txt: 'text/plain', csv: 'text/csv', js: 'text/javascript', css: 'text/css',
    mp4: 'video/mp4', mp3: 'audio/mpeg', php: 'application/x-httpd-php'
};

function guessFileMime(file) {
    if (file.type) return file.type;
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    return MIME_MAP[ext] || 'application/octet-stream';
}

function stageUploadFiles(fileList) {
    pendingUploadFiles = Array.from(fileList || []);
    if (!pendingUploadFiles.length) return;
    $('uploadDrawer').classList.remove('hidden');
    const f0 = pendingUploadFiles[0];
    const total = pendingUploadFiles.reduce((s, f) => s + f.size, 0);
    $('upFileSummary').textContent = pendingUploadFiles.length === 1
        ? `${f0.name} (${fmtSize(f0.size)})`
        : `${pendingUploadFiles.length} files (${fmtSize(total)})`;
    $('upFilename').value = pendingUploadFiles.length === 1 ? f0.name : '';
    $('upMime').value = pendingUploadFiles.length === 1 ? guessFileMime(f0) : '';
    // Auto-select "append" if the current request already has multipart/form-data
    const headStr = utf8DecLoose.decode(reqBytes.subarray(0, Math.max(0, findHeaderEnd(reqBytes))));
    if (/^content-type:\s*multipart\/form-data/im.test(headStr)) {
        $('upMode').value = 'append';
    }
}

function concatU8(arrays) {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) { out.set(a, off); off += a.length; }
    return out;
}

function parseHeadFromReqBytes() {
    const hEnd = findHeaderEnd(reqBytes);
    const headBytes = hEnd >= 0 ? reqBytes.subarray(0, hEnd) : reqBytes;
    const bodyBytes = hEnd >= 0 ? reqBytes.subarray(hEnd) : new Uint8Array(0);
    const lines = utf8DecLoose.decode(headBytes).replace(/\r\n/g, '\n').trimEnd().split('\n');
    const reqLine = lines.shift() || 'POST / HTTP/1.1';
    const headers = [];
    for (const l of lines) {
        const k = l.indexOf(':');
        if (k > 0) headers.push([l.slice(0, k).trim(), l.slice(k + 1).trim()]);
    }
    return { reqLine, headers, bodyBytes };
}

function buildReqBytes(reqLine, headers, bodyBytes) {
    let head = reqLine + '\r\n';
    for (const [n, v] of headers) head += `${n}: ${v}\r\n`;
    head += '\r\n';
    return concatU8([utf8Enc.encode(head), bodyBytes]);
}

async function applyFileUpload() {
    if (!pendingUploadFiles.length) { toast('Choose or drop at least one file first', true); return; }
    const mode = $('upMode').value;
    const fieldName = $('upField').value.trim() || 'file';
    const customName = $('upFilename').value.trim();
    const customMime = $('upMime').value.trim();
    const extraRaw = $('upExtra').value.trim();

    let { reqLine, headers, bodyBytes } = parseHeadFromReqBytes();
    const mMatch = /^(\S+)(\s+\S+.*)$/.exec(reqLine);
    if (mMatch && /^(GET|HEAD)$/i.test(mMatch[1])) {
        reqLine = (mode === 'binary' ? 'PUT' : 'POST') + mMatch[2];
    }

    const setHeader = (name, val) => {
        const idx = headers.findIndex(h => h[0].toLowerCase() === name.toLowerCase());
        if (idx >= 0) headers[idx][1] = val;
        else headers.push([name, val]);
    };

    if (mode === 'binary') {
        const f = pendingUploadFiles[0];
        const data = new Uint8Array(await f.arrayBuffer());
        setHeader('Content-Type', customMime || guessFileMime(f));
        setHeader('Content-Length', String(data.length));
        loadRequestBytes(buildReqBytes(reqLine, headers, data), true);
        toast(`Loaded full binary body: ${f.name} (${fmtSize(data.length)})`);
        return;
    }

    // Build multipart/form-data parts with 100% full file bytes
    let boundary = '----curlpForm' + Date.now().toString(16);
    const chunks = [];

    if (mode === 'append') {
        const ctHdr = headers.find(h => h[0].toLowerCase() === 'content-type');
        const bMatch = ctHdr && /boundary=["']?([^"';\s]+)/i.exec(ctHdr[1]);
        if (bMatch && bodyBytes.length) {
            boundary = bMatch[1];
            // Parse existing multipart parts: keep non-empty parts (and drop stripped 0-byte file placeholders or replaced field)
            const rawStr = bytesToSafeText(bodyBytes);
            const delim = '--' + boundary;
            const rawParts = rawStr.split(delim);
            for (let pIdx = 1; pIdx < rawParts.length; pIdx++) {
                let seg = rawParts[pIdx];
                if (seg.startsWith('--')) break; // closing --boundary--
                seg = seg.replace(/^\u240d?\n/, '').replace(/\u240d?\n$/, '');
                const blank = /\u240d?\n\u240d?\n/.exec(seg);
                if (!blank) continue;
                const pHead = seg.slice(0, blank.index);
                const pPayload = seg.slice(blank.index + blank[0].length);
                const isFilePart = /filename=/i.test(pHead);
                const escField = fieldName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const sameField = new RegExp('name=["\']?' + escField + '["\';\\s]', 'i').test(pHead);
                if (isFilePart && (pPayload.length === 0 || (pendingUploadFiles.length === 1 && sameField))) {
                    continue; // replace empty/matching file part with the newly uploaded full file
                }
                const cleanHead = pHead.replace(/\u240d?\n/g, '\r\n');
                chunks.push(utf8Enc.encode(`--${boundary}\r\n${cleanHead}\r\n\r\n`));
                chunks.push(safeTextToBytes(pPayload));
                chunks.push(utf8Enc.encode('\r\n'));
            }
        }
    }

    if (extraRaw) {
        for (const pair of extraRaw.split('&')) {
            if (!pair) continue;
            const eq = pair.indexOf('=');
            const k = eq < 0 ? pair : pair.slice(0, eq);
            const v = eq < 0 ? '' : pair.slice(eq + 1);
            chunks.push(utf8Enc.encode(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
        }
    }

    for (let i = 0; i < pendingUploadFiles.length; i++) {
        const f = pendingUploadFiles[i];
        const data = new Uint8Array(await f.arrayBuffer());
        const fname = (pendingUploadFiles.length === 1 && customName) ? customName : f.name;
        const mime = (pendingUploadFiles.length === 1 && customMime) ? customMime : guessFileMime(f);
        const fField = pendingUploadFiles.length > 1 && fieldName === 'file' ? 'file[]' : fieldName;
        chunks.push(utf8Enc.encode(
            `--${boundary}\r\nContent-Disposition: form-data; name="${fField}"; filename="${fname}"\r\nContent-Type: ${mime}\r\n\r\n`
        ));
        chunks.push(data);
        chunks.push(utf8Enc.encode('\r\n'));
    }
    chunks.push(utf8Enc.encode(`--${boundary}--\r\n`));

    const fullBody = concatU8(chunks);
    setHeader('Content-Type', `multipart/form-data; boundary=${boundary}`);
    setHeader('Content-Length', String(fullBody.length));
    loadRequestBytes(buildReqBytes(reqLine, headers, fullBody), true);
    toast(`Inserted full upload request body (${fmtSize(fullBody.length)})`);
}

/* ================= Request Editor Power Tools (Sync CL, Beautify, Codec, Search/Replace) ================= */
function syncContentLength() {
    const { reqLine, headers, bodyBytes } = parseHeadFromReqBytes();
    const idx = headers.findIndex(h => h[0].toLowerCase() === 'content-length');
    if (idx >= 0) headers[idx][1] = String(bodyBytes.length);
    else headers.push(['Content-Length', String(bodyBytes.length)]);
    loadRequestBytes(buildReqBytes(reqLine, headers, bodyBytes), false);
    toast(`Content-Length synced: ${bodyBytes.length} bytes`);
}

function prettyXml(xml) {
    let ind = 0;
    const tokens = xml.trim().replace(/>\s*</g, '>\n<').split('\n');
    return tokens.map(line => {
        const t = line.trim();
        if (/^<\/\w/.test(t)) ind = Math.max(0, ind - 1);
        const out = '  '.repeat(ind) + t;
        if (/^<\w[^>]*[^\/]>$/.test(t) && !/<\/[^>]+>$/.test(t) && !/^<(meta|link|img|br|hr|input)\b/i.test(t)) ind++;
        return out;
    }).join('\n');
}

function fmtBody(pretty) {
    const t = $('reqText');
    const { head, sep, body } = splitEditorHeadBody(t.value);
    if (!sep || !body.trim()) { toast('The request has no body', true); return; }
    try {
        if (/^\s*</.test(body)) {
            t.value = head + sep + (pretty ? prettyXml(body) : body.replace(/>\s+</g, '><').trim());
        } else {
            t.value = head + sep + (pretty ? prettyJson(body) : JSON.stringify(JSON.parse(body)));
        }
        onRawTextareaInput();
    } catch { toast('Body is not valid JSON / XML', true); }
}

function applyCodec(op) {
    const ta = $('reqText');
    const a = ta.selectionStart, b = ta.selectionEnd;
    if (a === b) { toast('Select text in the Raw editor first', true); return; }
    const sel = ta.value.slice(a, b);
    let out;
    try {
        switch (op) {
            case 'url-enc': out = encodeURIComponent(sel); break;
            case 'url-dec': out = decodeURIComponent(sel.replace(/\+/g, ' ')); break;
            case 'b64-enc': out = u8ToB64(utf8Enc.encode(sel)); break;
            case 'b64-dec': out = utf8DecLoose.decode(b64ToU8(sel.trim())); break;
            case 'html-enc': out = esc(sel); break;
            case 'html-dec': { const d = document.createElement('textarea'); d.innerHTML = sel; out = d.value; break; }
            case 'hex-enc': out = Array.from(utf8Enc.encode(sel), x => HEX_LUT[x]).join(''); break;
            case 'hex-dec': {
                const p = parseHexInput(sel);
                if (!p) throw new Error('Selection is not valid hex');
                out = utf8DecLoose.decode(p);
                break;
            }
            default: return;
        }
        ta.focus();
        ta.setRangeText(out, a, b, 'select');
        onRawTextareaInput();
        $('encMenu').open = false;
    } catch (e) { toast('Codec error: ' + e.message, true); }
}

function buildSearchRegex(q, matchCase, isRegex) {
    if (!q) return null;
    const pat = isRegex ? q : q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(pat, matchCase ? 'g' : 'gi');
}

function runReqTextSearch(focusMatch = true) {
    const q = $('reqFindIn').value;
    const matchCase = $('reqFindCase').classList.contains('active');
    const isRegex = $('reqFindRegex').classList.contains('active');
    reqSearchHits = [];
    let re;
    try { re = buildSearchRegex(q, matchCase, isRegex); }
    catch { $('reqFindCount').textContent = 'err'; return; }
    if (!re) { $('reqFindCount').textContent = '0/0'; reqSearchIdx = -1; return; }
    const text = $('reqText').value;
    let m;
    while ((m = re.exec(text))) {
        if (!m[0].length) { re.lastIndex++; continue; }
        reqSearchHits.push({ start: m.index, end: m.index + m[0].length });
        if (reqSearchHits.length >= 3000) break;
    }
    if (!reqSearchHits.length) { reqSearchIdx = -1; $('reqFindCount').textContent = '0/0'; return; }
    if (reqSearchIdx < 0 || reqSearchIdx >= reqSearchHits.length) reqSearchIdx = 0;
    $('reqFindCount').textContent = `${reqSearchIdx + 1}/${reqSearchHits.length}`;
    if (focusMatch) focusReqTextHit();
}

function focusReqTextHit() {
    const h = reqSearchHits[reqSearchIdx];
    if (!h) return;
    const ta = $('reqText');
    ta.focus();
    ta.setSelectionRange(h.start, h.end);
    // Scroll textarea roughly to selection line
    const lineIdx = (ta.value.slice(0, h.start).match(/\n/g) || []).length;
    const targetTop = lineIdx * 20;
    if (targetTop < ta.scrollTop || targetTop > ta.scrollTop + ta.clientHeight - 40) {
        ta.scrollTop = Math.max(0, targetTop - ta.clientHeight / 3);
    }
    $('reqFindIn').focus();
}

function replaceReqText(all) {
    if (!reqSearchHits.length) runReqTextSearch(false);
    if (!reqSearchHits.length) return;
    const rep = $('reqRepIn').value;
    const ta = $('reqText');
    if (!all) {
        const h = reqSearchHits[Math.max(0, reqSearchIdx)];
        ta.value = ta.value.slice(0, h.start) + rep + ta.value.slice(h.end);
        onRawTextareaInput();
        runReqTextSearch(true);
    } else {
        const q = $('reqFindIn').value;
        const re = buildSearchRegex(q, $('reqFindCase').classList.contains('active'), $('reqFindRegex').classList.contains('active'));
        if (!re) return;
        const count = reqSearchHits.length;
        ta.value = ta.value.replace(re, rep);
        onRawTextareaInput();
        runReqTextSearch(false);
        toast(`Replaced ${count} match(es)`);
    }
}

/* ================= Response Rendering (Pretty, Raw, Headers, Read-Only Hex, Sandboxed Renderer) ================= */
function getRespBytes(r) {
    if (!r) return new Uint8Array(0);
    if (!r._u8) r._u8 = r.body_b64 ? b64ToU8(r.body_b64) : utf8Enc.encode(r.body || '');
    return r._u8;
}

function getRespFullHttpBytes(r) {
    const head = `${r.proto || 'HTTP/1.1'} ${r.status_code} ${r.status_text}\r\n` +
        (r.headers || []).map(([n, v]) => `${n}: ${v}\r\n`).join('') + '\r\n';
    return concatU8([utf8Enc.encode(head), getRespBytes(r)]);
}

function getRespContentType(r) {
    return ((r?.headers || []).find(h => h[0].toLowerCase() === 'content-type') || ['', ''])[1];
}

function highlightWithSearchMarks(escapedHtml) {
    const q = !$('respFindBar').classList.contains('hidden') ? $('respFindIn').value : '';
    if (!q) { respSearchHits = []; $('respFindCount').textContent = '0/0'; return escapedHtml; }
    // Highlight text nodes outside HTML tags
    const matchCase = $('respFindCase').classList.contains('active');
    const escQ = esc(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(escQ, matchCase ? 'g' : 'gi');
    let idx = 0;
    const parts = escapedHtml.split(/(<[^>]+>)/g);
    for (let i = 0; i < parts.length; i += 2) {
        parts[i] = parts[i].replace(re, m => {
            const curCls = idx === respSearchIdx ? ' cur' : '';
            idx++;
            return `<mark class="find-hit${curCls}" data-rhit="${idx - 1}">${m}</mark>`;
        });
    }
    respSearchHits = new Array(idx);
    if (!idx) { respSearchIdx = -1; $('respFindCount').textContent = '0/0'; }
    else {
        if (respSearchIdx < 0 || respSearchIdx >= idx) respSearchIdx = 0;
        $('respFindCount').textContent = `${respSearchIdx + 1}/${idx}`;
    }
    return parts.join('');
}

function renderSandboxedResponse(r) {
    const stage = $('renderStage');
    const light = $('renderLightBg').checked;
    const allowExt = $('renderAllowExt').checked;
    stage.className = 'render-stage ' + (light ? 'light-canvas' : 'dark-canvas');
    stage.replaceChildren();

    // Create strictly isolated <iframe sandbox=""> via DOM API (never innerHTML)
    // sandbox="" grants ZERO flags: unique opaque null origin + 100% scripts/forms/popups/modals/top-nav blocked.
    const frame = document.createElement('iframe');
    frame.className = 'sandbox-frame';
    frame.style.width = $('renderWidth').value;
    frame.setAttribute('sandbox', '');
    frame.setAttribute('referrerpolicy', 'no-referrer');
    frame.setAttribute('credentialless', '');
    frame.title = 'Sandboxed HTTP Response Preview';

    const csp = allowExt
        ? "default-src 'none'; script-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; style-src 'unsafe-inline' http: https:; img-src data: blob: http: https:; font-src data: http: https:; media-src data: blob: http: https:;"
        : "default-src 'none'; script-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:;";

    let baseTag = '';
    if (allowExt && /^https?:\/\//i.test(r.final_url || '')) {
        baseTag = `<base href="${esc(r.final_url)}">`;
    }

    const ct = getRespContentType(r).toLowerCase();
    const mimeOnly = (ct.split(';')[0] || '').trim();
    const fg = light ? '#18181b' : '#e5e5e5';
    const bg = light ? '#ffffff' : '#0d0d0d';

    if (/^image\//.test(mimeOnly) && r.body_b64) {
        // Safe image & SVG preview (<img> data URI + sandbox="" double-blocks SVG script execution)
        frame.srcdoc = `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${esc(csp)}">` +
            `<style>html,body{margin:0;height:100%;display:grid;place-items:center;background:${bg};background-image:repeating-conic-gradient(#80808022 0% 25%,transparent 0% 50%);background-size:20px 20px;font:12px monospace;color:${fg}}img{max-width:96%;max-height:92vh;object-fit:contain;box-shadow:0 4px 20px rgba(0,0,0,.25)}</style>` +
            `<img src="data:${esc(mimeOnly)};base64,${r.body_b64}" alt="Response image">`;
    } else if (/^(audio|video)\//.test(mimeOnly) && r.body_b64) {
        const tag = mimeOnly.startsWith('video') ? 'video' : 'audio';
        frame.srcdoc = `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${esc(csp)}">` +
            `<style>html,body{margin:0;height:100%;display:grid;place-items:center;background:${bg}}</style>` +
            `<${tag} controls src="data:${esc(mimeOnly)};base64,${r.body_b64}" style="max-width:95%;max-height:90vh"></${tag}>`;
    } else {
        const bodyBytes = getRespBytes(r);
        const text = r.binary ? bytesToSafeText(bodyBytes) : utf8DecLoose.decode(bodyBytes);
        const looksHtml = /html|xhtml/i.test(mimeOnly) || /^\s*<(?:!doctype|html|head|body|div|table|h[1-6]|p|form|svg|style|main|section)\b/i.test(text);
        if (looksHtml) {
            // Prepend strict CSP meta tag at byte 0 before any untrusted markup
            frame.srcdoc = `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${esc(csp)}">${baseTag}` + text;
        } else {
            let formatted = text;
            if (/json/i.test(mimeOnly) || looksJson(text)) { try { formatted = prettyJson(text); } catch { /* keep raw */ } }
            frame.srcdoc = `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${esc(csp)}">` +
                `<style>body{margin:0;padding:14px 16px;background:${bg};color:${fg};font:12.5px/1.55 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word}</style>` +
                `<body>${esc(formatted)}</body>`;
        }
    }
    stage.appendChild(frame);
}

function renderResp() {
    const box = $('respView'), meta = $('respMeta'), hexBox = $('respHexWrap'), renBox = $('respRenderWrap');
    const e = currentEntry();

    const showOnly = which => {
        box.classList.toggle('hidden', which !== 'pre');
        hexBox.classList.toggle('hidden', which !== 'hex');
        renBox.classList.toggle('hidden', which !== 'render');
        $('wrapRespWrap').classList.toggle('hidden', which !== 'pre');
        $('respFindBtn').classList.toggle('hidden', which !== 'pre');
        if (which !== 'pre') $('respFindBar').classList.add('hidden');
    };

    if (!e) {
        showOnly('pre');
        meta.innerHTML = '';
        box.className = 'resp wrap';
        box.scrollTop = 0;
        box.innerHTML = '<span class="muted">Send a request to see the response. Ctrl + Enter works from anywhere.</span>';
        $('renderStage').replaceChildren();
        if (respHex) respHex.setBytes(new Uint8Array(0), { resetHistory: true, keepCursor: false });
        return;
    }
    if (!e.resp) {
        showOnly('pre');
        meta.innerHTML = `<span class="pending">#${e.n} sending…</span>`;
        box.className = 'resp wrap';
        box.innerHTML = '<span class="pending">Waiting for the response…</span>';
        return;
    }
    const r = e.resp;
    if (r.error) {
        showOnly('pre');
        meta.innerHTML = `<span class="st s5">#${e.n} failed</span><span>${r.duration_ms || 0} ms</span>`;
        box.className = 'resp wrap';
        box.innerHTML = `<span class="err">${esc(r.error)}</span>`;
        return;
    }

    const ct = getRespContentType(r);
    meta.innerHTML = `<span class="st ${sCls(r.status_code)}">${r.status_code} ${esc(r.status_text)}</span>` +
        `<span>${r.duration_ms} ms</span>` +
        `<span>${fmtSize(r.size)} (${(r.size || 0).toLocaleString()} B)${r.truncated ? ' · cut at 10 MB' : ''}</span>` +
        (r.binary ? `<span class="pill bin">BINARY</span>` : '') +
        (ct ? `<span class="muted">${esc(ct.split(';')[0])}</span>` : '') +
        `<span class="muted" title="${esc(r.final_url)}">${esc(r.final_url)}</span>`;

    if (view === 'hex') {
        showOnly('hex');
        const bytes = $('respHexScope').value === 'full' ? getRespFullHttpBytes(r) : getRespBytes(r);
        respHex.setBytes(bytes, { resetHistory: true, keepCursor: false });
        setTimeout(() => respHex.render(), 0);
        return;
    }

    if (view === 'render') {
        showOnly('render');
        renderSandboxedResponse(r);
        return;
    }

    showOnly('pre');
    box.className = 'resp' + ($('wrapResp').checked ? ' wrap' : '');

    if (view === 'headers') {
        box.className = 'resp wrap';
        const tbl = '<table class="hdr">' + r.headers.map(([n, v]) => `<tr><td>${esc(n)}</td><td>${esc(v)}</td></tr>`).join('') + '</table>';
        box.innerHTML = highlightWithSearchMarks(tbl);
        return;
    }

    const status = `<span class="t-v">${esc(r.proto)}</span> <span class="st ${sCls(r.status_code)}">${r.status_code}</span> <span class="t-st">${esc(r.status_text)}</span>`;
    const head = status + r.headers.map(([n, v]) => '\n' + hdrHL(n, v)).join('') + '\n\n';
    const rawU8 = getRespBytes(r);
    let bodyHtml;
    if (r.binary) {
        // Show complete binary body inline (no "[binary content: open Hex]" truncation!)
        bodyHtml = hlCtl(bytesToSafeText(rawU8));
    } else {
        const bodyText = r.body ?? utf8DecLoose.decode(rawU8);
        if (view === 'raw' || bodyText.length >= 600000) bodyHtml = esc(bodyText);
        else if (/json/i.test(ct) || looksJson(bodyText)) {
            try { bodyHtml = jsonHL(prettyJson(bodyText)); } catch { bodyHtml = esc(bodyText); }
        } else if (/html|xml|svg/i.test(ct)) bodyHtml = xmlHL(bodyText);
        else bodyHtml = esc(bodyText);
    }
    box.innerHTML = highlightWithSearchMarks(head + bodyHtml);
    const activeMark = box.querySelector('mark.find-hit.cur');
    if (activeMark) activeMark.scrollIntoView({ block: 'nearest' });
}

function updateNav() {
    const s = currentSession();
    const e = currentEntry();
    $('histPos').textContent = e ? `#${e.n}  (${s.cur + 1}/${s.hist.length})` : '–';
    $('histPrev').disabled = s.cur <= 0;
    $('histNext').disabled = s.cur >= s.hist.length - 1;
    $('inflight').textContent = totalInflight ? `${totalInflight}…` : '';
}

function showEntry(i) {
    const s = currentSession();
    if (!s.hist.length) return;
    s.cur = Math.max(0, Math.min(s.hist.length - 1, i));
    const e = s.hist[s.cur];
    if (e) {
        $('target').value = e.target;
        $('optTls').checked = !!e.insecure;
        $('optRedir').checked = !!e.follow;
        $('optExact').checked = !!e.exact_bytes;
        $('optTimeout').value = e.timeout || 30;
        loadRequestBytes(e.reqBytes, true, true);
    }
    renderResp(); updateNav();
}

/* ================= Sending, Saving, Importing ================= */
function options() {
    return {
        target: $('target').value.trim(),
        raw: utf8DecLoose.decode(reqBytes),
        raw_b64: u8ToB64(reqBytes),
        exact_bytes: $('optExact').checked,
        insecure: $('optTls').checked,
        follow: $('optRedir').checked,
        timeout: +$('optTimeout').value || 30
    };
}

function send() {
    const ownerKey = activeKey();
    const sess = getSession(ownerKey);
    saveCurrentDraft(ownerKey);
    const body = options();
    const entry = {
        n: ++sess.seq,
        reqBytes: new Uint8Array(reqBytes),
        target: body.target,
        insecure: body.insecure,
        follow: body.follow,
        exact_bytes: body.exact_bytes,
        timeout: body.timeout,
        resp: null
    };
    sess.hist.push(entry);
    if (sess.hist.length > 100) sess.hist.shift();
    sess.cur = sess.hist.length - 1;
    sess.inflight++;
    totalInflight++;
    if (reqHex) reqHex.baseline = new Uint8Array(reqBytes);
    renderResp(); updateNav(); renderSaved();
    post('send', body)
        .then(r => { entry.resp = r; })
        .catch(e => { entry.resp = { error: e.message }; })
        .finally(() => {
            totalInflight = Math.max(0, totalInflight - 1);
            sess.inflight = Math.max(0, sess.inflight - 1);
            if (!sessions.has(ownerKey)) {
                updateNav();
                return;
            }
            if (activeKey() === ownerKey && sess.hist[sess.cur] === entry) renderResp();
            updateNav();
            renderSaved();
        });
}

async function addCurl(explicitCmd) {
    if (addingCurl) return;
    const rawInput = typeof explicitCmd === 'string' ? explicitCmd : $('addIn').value;
    const cmd = rawInput.trim();
    if (!cmd) return;
    addingCurl = true;
    $('addBtn').disabled = true;
    try {
        saveCurrentDraft();
        const r = await post('requests/import', { command: cmd });
        sessions.set(r.saved.id, makeSessionFromSaved(r.saved));
        await loadSaved(true);
        selId = r.saved.id;
        activateSession(selId);
        $('addIn').value = '';
        toast(r.warnings.length ? r.warnings.join(' · ') : 'Request added. Press Ctrl + Enter to send.');
        if (reqMode === 'raw') $('reqText').focus(); else reqHex.vp.focus();
    } catch (e) {
        $('addIn').focus();
        $('addIn').select();
        toast(e.message, true);
    } finally {
        addingCurl = false;
        $('addBtn').disabled = false;
    }
}

async function loadSaved(skipRender = false) {
    try { saved = await api('requests'); }
    catch { saved = []; }
    const validIds = new Set(saved.map(s => s.id));
    for (const k of sessions.keys()) {
        if (k !== UNSAVED_KEY && !validIds.has(k)) {
            sessions.delete(k);
        }
    }
    if (!skipRender) renderSaved();
}

function renderSaved() {
    const q = $('savedFilter').value.trim().toLowerCase();
    $('savedCount').textContent = saved.length;
    const list = saved.filter(s => (s.method + ' ' + s.domain + ' ' + s.path).toLowerCase().includes(q));
    $('savedList').innerHTML = list.map(s => {
        const cnt = sessions.get(s.id)?.hist.length || 0;
        const badge = cnt ? `<span class="hcnt" title="${cnt} response(s) in history">${cnt}</span>` : '';
        return `<div class="item${s.id === selId ? ' sel' : ''}" data-id="${esc(s.id)}"><span class="mth m-${esc(s.method)}">${esc(s.method)}</span>` +
            `<div class="tx"><div class="h">${esc(s.domain)}</div><div class="p" title="${esc(s.path)}">${esc(s.path)}</div></div>${badge}<button class="x" data-del="${esc(s.id)}" title="Delete">×</button></div>`;
    }).join('') ||
        `<div class="empty">${saved.length ? 'No matches' : 'Paste a cURL command above to add your first request.'}</div>`;
}

async function save() {
    try {
        saveCurrentDraft();
        const isExisting = selId && saved.some(x => x.id === selId);
        let s;
        if (isExisting) {
            s = await api('requests?id=' + encodeURIComponent(selId), { method: 'PUT', body: JSON.stringify(options()) });
        } else {
            s = await post('requests', options());
            const unsavedSess = sessions.get(UNSAVED_KEY);
            if (unsavedSess) {
                sessions.set(s.id, unsavedSess);
                sessions.delete(UNSAVED_KEY);
            } else {
                sessions.set(s.id, makeSessionFromSaved(s));
            }
        }
        selId = s.id;
        await loadSaved();
        saveCurrentDraft(selId);
        toast('Saved');
    } catch (e) { toast(e.message, true); }
}

/* ================= Initialization & Event Wiring ================= */
window.addEventListener('DOMContentLoaded', () => {
    reqHex = new HexWidget({
        readonly: false,
        vpId: 'reqHexViewport',
        spacerId: 'reqHexSpacer',
        rowsId: 'reqHexRows',
        onEdit: bytes => {
            reqBytes = new Uint8Array(bytes);
            reqIsBinary = !isCleanTextBytes(reqBytes);
            syncTextareaFromBytes(false);
            updateMethodTagFromBytes();
            saveCurrentDraft();
        },
        onStatus: updateReqStatus
    });

    respHex = new HexWidget({
        readonly: true,
        vpId: 'respHexViewport',
        spacerId: 'respHexSpacer',
        rowsId: 'respHexRows',
        onStatus: () => { $('respHexStatus').innerHTML = respHex.inspectorHTML(); }
    });

    const ta = $('reqText');
    ta.addEventListener('input', onRawTextareaInput);
    ta.addEventListener('scroll', () => {
        $('reqHl').scrollTop = ta.scrollTop;
        $('reqHl').scrollLeft = ta.scrollLeft;
        $('reqGutter').scrollTop = ta.scrollTop;
    });
    ta.addEventListener('click', updateReqStatus);
    ta.addEventListener('keyup', updateReqStatus);
    ta.addEventListener('select', updateReqStatus);
    ta.addEventListener('keydown', e => {
        if (e.key === 'Tab') { e.preventDefault(); ta.setRangeText('    ', ta.selectionStart, ta.selectionEnd, 'end'); onRawTextareaInput(); }
    });
    window.addEventListener('resize', () => {
        if (reqMode === 'raw') updateLineGutter(ta.value);
        else reqHex.render();
        if (view === 'hex') respHex.render();
    });

    // Global shortcuts: Ctrl+Enter (Send), Ctrl+F (Contextual Find), Ctrl+S (Save)
    addEventListener('keydown', e => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            if (e.repeat) return;
            if (document.activeElement === $('addIn')) addCurl(); else send();
            return;
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
            e.preventDefault();
            save();
            return;
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
            const inResp = $('respPane').contains(document.activeElement);
            e.preventDefault();
            if (inResp) {
                if (view === 'hex') $('respHexSearchIn').focus();
                else if (view !== 'render') { $('respFindBar').classList.remove('hidden'); $('respFindIn').focus(); $('respFindIn').select(); }
            } else {
                if (reqMode === 'hex') $('reqHexSearchIn').focus();
                else { $('reqFindBar').classList.remove('hidden'); $('reqFindIn').focus(); $('reqFindIn').select(); }
            }
        }
    });

    // Request mode tabs (Raw <-> Hex Editor)
    $('reqTabs').onclick = e => {
        const b = e.target.closest('button');
        if (b && b.dataset.m) setReqMode(b.dataset.m);
    };

    // File Upload Builder & Drag-and-Drop on Request Pane
    $('uploadToggleBtn').onclick = () => $('uploadDrawer').classList.toggle('hidden');
    $('upCloseBtn').onclick = () => $('uploadDrawer').classList.add('hidden');
    $('upFileInput').onchange = e => stageUploadFiles(e.target.files);
    $('upMode').onchange = () => {
        const isBin = $('upMode').value === 'binary';
        $('upField').parentElement.classList.toggle('hidden', isBin);
        $('upFilename').parentElement.classList.toggle('hidden', isBin);
        $('upExtra').parentElement.classList.toggle('hidden', isBin);
    };
    $('upApplyBtn').onclick = applyFileUpload;

    const reqPane = $('reqPane');
    reqPane.addEventListener('dragover', e => {
        if (e.dataTransfer?.types?.includes('Files')) { e.preventDefault(); reqPane.classList.add('drop-active'); }
    });
    reqPane.addEventListener('dragleave', e => {
        if (!reqPane.contains(e.relatedTarget)) reqPane.classList.remove('drop-active');
    });
    reqPane.addEventListener('drop', e => {
        reqPane.classList.remove('drop-active');
        if (e.dataTransfer?.files?.length) {
            e.preventDefault();
            stageUploadFiles(e.dataTransfer.files);
            applyFileUpload();
        }
    });

    // Request Editor Tools
    $('prettyBody').onclick = () => fmtBody(true);
    $('minBody').onclick = () => fmtBody(false);
    $('syncClBtn').onclick = syncContentLength;
    $('encMenu').onclick = e => {
        const b = e.target.closest('[data-codec]');
        if (b) applyCodec(b.dataset.codec);
    };
    $('copyReqBtn').onclick = async () => {
        const txt = reqMode === 'hex' ? formatBytesForCopy(reqHex.selectedOrAllBytes(), 'hex') : utf8DecLoose.decode(reqBytes);
        await navigator.clipboard.writeText(txt);
        toast(reqMode === 'hex' ? 'Copied hex bytes' : 'Copied raw request');
    };
    $('lnReq').onchange = () => updateLineGutter(ta.value);
    $('wrapReq').onchange = e => { $('editor').classList.toggle('wrap', e.target.checked); updateLineGutter(ta.value); };
    $('editor').classList.toggle('wrap', $('wrapReq').checked);

    // Request Raw Find & Replace
    $('reqFindBtn').onclick = () => {
        if (reqMode === 'hex') { $('reqHexSearchIn').focus(); return; }
        const bar = $('reqFindBar');
        bar.classList.toggle('hidden');
        if (!bar.classList.contains('hidden')) { $('reqFindIn').focus(); runReqTextSearch(false); }
    };
    $('reqFindClose').onclick = () => $('reqFindBar').classList.add('hidden');
    $('reqFindIn').oninput = () => runReqTextSearch(false);
    $('reqFindIn').onkeydown = e => {
        if (e.key === 'Enter') { e.preventDefault(); if (!reqSearchHits.length) runReqTextSearch(true); else { reqSearchIdx = (reqSearchIdx + (e.shiftKey ? -1 : 1) + reqSearchHits.length) % reqSearchHits.length; $('reqFindCount').textContent = `${reqSearchIdx + 1}/${reqSearchHits.length}`; focusReqTextHit(); } }
        if (e.key === 'Escape') $('reqFindBar').classList.add('hidden');
    };
    $('reqFindCase').onclick = e => { e.currentTarget.classList.toggle('active'); runReqTextSearch(false); };
    $('reqFindRegex').onclick = e => { e.currentTarget.classList.toggle('active'); runReqTextSearch(false); };
    $('reqFindPrev').onclick = () => { if (reqSearchHits.length) { reqSearchIdx = (reqSearchIdx - 1 + reqSearchHits.length) % reqSearchHits.length; $('reqFindCount').textContent = `${reqSearchIdx + 1}/${reqSearchHits.length}`; focusReqTextHit(); } };
    $('reqFindNext').onclick = () => { if (reqSearchHits.length) { reqSearchIdx = (reqSearchIdx + 1) % reqSearchHits.length; $('reqFindCount').textContent = `${reqSearchIdx + 1}/${reqSearchHits.length}`; focusReqTextHit(); } };
    $('reqRepOne').onclick = () => replaceReqText(false);
    $('reqRepAll').onclick = () => replaceReqText(true);

    // Request Hex Editor Toolbar
    $('hexModeBtn').onclick = () => { reqHex.insertMode = !reqHex.insertMode; reqHex.nibble = 0; updateReqStatus(); reqHex.vp.focus(); };
    $('hexUndoBtn').onclick = () => reqHex.undo();
    $('hexRedoBtn').onclick = () => reqHex.redo();
    $('hexZeroBtn').onclick = () => { reqHex.fillSelection(0x00); reqHex.vp.focus(); };
    $('hexDelBtn').onclick = () => { reqHex.deleteSelection(false); reqHex.vp.focus(); };

    let hexPromptAction = 'insert';
    const openHexPrompt = (action, label, placeholder, showFmt) => {
        hexPromptAction = action;
        $('hexPromptLbl').textContent = label;
        $('hexPromptIn').placeholder = placeholder;
        $('hexPromptFmt').classList.toggle('hidden', !showFmt);
        $('hexPromptBar').classList.remove('hidden');
        $('hexPromptIn').focus();
        $('hexPromptIn').select();
    };
    $('hexInsBtn').onclick = () => openHexPrompt('insert', 'Insert at cursor:', 'e.g. 00 or 89 50 4e 47', true);
    $('hexFillBtn').onclick = () => openHexPrompt('fill', 'Fill selection with hex byte:', 'e.g. 41 or 00', false);
    $('hexPasteBtn').onclick = async () => {
        try {
            const clip = await navigator.clipboard.readText();
            if (clip) {
                const parsed = reqHex.col === 'hex' ? parseHexInput(clip) : null;
                reqHex.overwriteOrInsertSeq(parsed || utf8Enc.encode(clip));
                toast('Pasted into Hex Editor');
                return;
            }
        } catch { /* clipboard read permission denied -> show inline prompt */ }
        openHexPrompt('paste', 'Paste data:', 'Paste hex bytes or text…', true);
    };
    const applyHexPrompt = () => {
        const val = $('hexPromptIn').value;
        const fmt = $('hexPromptFmt').value;
        if (!val) return;
        if (hexPromptAction === 'fill') {
            const b = parseInt(val.trim().replace(/^0x/i, ''), 16);
            if (Number.isNaN(b) || b < 0 || b > 255) { toast('Enter a hex byte (00–FF)', true); return; }
            reqHex.fillSelection(b);
        } else {
            const seq = fmt === 'hex' ? parseHexInput(val) : utf8Enc.encode(val);
            if (!seq || !seq.length) { toast('Invalid hex sequence (use pairs like 89 50 4E 47)', true); return; }
            if (hexPromptAction === 'insert') reqHex.insertBytesAtCursor(seq);
            else reqHex.overwriteOrInsertSeq(seq);
        }
        $('hexPromptBar').classList.add('hidden');
        reqHex.vp.focus();
    };
    $('hexPromptOk').onclick = applyHexPrompt;
    $('hexPromptCancel').onclick = () => { $('hexPromptBar').classList.add('hidden'); reqHex.vp.focus(); };
    $('hexPromptIn').onkeydown = e => {
        if (e.key === 'Enter') { e.preventDefault(); applyHexPrompt(); }
        if (e.key === 'Escape') { $('hexPromptBar').classList.add('hidden'); reqHex.vp.focus(); }
    };

    $('reqHexCopyMenu').onclick = async e => {
        const b = e.target.closest('[data-hcopy]');
        if (!b) return;
        const slice = reqHex.selectedOrAllBytes();
        await navigator.clipboard.writeText(formatBytesForCopy(slice, b.dataset.hcopy));
        $('reqHexCopyMenu').open = false;
        toast(`Copied ${slice.length} byte(s)`);
    };

    const runReqHexSearch = () => {
        const res = reqHex.search($('reqHexSearchIn').value, $('reqHexSearchMode').value);
        $('reqHexMatchLbl').textContent = res.invalid ? 'hex?' : `${res.cur}/${res.total}`;
    };
    $('reqHexSearchIn').oninput = runReqHexSearch;
    $('reqHexSearchMode').onchange = runReqHexSearch;
    $('reqHexSearchIn').onkeydown = e => {
        if (e.key === 'Enter') { e.preventDefault(); const r = reqHex.stepHit(e.shiftKey ? -1 : 1); $('reqHexMatchLbl').textContent = `${r.cur}/${r.total}`; }
    };
    $('reqHexPrev').onclick = () => { const r = reqHex.stepHit(-1); $('reqHexMatchLbl').textContent = `${r.cur}/${r.total}`; };
    $('reqHexNext').onclick = () => { const r = reqHex.stepHit(1); $('reqHexMatchLbl').textContent = `${r.cur}/${r.total}`; };
    $('reqHexGotoBtn').onclick = () => { if (!reqHex.gotoOffset($('reqHexGotoIn').value)) toast('Invalid offset', true); };
    $('reqHexGotoIn').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); $('reqHexGotoBtn').click(); } };

    // Sidebar & Topbar Actions
    $('target').addEventListener('input', () => saveCurrentDraft());
    $('optTls').addEventListener('change', () => saveCurrentDraft());
    $('optRedir').addEventListener('change', () => saveCurrentDraft());
    $('optExact').addEventListener('change', () => saveCurrentDraft());
    $('optTimeout').addEventListener('change', () => saveCurrentDraft());

    $('addIn').addEventListener('paste', e => {
        const clip = e.clipboardData?.getData('text') || '';
        if (AUTO_IMPORT_RE.test(clip)) {
            e.preventDefault();
            $('addIn').value = clip;
            addCurl(clip);
        }
    });
    $('addBtn').onclick = () => addCurl();
    $('sendBtn').onclick = send;
    $('saveBtn').onclick = save;
    $('themeBtn').onclick = () => setTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
    $('histPrev').onclick = () => showEntry(currentSession().cur - 1);
    $('histNext').onclick = () => showEntry(currentSession().cur + 1);
    $('copyBtn').onclick = async () => {
        try { const r = await post('tocurl', options()); await navigator.clipboard.writeText(r.command); toast('Copied as cURL'); }
        catch (e) { toast(e.message, true); }
    };

    $('savedList').onclick = async e => {
        const del = e.target.closest('[data-del]');
        if (del) {
            const delId = del.dataset.del;
            const delIdx = saved.findIndex(x => x.id === delId);
            const wasSelected = selId === delId;
            if (!wasSelected) saveCurrentDraft();
            await api('requests?id=' + encodeURIComponent(delId), { method: 'DELETE' });
            sessions.delete(delId);
            await loadSaved(true);
            if (wasSelected) {
                if (saved.length > 0) {
                    const nextIdx = Math.max(0, Math.min(delIdx, saved.length - 1));
                    selId = saved[nextIdx].id;
                    activateSession(selId);
                } else {
                    selId = null;
                    sessions.delete(UNSAVED_KEY);
                    activateSession(UNSAVED_KEY);
                }
            } else {
                renderSaved();
                updateNav();
            }
            return;
        }
        const it = e.target.closest('.item');
        const s = it && saved.find(x => x.id === it.dataset.id);
        if (s) {
            if (selId === s.id) return;
            saveCurrentDraft();
            selId = s.id;
            activateSession(selId);
        }
    };
    $('clearSaved').onclick = async () => {
        await api('requests?all=1', { method: 'DELETE' });
        sessions.clear();
        selId = null;
        await loadSaved(true);
        activateSession(UNSAVED_KEY);
    };
    $('savedFilter').oninput = renderSaved;

    // Response Controls, Read-Only Hex Viewer & Sandboxed Renderer
    $('wrapResp').onchange = renderResp;
    $('respTabs').onclick = e => {
        const b = e.target.closest('button'); if (!b) return;
        view = b.dataset.v;
        document.querySelectorAll('#respTabs button').forEach(x => x.classList.toggle('active', x === b));
        renderResp();
    };
    $('copyRespBtn').onclick = async () => {
        const r = currentEntry()?.resp;
        if (!r || r.error) { toast('No response to copy', true); return; }
        if (view === 'hex') {
            const slice = respHex.selectedOrAllBytes();
            await navigator.clipboard.writeText(formatBytesForCopy(slice, 'hex'));
            toast(`Copied ${slice.length} B as hex`);
        } else {
            const txt = view === 'headers'
                ? r.headers.map(([n, v]) => `${n}: ${v}`).join('\n')
                : utf8DecLoose.decode(getRespBytes(r));
            await navigator.clipboard.writeText(txt);
            toast('Copied response');
        }
    };
    $('dlRespBtn').onclick = () => {
        const entry = currentEntry();
        const r = entry?.resp;
        if (!r || r.error) { toast('No response to download', true); return; }
        const bytes = getRespBytes(r);
        const ct = (getRespContentType(r).split(';')[0] || 'application/octet-stream').trim();
        const ext = Object.keys(MIME_MAP).find(k => MIME_MAP[k] === ct) || 'bin';
        const url = URL.createObjectURL(new Blob([bytes], { type: ct }));
        const a = document.createElement('a');
        a.href = url;
        a.download = `response-${entry.n}.${ext}`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    // Response Text Search
    $('respFindBtn').onclick = () => {
        const bar = $('respFindBar');
        bar.classList.toggle('hidden');
        if (!bar.classList.contains('hidden')) { $('respFindIn').focus(); renderResp(); }
        else renderResp();
    };
    $('respFindClose').onclick = () => { $('respFindBar').classList.add('hidden'); renderResp(); };
    $('respFindIn').oninput = () => { respSearchIdx = 0; renderResp(); };
    $('respFindCase').onclick = e => { e.currentTarget.classList.toggle('active'); renderResp(); };
    $('respFindPrev').onclick = () => { if (respSearchHits.length) { respSearchIdx = (respSearchIdx - 1 + respSearchHits.length) % respSearchHits.length; renderResp(); } };
    $('respFindNext').onclick = () => { if (respSearchHits.length) { respSearchIdx = (respSearchIdx + 1) % respSearchHits.length; renderResp(); } };
    $('respFindIn').onkeydown = e => {
        if (e.key === 'Enter') { e.preventDefault(); if (e.shiftKey) $('respFindPrev').click(); else $('respFindNext').click(); }
        if (e.key === 'Escape') $('respFindClose').click();
    };

    // Response Read-Only Hex Toolbar
    $('respHexScope').onchange = renderResp;
    $('respHexSelAll').onclick = () => {
        if (respHex.bytes.length) { respHex.anchor = 0; respHex.cursor = respHex.bytes.length - 1; respHex.render(); $('respHexStatus').innerHTML = respHex.inspectorHTML(); }
    };
    document.querySelectorAll('[data-rhcopy]').forEach(btn => {
        btn.onclick = async () => {
            const slice = respHex.selectedOrAllBytes();
            if (!slice.length) { toast('No response bytes', true); return; }
            await navigator.clipboard.writeText(formatBytesForCopy(slice, btn.dataset.rhcopy));
            toast(`Copied ${slice.length} byte(s)`);
        };
    });
    const runRespHexSearch = () => {
        const res = respHex.search($('respHexSearchIn').value, $('respHexSearchMode').value);
        $('respHexMatchLbl').textContent = res.invalid ? 'hex?' : `${res.cur}/${res.total}`;
    };
    $('respHexSearchIn').oninput = runRespHexSearch;
    $('respHexSearchMode').onchange = runRespHexSearch;
    $('respHexSearchIn').onkeydown = e => {
        if (e.key === 'Enter') { e.preventDefault(); const r = respHex.stepHit(e.shiftKey ? -1 : 1); $('respHexMatchLbl').textContent = `${r.cur}/${r.total}`; }
    };
    $('respHexPrev').onclick = () => { const r = respHex.stepHit(-1); $('respHexMatchLbl').textContent = `${r.cur}/${r.total}`; };
    $('respHexNext').onclick = () => { const r = respHex.stepHit(1); $('respHexMatchLbl').textContent = `${r.cur}/${r.total}`; };
    $('respHexGotoBtn').onclick = () => { if (!respHex.gotoOffset($('respHexGotoIn').value)) toast('Invalid offset', true); };
    $('respHexGotoIn').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); $('respHexGotoBtn').click(); } };

    // Sandboxed Renderer Controls
    $('renderAllowExt').onchange = () => { const r = currentEntry()?.resp; if (view === 'render' && r) renderSandboxedResponse(r); };
    $('renderLightBg').onchange = () => { const r = currentEntry()?.resp; if (view === 'render' && r) renderSandboxedResponse(r); };
    $('renderWidth').onchange = () => {
        const f = $('renderStage').querySelector('iframe');
        if (f) f.style.width = $('renderWidth').value;
    };

    // Close open <details> menus when clicking outside
    document.addEventListener('click', e => {
        document.querySelectorAll('details.menu[open]').forEach(m => {
            if (!m.contains(e.target)) m.open = false;
        });
    });

    activateSession(UNSAVED_KEY);
    loadSaved(true).then(() => {
        if (saved.length > 0 && !selId) {
            selId = saved[0].id;
            activateSession(selId);
        } else {
            renderSaved();
        }
    });
});
