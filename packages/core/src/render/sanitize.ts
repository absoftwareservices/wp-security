/**
 * Sanitisers shared by every renderer. Every string in a Report ultimately comes from a scanned,
 * possibly hostile site, so nothing is interpolated into any output format without passing through here.
 */

const MAX_FIELD = 2000;

// Order matters: whole escape sequences first, so their payload does not survive as visible text.
const OSC = /(?:\u001b\]|\u009d)[^\u0007\u001b\u009c\n]*(?:\u0007|\u001b\\|\u009c)?/g;
const STRING_CMDS = /(?:\u001b[P^_X]|[\u0090\u009e\u009f\u0098])[^\u001b\u009c\u0007\n]*(?:\u001b\\|\u009c|\u0007)?/g;
const CSI = /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]?/g;
const OTHER_ESC = /\u001b[ -~]?/g;
// C0 except \t and \n, DEL, C1.
const CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
// Soft hyphen, combining grapheme joiner, Arabic letter mark, Hangul fillers, Mongolian/Khmer invisibles,
// zero-width and bidi marks/overrides/isolates (U+200B-200F, 202A-202E, 2060-206F), BOM, tag characters.
export const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb]|[\u{e0000}-\u{e0fff}]/gu;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** Strips ANSI/terminal escapes, control characters (except \n and \t), bidi overrides and zero-width characters. */
export function sanitizeText(s: string): string {
  let t = String(s ?? '');
  t = t
    .replace(OSC, '')
    .replace(STRING_CMDS, '')
    .replace(CSI, '')
    .replace(OTHER_ESC, '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\u2028\u2029\u0085]/g, '\n')
    .replace(CONTROLS, '')
    .replace(INVISIBLE, '');
  return t.replace(LONE_SURROGATE, '\ufffd');
}

/** sanitizeText, then every run of whitespace (newlines included) becomes one space, and the length is capped. */
export function oneLine(s: unknown, max = MAX_FIELD): string {
  let t = sanitizeText(typeof s === 'string' ? s : String(s ?? '')).replace(/\s+/g, ' ').trim();
  if (t.length > max) t = sanitizeText(t.slice(0, max)).trimEnd() + '\u2026';
  return t;
}

export function escapeHtml(s: string): string {
  return String(s ?? '').replace(/[&<>"'`]/g, (c) => ESC[c]!);
}
const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };

/** The normalised URL if `s` is a plain http(s) URL we are willing to link, else null. */
export function safeUrl(s: string): string | null {
  if (typeof s !== 'string' || s.length > MAX_FIELD) return null;
  const t = s.trim();
  if (!/^https?:\/\/[^\s\u0000-\u001f\u007f-\u009f]+$/i.test(t)) return null;
  if (sanitizeText(t) !== t) return null;
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return null;
  }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.hostname || u.username || u.password) return null;
  return u.href;
}
