/**
 * Encrypted keyfiles.
 *
 * A plaintext key in an environment variable or a file is readable by anything
 * that can read the process or the disk. This format keeps it under a
 * passphrase: scrypt (N=2^17, r=8, p=1) derives a 256-bit key, AES-256-GCM
 * seals the material, and the parameters travel in the file so they can be
 * raised later without a format change. Node's own crypto only; no new
 * dependency.
 *
 * The passphrase comes from AGENTWALLET_KEYFILE_PASSPHRASE or the file named
 * by AGENTWALLET_KEYFILE_PASSPHRASE_FILE. Both EVM and Solana keyfiles accept
 * the format; a plain keyfile still works unchanged.
 */
import { randomBytes, scryptSync, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';
import { getSystemErrorMap } from 'node:util';

export const KEYFILE_MARKER = 'agentwallet-keyfile';
const SCRYPT = { N: 1 << 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
/* What a file may ask of the reader. encryptKeyfile has written N=2^17, r=8,
   p=1 since the format began, so nothing it wrote is below that floor; a
   file that names less was not written by this tool, and opening it would
   accept a passphrase guess at a fraction of the published cost. The ceiling
   bounds the time a file can make the server spend before the first key use:
   maxmem already bounded the memory, and nothing bounded p (1.14.20). */
const SCRYPT_MAX = { r: 16, p: 16 };

export interface EncryptedKeyfile {
  [KEYFILE_MARKER]: 1;
  kdf: 'scrypt';
  N: number; r: number; p: number;
  salt: string;
  cipher: 'aes-256-gcm';
  iv: string;
  tag: string;
  ct: string;
  /** What the material is for, so a human can tell the files apart. Never the key. */
  family?: 'evm' | 'solana';
}

export function isEncryptedKeyfile(text: string): boolean {
  const t = text.trim();
  if (!t.startsWith('{')) return false;
  try { const j = JSON.parse(t); return j && typeof j === 'object' && j[KEYFILE_MARKER] === 1; } catch { return false; }
}

export function encryptKeyfile(material: string, passphrase: string, family?: 'evm' | 'solana'): string {
  if (passphrase.length < 8) throw new Error('The passphrase must be at least 8 characters.');
  const salt = randomBytes(16);
  const key = scryptSync(passphrase, salt, 32, SCRYPT);
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(material, 'utf8')), c.final()]);
  const out: EncryptedKeyfile = {
    [KEYFILE_MARKER]: 1, kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('base64'),
    cipher: 'aes-256-gcm', iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64'), ...(family ? { family } : {}),
  };
  key.fill(0);
  return JSON.stringify(out, null, 2) + '\n';
}

export function decryptKeyfile(text: string, passphrase: string): string {
  let j: EncryptedKeyfile;
  try { j = JSON.parse(text); } catch { throw new Error('The encrypted keyfile is not valid JSON.'); }
  if (j[KEYFILE_MARKER] !== 1 || j.kdf !== 'scrypt' || j.cipher !== 'aes-256-gcm') throw new Error('The encrypted keyfile has an unknown format version, kdf or cipher.');
  for (const [k, v] of Object.entries({ N: j.N, r: j.r, p: j.p })) if (!Number.isInteger(v) || v <= 0 || v > 1 << 22) throw new Error(`The encrypted keyfile has an invalid scrypt parameter ${k}.`);
  if (j.N < SCRYPT.N || j.r < SCRYPT.r) throw new Error(`The encrypted keyfile names weaker scrypt parameters (N=${j.N}, r=${j.r}) than this tool has ever written (N=${SCRYPT.N}, r=${SCRYPT.r}); refused. Seal the key again with "npx agentwallet-mcp encrypt-keyfile".`);
  if (j.r > SCRYPT_MAX.r || j.p > SCRYPT_MAX.p) throw new Error(`The encrypted keyfile names scrypt parameters (r=${j.r}, p=${j.p}) above what this tool will run (r up to ${SCRYPT_MAX.r}, p up to ${SCRYPT_MAX.p}); refused.`);
  const salt = Buffer.from(String(j.salt), 'base64');
  const iv = Buffer.from(String(j.iv), 'base64');
  const tag = Buffer.from(String(j.tag), 'base64');
  const ct = Buffer.from(String(j.ct), 'base64');
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) throw new Error('The encrypted keyfile has a malformed salt, iv or tag.');
  const key = scryptSync(passphrase, salt, 32, { N: j.N, r: j.r, p: j.p, maxmem: SCRYPT.maxmem });
  try {
    const d = createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    const out = Buffer.concat([d.update(ct), d.final()]).toString('utf8');
    return out;
  } catch {
    throw new Error('The keyfile could not be decrypted: wrong passphrase or a damaged file. The passphrase and the key are never logged.');
  } finally {
    key.fill(0);
  }
}

/**
 * The refusal for a secret's file that could not be opened. The value is left
 * out, because the key or the passphrase itself may stand in the setting that
 * takes the path, and Node's own message repeats the path, so only the
 * system's reason is taken from it. Until 1.14.49 the start-up error printed
 * both. What helps with a mistyped path is said without the value: how it is
 * read. An error that is not the file system's (a wrong passphrase, a damaged
 * file) comes after the file was read, so the value is a path, and it is named.
 */
export function secretFileError(setting: string, file: string, e: unknown, instead: string): string {
  const err = e as NodeJS.ErrnoException;
  if (typeof err?.syscall !== 'string') return `Could not read ${setting} at ${file}: ${err?.message ?? String(e)}`;
  const reason = getSystemErrorMap().get(err.errno ?? 0)?.[1];
  return `Could not read the file that ${setting} names (${err.code}${reason ? `: ${reason}` : ''}). The value is not shown because it may be the secret itself: ${setting} takes the path of a file${instead}. ` +
    (isAbsolute(file) ? 'The path is taken exactly as written.' : `It is not a full path, so it was looked for from the folder this program was started in, ${process.cwd()}.`) + ' "~" and variables in it are not expanded.';
}

// What a copy leaves around a key: quotes, brackets and the punctuation of the
// line it stood on. No dot is taken from the front, so ./ still marks a path.
const AROUND_START = /^[\s"'`\u201c\u201d\u2018\u2019<(]*(?:(?:export\s+)?[A-Z][A-Z0-9_]*=(?![=\s]|$))?["'`\u201c\u201d\u2018\u2019<(]*/;
const AROUND_END = /(?:\\n|[\s"'`\u201c\u201d\u2018\u2019>),;.\\])+$/;

/**
 * Is this whole value a secret rather than a path: a key in one of the forms
 * the key settings take (64 hex characters; a Solana key as base58, base64 or
 * an array of numbers), or a recovery phrase? Hardly any path looks like that,
 * and a relative one that does can be written with ./ in front (1.14.49).
 *
 * The Solana key setting reads base64 with or without its padding, with - and
 * _ for + and /, over several lines, and with other characters around it. So a
 * key is recognized here with what a copy leaves around it (see above, and the
 * name of the setting), with invisible characters in it and broken over lines.
 *
 * Base64 may begin with a slash, as a full path does. What tells them apart is
 * the folder: without padding, a value in a folder that exists is a path. The
 * root does not count, and neither does a value that begins with two slashes,
 * which Windows would look for on the network (1.14.50).
 */
export function looksLikeKey(value: string): boolean {
  const t = value.replace(/[\u200b-\u200d\u2060\ufeff]/g, '').replace(AROUND_START, '').replace(AROUND_END, '');
  if (/^\[\s*\d{1,3}(\s*,\s*\d{1,3}){31,}\s*\]$/.test(t)) return true;
  if (/^[a-z]{3,8}(\s+[a-z]{3,8})+$/.test(t) && [12, 15, 18, 21, 24].includes(t.split(/\s+/).length)) return true;
  const k = t.replace(/\\(?=\r?\n)|\s+/g, '');
  if (/^(0x)?([0-9a-f]{64}|[0-9a-f]{128})$/i.test(k) || /^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(k)) return true;
  if (/^([\w+/-]{86}|[\w+/-]{128})=+$/.test(k) || /^([\w-]{86}|[\w-]{128})$/.test(k)) return true;
  if (!/^([A-Za-z0-9+/]{86}|[A-Za-z0-9+/]{128})$/.test(k)) return false;
  return !(/^\/[^/]/.test(t) && dirname(t) !== '/' && existsSync(dirname(t)));
}

const warnedPaths = new Set<string>();
/**
 * One line on stderr when a file that should be private to the operator can
 * be read by other users of the machine (any group or other permission bit,
 * as the keyfile check reads it). Once per path, never on Windows, where the
 * mode bits say nothing, and silent when the file cannot be looked at: the
 * read that follows reports that.
 */
export function warnIfReadableByOthers(path: string, what: string): void {
  if (process.platform === 'win32' || warnedPaths.has(path)) return;
  try {
    const mode = statSync(path).mode & 0o777;
    if (mode & 0o077) {
      warnedPaths.add(path);
      console.error(`AgentWallet MCP: warning, ${what} ${path} is readable by other users (mode ${mode.toString(8)}); chmod 600 it.`);
    }
  } catch { /* reported by the read that follows */ }
}

/** The passphrase the operator configured, or a refusal naming the variables. */
export function keyfilePassphrase(env: NodeJS.ProcessEnv = process.env): string {
  const inline = env.AGENTWALLET_KEYFILE_PASSPHRASE;
  const file = (env.AGENTWALLET_KEYFILE_PASSPHRASE_FILE || '').trim();
  if (inline !== undefined && file) throw new Error('Both AGENTWALLET_KEYFILE_PASSPHRASE and AGENTWALLET_KEYFILE_PASSPHRASE_FILE are set; keep one.');
  if (inline !== undefined) {
    if (!inline) throw new Error('AGENTWALLET_KEYFILE_PASSPHRASE is set but blank.');
    return inline;
  }
  if (file) {
    // The keyfile is warned about when other users can read it; the file
    // that opens it was not looked at (until 1.14.38). A warning, as there:
    // the file is the operator's.
    warnIfReadableByOthers(file, 'AGENTWALLET_KEYFILE_PASSPHRASE_FILE');
    let t: string;
    try { t = readFileSync(file, 'utf8'); } catch (e) { throw new Error(secretFileError('AGENTWALLET_KEYFILE_PASSPHRASE_FILE', file, e, ', and a passphrase belongs in AGENTWALLET_KEYFILE_PASSPHRASE')); }
    t = t.replace(/\r?\n$/, '');
    if (!t) throw new Error(`AGENTWALLET_KEYFILE_PASSPHRASE_FILE at ${file} is empty.`);
    return t;
  }
  throw new Error('The keyfile is encrypted but no passphrase is configured. Set AGENTWALLET_KEYFILE_PASSPHRASE or AGENTWALLET_KEYFILE_PASSPHRASE_FILE.');
}

/** Read a keyfile's material, decrypting it when it is in the encrypted format. */
export function openKeyfile(text: string, env: NodeJS.ProcessEnv = process.env): string {
  return isEncryptedKeyfile(text) ? decryptKeyfile(text, keyfilePassphrase(env)) : text;
}

/** Constant-time equality for two short secrets (used by tests and the CLI's confirm step). */
export function secretsEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}
