/**
 * The ledger: an append-only, hash-chained JSONL record of every spend this
 * process reserved, and what became of it.
 *
 * Budgets are enforced from it, so a reservation is written BEFORE the
 * signature exists. Check and append happen in one step under an exclusive
 * lock file, after the file has been re-read and the chain re-verified, so
 * two concurrent calls cannot both fit the last dollar, whether they come
 * from one process or from several agentwallet-mcp processes sharing the
 * file (two MCP clients configured with the same wallet and ledger). A
 * reservation whose signing fails is voided by a later line; the spend line
 * itself is never edited, so the chain stays verifiable.
 *
 * Each line carries the sha256 of the previous line's hash plus its own body.
 * The chain is verified on every read; a broken chain with a budget
 * configured refuses every spend until the operator looks at the file, and a
 * file that no longer holds what this process wrote is refused the same way.
 */
import { appendFileSync, existsSync, readFileSync, openSync, closeSync, fsyncSync, writeSync, unlinkSync, statSync, fstatSync, utimesSync, realpathSync, readSync } from 'node:fs';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { printableText, printableJson } from './text.js';
import { warnIfReadableByOthers } from './keyfile.js';
import { nativeCoinToken } from './wrapped-native.js';
import { DAY_MS, MONTH_MS, type Spent, units, rawToUnits, human, canonicalHost, hostMatches } from './policy.js';

/**
 * 'approval' is an ERC-20 allowance granted (approve, increaseAllowance, Permit2.approve): a spend the spender executes later, counted when granted.
 * 'rent' is the SOL an SPL send pays to create the recipient's token account (1.14.7): native, to the recipient, who owns the account and can close it for the lamports.
 */
export type SpendMethod = 'eip3009' | 'permit2' | 'transfer' | 'native' | 'spl' | 'autopay' | 'approval' | 'rent';
export interface SpendEntry {
  seq: number;
  ts: string;
  kind: 'spend';
  tool: string;
  mode: 'local' | 'hosted';
  wallet: string;
  chain_id: number;
  /** '' for the chain's own coin. */
  asset: string;
  asset_label: string;
  /** Human units of the asset. */
  amount: string;
  raw: string;
  /** Dollar value as a decimal string when the asset is a registry stablecoin, else null (not counted toward the dollar budget). */
  usd: string | null;
  to: string;
  host: string | null;
  resource: string | null;
  method: SpendMethod;
  proof: { nonce?: string; tx_hash?: string } | null;
  prev: string;
  hash: string;
}
export interface FollowEntry {
  seq: number;
  ts: string;
  kind: 'void' | 'settle';
  ref: number;
  outcome: string;
  detail: string | null;
  prev: string;
  hash: string;
}
export type Entry = SpendEntry | FollowEntry;
/** What a re-sent request was answered after its payment had already been answered "paid" (see Ledger.payments). */
export interface LastRetry { outcome: string; detail: string | null; at: string }

const GENESIS = '0'.repeat(64);
/** The longest line written. The 256 above 16 KB are for what evaluate() allows for the fields not known yet when a spend is checked, so a line that fitted before 1.14.50 still fits. */
const MAX_LINE = 16 * 1024 + 256;
/** How long a spend waits for another process to finish its own check-and-append. */
const LOCK_WAIT_MS = 10_000;
/** A lock older than this was left by a process that died holding it. */
const LOCK_STALE_MS = 30_000;
/** How many times a write starts over after finding its lock was taken over while it was still reading. */
const LOCK_LOST_TRIES = 3;
/** The lock this write took now belongs to another process (see Ledger.assertLockHeld). */
class LockLost extends Error {}
/** What a lock file holds: the holder's pid and a random token, so a release can tell its own lock from one taken after it. */
function lockToken(): string { return `${process.pid} ${randomBytes(8).toString('hex')}`; }
/** The lock file as one thing to compare: its mtime and its first line. null when it is gone. */
function lockIdentity(lockPath: string): { mtimeMs: number; line: string } | null {
  try { return { mtimeMs: statSync(lockPath).mtimeMs, line: readFileSync(lockPath, 'utf8').split(/\r?\n/)[0] }; } catch { return null; }
}
/**
 * The lock file of a ledger: beside the file its path leads to, so that a
 * server given a symbolic link to the ledger, or on Windows a short name for
 * it, takes the same lock as one given the file's own name. Until 1.14.49 the
 * lock stood beside the name each server was given, and two names were two
 * locks. The system's own resolution is asked first, because it alone knows
 * short names; some Windows volumes cannot answer it. null when the file is
 * not there to be followed.
 */
function lockPathOf(path: string): string | null {
  for (const real of [realpathSync.native, realpathSync]) {
    try { return real(path) + '.lock'; } catch { /* the next one, then null */ }
  }
  return null;
}
const warnedLinks = new Set<string>();
/**
 * One line on stderr when the ledger has a second hard link. Nothing leads
 * from one hard link to the other, so servers given different ones take
 * different locks. It is a warning and not a refusal: backup tools and
 * container images make hard links where only one server runs, and a spend
 * whose line does not follow the last one is refused anyway (assertNextLine).
 */
function warnIfHardLinked(path: string): void {
  if (warnedLinks.has(path)) return;
  try {
    const names = statSync(path).nlink;
    if (names > 1) {
      warnedLinks.add(path);
      console.error(`AgentWallet MCP: warning, the spend ledger ${path} has ${names} names on disk (hard links). Servers that open it under different names do not wait for each other: when two spend at the same moment, only one can go through, and the ledger then refuses every spend until it is repaired. Give every server the same path. If the other name is a backup, make it a copy.`);
    }
  } catch { /* reported by the read that follows */ }
}
const sleeper = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms: number): void { Atomics.wait(sleeper, 0, 0, ms); }

function hashOf(prev: string, body: Record<string, unknown>): string {
  return createHash('sha256').update(prev + '\n' + JSON.stringify(body)).digest('hex');
}

interface Chain { entries: Entry[]; last: string; seq: number; integrity: string | null }

/** Parse and verify a ledger file's text. A trailing line without its newline is still being written by another process and is not read. */
function parseChain(text: string): Chain {
  const complete = text.endsWith('\n') || !text.includes('\n') && text.trim() === '' ? text : text.slice(0, text.lastIndexOf('\n') + 1);
  const lines = complete.split('\n').filter(l => l.trim());
  const out: Chain = { entries: [], last: GENESIS, seq: 0, integrity: null };
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let e: Entry;
    try { e = JSON.parse(lines[i]); } catch { out.integrity = `line ${i + 1} is not JSON`; break; }
    // JSON that is not an object (null, a number, an array) used to reach the
    // destructuring below and stop the server with a TypeError (1.14.20).
    if (!e || typeof e !== 'object' || Array.isArray(e)) { out.integrity = `line ${i + 1} is not a ledger entry`; break; }
    const { hash, ...body } = e as Entry & Record<string, unknown>;
    if (e.prev !== prev || hashOf(prev, body) !== hash) { out.integrity = `chain broken at line ${i + 1} (seq ${e.seq})`; break; }
    if (e.seq !== out.seq + 1) { out.integrity = `sequence gap at line ${i + 1}`; break; }
    out.entries.push(e);
    out.seq = e.seq;
    prev = hash;
  }
  out.last = prev;
  return out;
}

export interface ReserveInput {
  tool: string; mode: 'local' | 'hosted'; wallet: string; chainId: number; asset: string; assetLabel: string;
  raw: string; decimals: number; usd: string | null; to: string; host: string | null; resource: string | null; method: SpendMethod;
  proof?: { nonce?: string; tx_hash?: string } | null;
}

export interface Limits {
  usd?: { daily?: string; monthly?: string; total?: string };
  native?: { daily?: string; monthly?: string; total?: string };
  /** Every per_host entry that matches the spend's host (policy.perHostRules); each is checked against the sum over the hosts its own pattern matches. */
  hosts?: Array<{ pattern: string; daily?: string; monthly?: string; per_payment?: string }>;
  unpriced: 'refuse' | 'allow';
  /** The operator wrote "refuse" in the policy file: it holds with or without a dollar limit (policy.unpricedRefusedByWord, 1.14.35). */
  unpricedByWord?: boolean;
  /** A ceiling on how many live spends of one method may be written in an hour, counted under the lock with the write (the hourly auto-pay limit). */
  perHour?: { method: SpendMethod; max: number; name: string };
}

export interface LedgerOptions {
  /** Tests shorten the wait for a held lock. */
  lockWaitMs?: number;
}

export class Ledger {
  readonly path: string | null;
  private entries: Entry[] = [];
  private last = GENESIS;
  private seq = 0;
  /** null = intact; otherwise what broke. Refreshed from the file on every read. */
  integrity: string | null = null;
  private webhook: { url: string; secret: string } | null = null;
  private lockWaitMs = LOCK_WAIT_MS;
  /** Where the lock was last found to belong (see lockPathOf). */
  private lockPath = '';
  /** Length in bytes of the file as last read: where the next line has to start. */
  private bytes = 0;
  /** The lock a write in progress took: its file and the token written into it. null between writes. */
  private held: { lockPath: string; token: string } | null = null;

  constructor(path: string | null, webhook?: { url: string; secret: string } | null, opts?: LedgerOptions) {
    this.path = path;
    this.webhook = webhook ?? null;
    if (opts?.lockWaitMs !== undefined) this.lockWaitMs = opts.lockWaitMs;
    if (path) {
      // Create it now so a permissions problem shows at startup, not at the first spend.
      if (!existsSync(path)) closeSync(openSync(path, 'a', 0o600));
      // A ledger this process creates is private to the operator. One that
      // was already there keeps the mode it has (a restored copy, a file made
      // by hand), and every spend line is appended to it; the operator is
      // told when other users can read it (1.14.38). The mode is not changed
      // here: several processes may share the file on purpose.
      else warnIfReadableByOthers(path, 'the spend ledger');
      warnIfHardLinked(path);
      this.sync();
    }
  }

  /**
   * Re-read the file so the sums include what every other process wrote.
   * The file must still begin with what this process has seen, line for
   * line; otherwise it was rewritten underneath us and nothing is adopted.
   */
  private sync(locked = false): void {
    if (!this.path) return;
    if (!existsSync(this.path)) { this.integrity = `the file was removed while this process was running (it held seq ${this.seq})`; return; }
    const raw = readFileSync(this.path);
    const text = raw.toString('utf8');
    const c = parseChain(text);
    const n = this.entries.length;
    if (c.entries.length < n || (n > 0 && c.entries[n - 1].hash !== this.last)) {
      this.integrity = c.integrity && c.entries.length < n ? c.integrity : `the file was rewritten underneath this process (it held seq ${this.seq} ending ${this.last.slice(0, 12)}, the file now ends at seq ${c.seq})`;
      return;
    }
    this.bytes = raw.length;
    this.entries = c.entries;
    this.seq = c.seq;
    this.last = c.last;
    this.integrity = c.integrity;
    // A last line with no newline is one another process is still writing,
    // and a reader skips it. Under the lock nobody is writing: the line was
    // left by a process that stopped mid-write (or an editor dropped the
    // final newline). Appending after it would join the new entry to it, and
    // the joined line is not JSON, so the spend just reserved would vanish
    // from every later read. Refuse instead, before anything is signed
    // (1.14.20).
    if (locked && !this.integrity && text.trim() !== '' && !text.endsWith('\n')) {
      this.integrity = 'the last line is incomplete (a process stopped while writing it, or the final newline was removed); remove that line or end the file with a newline';
    }
  }

  /**
   * Take the exclusive lock file; returns the release. A lock a dead process
   * left behind is cleared after LOCK_STALE_MS (reclaimStale). The release
   * removes the lock only while it still carries this call's token: a lock
   * this process held past the stale window and another process reclaimed
   * belongs to whoever took it next, and must not be removed from under them.
   */
  private lock(): () => void {
    if (!this.path) return () => {};
    // Asked on every write: the path may have become a link since the last one.
    const lockPath = this.lockPath = lockPathOf(this.path) ?? (this.lockPath || this.path + '.lock');
    const token = lockToken();
    const deadline = Date.now() + this.lockWaitMs;
    let deniedAt = 0;
    for (;;) {
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        try { writeSync(fd, `${token} ${new Date().toISOString()}\n`); } finally { closeSync(fd); }
        const held = { lockPath, token };
        this.held = held;
        return () => {
          if (this.held === held) this.held = null;
          if (!lockIdentity(lockPath)?.line.startsWith(token + ' ')) return; // reclaimed as stale and retaken, or already gone
          try { unlinkSync(lockPath); } catch { /* already gone */ }
        };
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        // On Windows a lock file that another process is just removing answers
        // EPERM until its last handle closes. Nothing was created, so asking
        // again is safe; a folder that really refuses is reported after a second.
        if (process.platform === 'win32' && code === 'EPERM') {
          deniedAt ||= Date.now();
          if (Date.now() - deniedAt < 1000 && Date.now() < deadline) { sleepSync(5); continue; }
        } else deniedAt = 0;
        // A link may lead into a folder this process cannot write to (1.14.49).
        if (code === 'EACCES' || code === 'EPERM' || code === 'EROFS') throw new Error(`The lock of the ledger at ${this.path} could not be created: ${(e as Error).message}. It stands beside the file that path leads to, so that every server takes the same one. Nothing was recorded. The server needs to be able to create files in that folder.`);
        if (code !== 'EEXIST') throw e;
      }
      this.reclaimStale(lockPath);
      if (Date.now() >= deadline) {
        throw new Error(`The ledger at ${this.path} is locked by another agentwallet-mcp process (${lockPath}) that did not finish within ${this.lockWaitMs} ms. Nothing was signed. If no other process is running, remove the lock file.`);
      }
      sleepSync(5);
    }
  }

  /**
   * Clear a lock left by a process that died holding it. The judgement that
   * the lock is stale and its removal are one step under a second file, the
   * claim, taken with 'wx' like the lock itself: a waiter that cannot take the
   * claim leaves the lock alone and retries, and the one that holds it looks
   * at the lock again (mtime and first line) before removing it, so a fresh
   * lock another waiter took in the meantime is never the one removed. Before
   * 1.14.12 the stat and the unlink were two calls with nothing between them,
   * and two waiters judging one stale lock could, between them, remove the
   * fresh lock one of them had just taken, after which both held the ledger
   * (reported privately, 2026-11-02). A claim older than the stale window was
   * itself left by a waiter that died inside this step and is removed the old
   * way; the step is a stat and an unlink, so that is the window that remains.
   */
  private reclaimStale(lockPath: string): void {
    const seen = lockIdentity(lockPath);
    if (!seen || Date.now() - seen.mtimeMs <= LOCK_STALE_MS) return; // gone, or live
    const claimPath = lockPath + '.reclaim';
    let fd: number;
    try {
      fd = openSync(claimPath, 'wx', 0o600);
    } catch (e) {
      if (process.platform === 'win32' && (e as NodeJS.ErrnoException).code === 'EPERM') return; // the claim is just being removed; retry the lock
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
      try { if (Date.now() - statSync(claimPath).mtimeMs > LOCK_STALE_MS) unlinkSync(claimPath); } catch { /* finished or cleared meanwhile */ }
      return; // another waiter is clearing it; retry the lock
    }
    try {
      try { writeSync(fd, `${lockToken()} ${new Date().toISOString()}\n`); } finally { closeSync(fd); }
      const now = lockIdentity(lockPath);
      if (now && now.mtimeMs === seen.mtimeMs && now.line === seen.line && Date.now() - now.mtimeMs > LOCK_STALE_MS) {
        try { unlinkSync(lockPath); } catch { /* gone meanwhile */ }
      }
    } finally {
      try { unlinkSync(claimPath); } catch { /* already gone */ }
    }
  }

  /**
   * Is the lock still this write's own? A waiter takes a lock for stale by
   * its age alone, so a holder whose read of the file outlasted the stale
   * window (a very large ledger on a slow or loaded host) could find another
   * process had taken the lock over, read the file as it stood before, and
   * written its own line. Appending then would put a second line on the same
   * `prev`: two spends passed against one budget, and a chain that no longer
   * verifies. Since 1.14.24 every append asks first, and a write that lost
   * its lock starts over from a fresh read (underLock). The lock is made
   * young again before the second look, so a waiter that had just judged it
   * stale sees a lock that changed and leaves it alone; what remains is the
   * same stat-and-unlink step reclaimStale describes.
   */
  private assertLockHeld(): void {
    const h = this.held;
    const mine = (): boolean => !!h && !!lockIdentity(h.lockPath)?.line.startsWith(h.token + ' ');
    if (!mine()) throw new LockLost();
    try { const now = new Date(); utimesSync(h!.lockPath, now, now); } catch { /* gone meanwhile; the second look says so */ }
    if (!mine()) throw new LockLost();
  }

  /** Take the lock, read the file afresh and do the work; start over when the lock was lost before the work could write. */
  private underLock<T>(work: () => T): T {
    for (let attempt = 1; ; attempt++) {
      const unlock = this.lock();
      try {
        this.sync(true);
        return work();
      } catch (e) {
        if (!(e instanceof LockLost)) throw e;
        if (attempt >= LOCK_LOST_TRIES) {
          throw new Error(`The ledger at ${this.path} could not be written: ${LOCK_LOST_TRIES} times in a row another agentwallet-mcp process took the lock over while this one was still reading the file (a read that outlasts ${LOCK_STALE_MS / 1000} s is taken for a process that died). Nothing was recorded or signed.`);
        }
      } finally { unlock(); }
    }
  }

  /**
   * Does the line just appended stand right after what this write read? Since
   * 1.14.49 the lock follows symbolic links, but a hard link, or one file
   * mounted into two containers, still gives a second server a lock of its
   * own. Two lines written at one moment then stand one behind the other: the
   * first follows the last line read and counts; the second does not, and its
   * writer stops here, before anything is signed. The file no longer
   * verifies after that and refuses every spend, but the budget held.
   * The same payment written twice in one millisecond is two equal lines, and
   * neither writer can tell which is its own, so a line found twice is refused.
   */
  private assertNextLine(line: string): void {
    const mine = Buffer.from(line + '\n');
    const fd = openSync(this.path as string, 'r');
    let tail: Buffer;
    try {
      tail = Buffer.alloc(Math.max(0, fstatSync(fd).size - this.bytes));
      for (let at = 0, n; at < tail.length && (n = readSync(fd, tail, at, tail.length - at, this.bytes + at)) > 0;) at += n;
    } finally { closeSync(fd); }
    if (tail.indexOf(mine) !== 0 || tail.indexOf(mine, mine.length) !== -1) {
      throw new Error(`Another process wrote to the ledger at ${this.path} at the same moment without waiting for this one's lock, so the line just written does not follow the last one and does not count. If it was a new spend, that spend was not signed; if it was the outcome of an earlier spend, that spend may have gone out and stays counted. That happens when servers reach one ledger under different names (a hard link, or a single file mounted into two containers). Give every server the same path, or mount the folder instead of the file, and look at the end of the ledger: while the line stands there it does not verify, and every spend is refused.`);
    }
    this.bytes += mine.length;
  }

  private append(body: Omit<Entry, 'hash' | 'prev' | 'seq' | 'ts'> & Record<string, unknown>): Entry {
    if (this.integrity) throw new Error(`The ledger at ${this.path} is not intact (${this.integrity}); refusing to record or spend until the operator has looked at it.`);
    if (this.path) this.assertLockHeld();
    const full = { seq: this.seq + 1, ts: new Date().toISOString(), ...body, prev: this.last } as Omit<Entry, 'hash'>;
    const hash = hashOf(this.last, full as unknown as Record<string, unknown>);
    const entry = { ...full, hash } as Entry;
    const line = JSON.stringify(entry);
    if (line.length > MAX_LINE) throw new Error('ledger entry too large');
    if (this.path) {
      const fd = openSync(this.path, 'a', 0o600);
      try {
        appendFileSync(fd, line + '\n');
        // A spend is on the disk before anything is signed, so a power loss
        // just after a payment does not give its budget back (1.14.50). The
        // lines that follow a spend are not flushed: a lost one leaves the
        // spend counted. Some file systems (network shares, some container
        // mounts) refuse the flush, and the line then stands as written.
        if (entry.kind === 'spend') { try { fsyncSync(fd); } catch { /* not supported here */ } }
      } finally { closeSync(fd); }
      this.assertNextLine(line);
    }
    this.entries.push(entry);
    this.seq = entry.seq;
    this.last = hash;
    this.notify(entry);
    return entry;
  }

  private notify(entry: Entry): void {
    const w = this.webhook;
    if (!w) return;
    const body = JSON.stringify(entry);
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'User-Agent': 'agentwallet-mcp' };
    if (w.secret) headers['X-AgentWallet-Signature'] = 'sha256=' + createHmac('sha256', w.secret).update(body).digest('hex');
    // Fire and forget: a webhook must never delay or fail a signature.
    fetch(w.url, { method: 'POST', headers, body, redirect: 'manual', signal: AbortSignal.timeout(10_000) })
      .then(r => { if (!(r.status >= 200 && r.status < 300)) console.error(`[agentwallet] webhook answered HTTP ${r.status} for ledger seq ${entry.seq}`); })
      .catch(e => console.error(`[agentwallet] webhook failed for ledger seq ${entry.seq}: ${(e as Error).message.split('\n')[0].replace(/:\/\/[^\s\/?#"'<>]*@/g, '://…@')}`));
  }

  /** Spends not voided, newest last. */
  private liveSpends(): SpendEntry[] {
    const voided = new Set(this.entries.filter(e => e.kind === 'void').map(e => (e as FollowEntry).ref));
    return this.entries.filter((e): e is SpendEntry => e.kind === 'spend' && !voided.has(e.seq));
  }

  /** Dollar sums over rolling windows from a fresh read of the file; nowMs for tests. `host` is a host or a per_host pattern: "*.example.com" sums every subdomain. */
  spentUsd(nowMs = Date.now(), host?: string): Spent {
    this.sync();
    return this.sumUsd(nowMs, host);
  }
  /** Live spends (not voided) with this method written since `sinceMs`, from a fresh read: the hourly auto-pay count across every process sharing the file (1.14.10). */
  countSince(method: SpendMethod, sinceMs: number): number {
    this.sync();
    return this.liveSpends().filter(e => e.method === method && Date.parse(e.ts) >= sinceMs).length;
  }

  spentNative(chainId: number, nowMs = Date.now()): Spent {
    this.sync();
    return this.sumNative(chainId, nowMs);
  }
  private sumUsd(nowMs: number, pattern?: string): Spent {
    // Lines are written with the canonical host, but a ledger from before 1.14.5
    // may hold "api.example.com." lines; they belong to the same host's sum
    // (hostMatches canonicalises both sides). A wildcard pattern sums every
    // host it matches: until 1.14.16 the sum was keyed by the exact host, so
    // a "*.example.com" ceiling was a separate ceiling per subdomain
    // (reported privately 2026-11-27).
    return this.sum(nowMs, e => (pattern === undefined || (e.host !== null && hostMatches(pattern, e.host))) && e.usd !== null ? units(e.usd!) : 0n);
  }
  private sumNative(chainId: number, nowMs: number): Spent {
    return this.sum(nowMs, e => {
      if (e.chain_id !== chainId) return 0n;
      if (e.asset === '') return rawToUnits(e.raw, nativeDecimalsOf(chainId));
      // The coin moved through its own token contract is the same coin (1.14.42).
      // An unlimited approval, granted where no policy stood, is no amount and is left out, as the dollar sum leaves it out.
      const coin = nativeCoinToken(chainId, e.asset);
      return coin && !(e.method === 'approval' && BigInt(e.raw) >= 1n << 128n) ? rawToUnits(e.raw, coin.decimals) : 0n;
    });
  }
  private sum(nowMs: number, f: (e: SpendEntry) => bigint): Spent {
    const out: Spent = { daily: 0n, monthly: 0n, total: 0n };
    for (const e of this.liveSpends()) {
      const v = f(e);
      if (v === 0n) continue;
      const t = Date.parse(e.ts);
      out.total += v;
      if (nowMs - t < MONTH_MS) out.monthly += v;
      if (nowMs - t < DAY_MS) out.daily += v;
    }
    return out;
  }

  /** Would this spend fit every limit, given what every process has written so far? The reason names the first limit it does not. `earlier` holds spends to count as if they were written, and nothing is (1.14.50). */
  check(input: ReserveInput, limits: Limits, nowMs = Date.now(), earlier: readonly ReserveInput[] = []): { ok: true } | { ok: false; reason: string } {
    this.sync();
    const written = this.entries;
    const ts = new Date(nowMs).toISOString();
    this.entries = [...written, ...earlier.map((e, i) => ({ seq: this.seq + 1 + i, ts, ...spendBody(e), prev: '', hash: '' }))];
    try { return this.evaluate(input, limits, nowMs); } finally { this.entries = written; }
  }

  private evaluate(input: ReserveInput, limits: Limits, nowMs: number): { ok: true } | { ok: false; reason: string } {
    if (this.integrity) return { ok: false, reason: `The ledger at ${this.path} is not intact (${this.integrity}); every spend is refused until the operator has looked at it.` };
    // A spend goes on one line, and one that does not fit cannot be recorded.
    // Only the append used to say so, so a quote for a very long URL answered
    // would_pay, and pay_x402 could ask a human before it failed (until
    // 1.14.50). The line is measured with the longest value of each field that
    // a quote or an early check does not know yet (the sequence number, the
    // tool, the wallet, the method, the nonce), so all of them get the answer
    // the reservation gets. The lines that follow a spend carry 300 characters
    // of detail at most and always fit.
    const length = JSON.stringify({
      seq: Number.MAX_SAFE_INTEGER, ts: new Date().toISOString(), ...spendBody(input),
      tool: input.tool.padEnd(32), wallet: input.wallet.padEnd(20), method: input.method.padEnd(8), proof: { nonce: '9'.repeat(88) }, prev: GENESIS, hash: GENESIS,
    }).length;
    if (length > MAX_LINE) {
      return { ok: false, reason: `The ledger records a spend on one line of at most ${MAX_LINE} characters, and this one could take ${length}${input.resource ? ` (${input.resource.length} of them for the URL it pays)` : ''}, so it could not be recorded; refused. Nothing was signed.${input.resource ? ' A shorter URL is needed.' : ''}` };
    }
    // On a few chains the coin also moves through a token contract (Celo is
    // one): a transfer there takes the native balance with a value of 0, so
    // it is a spend of the coin and native_budget counts it. Until 1.14.42 it
    // was an unpriced token, which nothing counted where unpriced spends pass.
    const coinToken = nativeCoinToken(input.chainId, input.asset);
    const isCoin = input.asset === '' || coinToken !== undefined;
    const amount18 = rawToUnits(input.raw, coinToken ? coinToken.decimals : input.decimals);
    // The hourly count of one method (the internal auto-pay). reserve() runs
    // this under the lock, after a fresh read, in the same step that writes
    // the line, so two processes sharing the file cannot both take the last
    // payment of the hour. The caller's own check reads the count without
    // the lock and the line was written later, at reservation: two processes
    // answering a 402 at the same moment both read a count under the limit
    // and both paid (reported privately 2026-12-01, 1.14.20).
    if (limits.perHour && input.method === limits.perHour.method) {
      const made = this.liveSpends().filter(e => e.method === input.method && Date.parse(e.ts) >= nowMs - 3_600_000).length;
      if (made >= limits.perHour.max) {
        return { ok: false, reason: `${made} automatic payments were already made in the last hour (${limits.perHour.name}=${limits.perHour.max}), counted from the ledger every process sharing it writes to; refusing another. Nothing was signed.` };
      }
    }
    // The per_host entries that bind this spend as a payment to its host. The
    // rent line of an SPL payment carries the host for the record but is paid
    // to the recipient's token account, not to the host, so no host ceiling
    // is asked about it; native_budget counts it, as before.
    const hostRules = input.host && input.method !== 'rent' ? (limits.hosts ?? []) : [];
    if (isCoin && hostRules.length && limits.unpriced === 'refuse') {
      // A per_host ceiling is in dollars and the host names the asset it is
      // paid in. Until 1.14.17 a chain with a native_budget entry skipped
      // this refusal, so a host under a ceiling of 0.25 a payment and 2 a day
      // that asked for the chain's coin was held by native_budget alone, and
      // its per_payment figure was compared with the coin amount as if a coin
      // were a dollar (reported privately 2026-11-30). native_budget counts
      // the coin; it cannot stand in for a ceiling in dollars on one host.
      return { ok: false, reason: `policy: ${input.assetLabel} on chain ${input.chainId} is the chain's own coin, which the dollar ceiling per_host["${hostRules[0].pattern}"] cannot price; refused (set unpriced_spends to "allow" in the policy to let hosts with a ceiling be paid in assets the ceiling cannot price; native_budget.${input.chainId} still counts the coin). Nothing was signed.` };
    }
    if (isCoin) {
      // The chain's own coin is counted by native_budget alone; the dollar
      // budget has no price for it. Until 1.14.10 a chain with no
      // native_budget entry fell through here with nothing checked, so a
      // policy of "budget daily 0.5, unpriced_spends refuse" bounded every
      // stablecoin payment and no native one (reported privately
      // 2026-11-02). Now such a spend is what it is to the dollar budget, an
      // unpriced spend, and the unpriced rule decides it.
      if (limits.native) {
        const r = refusal(limits.native, this.sumNative(input.chainId, nowMs), amount18, `native_budget.${input.chainId}`);
        if (r) return { ok: false, reason: r };
      } else if (limits.unpriced === 'refuse' && (limits.usd || limits.hosts?.length)) {
        return { ok: false, reason: `policy: ${input.assetLabel} on chain ${input.chainId} is the chain's own coin, which the dollar budget cannot price, and the policy has no native_budget.${input.chainId}; refused (add native_budget.${input.chainId} to the policy to count it, or set unpriced_spends to "allow" to let native spends through uncounted). Nothing was signed.` };
      } else if (limits.unpricedByWord) {
        // The word the operator wrote holds where no dollar limit stands
        // (1.14.35). Until then it was asked only beside a budget or a
        // matching per_host entry, so under "unpriced_spends refuse" and a
        // native_budget for one chain, the coin of every other chain went
        // out uncounted.
        return { ok: false, reason: `policy: ${input.assetLabel} on chain ${input.chainId} is the chain's own coin, which no dollar limit can price, the policy has no native_budget.${input.chainId}, and it sets unpriced_spends to "refuse"; refused (add native_budget.${input.chainId} to the policy to count it, or set unpriced_spends to "allow" to let native spends through uncounted). Nothing was signed.` };
      }
    } else if (input.usd === null) {
      if (limits.unpriced === 'refuse' && (limits.usd || limits.hosts?.length)) {
        return { ok: false, reason: `policy: ${input.assetLabel} on chain ${input.chainId} is not a registry stablecoin, so the dollar budget cannot count it; refused (set unpriced_spends to "allow" in the policy to let such spends through uncounted).` };
      }
      if (limits.unpricedByWord) {
        // The same for a token no dollar limit can price (1.14.35).
        return { ok: false, reason: `policy: ${input.assetLabel} on chain ${input.chainId} is not a registry stablecoin, so no dollar limit can price it, and the policy sets unpriced_spends to "refuse"; refused (set unpriced_spends to "allow" in the policy to let such spends through uncounted). Nothing was signed.` };
      }
    }
    // per_payment binds every spend that names the host, here, where every
    // path reserves. It used to be checked by pay_x402 alone, so the hosted
    // 402 auto-pay, which reaches the ledger through /send, paid the API host
    // up to AGENTWALLET_MAX_AUTOPAY whatever the entry said (reported
    // privately 2026-11-30, 1.14.17). A spend no dollar figure can price
    // gets here only under unpriced_spends "allow", and is then compared in
    // its own units, as pay_x402 has always done.
    for (const rule of hostRules) {
      if (!rule.per_payment) continue;
      const asked = input.usd !== null ? units(input.usd) : amount18;
      if (asked > units(rule.per_payment)) {
        return { ok: false, reason: `policy per_host["${rule.pattern}"].per_payment is ${rule.per_payment}, below the ${human(asked)} ${input.assetLabel} of this payment; refused. Nothing was signed. Only the operator can raise it.` };
      }
    }
    if (input.usd !== null) {
      const usd18 = units(input.usd);
      const r = refusal(limits.usd, this.sumUsd(nowMs), usd18, 'budget');
      if (r) return { ok: false, reason: r };
      // Every per_host entry that matches the host binds, each against the
      // sum over the hosts its own pattern matches (1.14.16).
      if (input.host) for (const rule of limits.hosts ?? []) {
        const h = refusal({ daily: rule.daily, monthly: rule.monthly }, this.sumUsd(nowMs, rule.pattern), usd18, `per_host["${rule.pattern}"]`);
        if (h) return { ok: false, reason: h };
      }
    }
    return { ok: true };
  }

  /** Re-read, check and record in one step under the lock. Returns the spend's seq. */
  reserve(input: ReserveInput, limits: Limits): number {
    return this.underLock(() => {
      const c = this.evaluate(input, limits, Date.now());
      if (!c.ok) throw new Error(c.reason);
      return this.append(spendBody(input)).seq;
    });
  }

  /** A follow-up line, written under the lock after a fresh read so it chains onto whatever any process wrote last. */
  private follow(body: Omit<FollowEntry, 'hash' | 'prev' | 'seq' | 'ts'>): void {
    this.underLock(() => { this.append(body as unknown as Omit<Entry, 'hash' | 'prev' | 'seq' | 'ts'> & Record<string, unknown>); });
  }

  /** The spend never happened (signing or broadcast failed before anything left this process). */
  void(ref: number, detail: string): void {
    try { this.follow({ kind: 'void', ref, outcome: 'void', detail: printableText(detail).slice(0, 300) }); } catch (e) { console.error(`[agentwallet] ledger void failed: ${(e as Error).message}`); }
  }
  /** What the endpoint or chain said afterwards. Never throws: the payment already happened. */
  settle(ref: number, outcome: string, detail: string | null): void {
    try { this.follow({ kind: 'settle', ref, outcome: printableText(outcome).slice(0, 40), detail: detail ? printableText(detail).slice(0, 300) : null }); } catch (e) { console.error(`[agentwallet] ledger settle failed: ${(e as Error).message}`); }
  }

  size(): number { this.sync(); return this.entries.length; }

  /**
   * Spends newest first with their latest follow-up folded in, from a fresh read.
   *
   * 1.14.23: a "paid" answer stays. A repeat call inside the window re-sends
   * the same authorization and settles that request's answer onto the same
   * spend; an endpoint that already settled the nonce answers the repeat with
   * a refusal, and the latest line used to win, so a paid payment read
   * "refused" here and in the receipts. A later settle line that is not
   * "paid" is now shown beside the payment as last_retry and does not replace
   * its outcome. The file is unchanged: it holds every line in order, and the
   * budget sums never read an outcome.
   */
  payments(opts: { limit: number; host?: string; outcome?: string; since?: number }): Array<Record<string, unknown>> {
    this.sync();
    const follow = new Map<number, FollowEntry>();
    const retries = new Map<number, LastRetry>();
    for (const e of this.entries) {
      if (e.kind === 'spend') continue;
      const f = e as FollowEntry;
      const held = follow.get(f.ref);
      if (held && held.kind === 'settle' && held.outcome === 'paid' && f.kind === 'settle' && f.outcome !== 'paid') {
        retries.set(f.ref, { outcome: f.outcome, detail: f.detail, at: f.ts });
        continue;
      }
      follow.set(f.ref, f);
    }
    const out: Array<Record<string, unknown>> = [];
    for (let i = this.entries.length - 1; i >= 0 && out.length < opts.limit; i--) {
      const e = this.entries[i];
      if (e.kind !== 'spend') continue;
      if (opts.host !== undefined && (e.host === null || canonicalHost(e.host) !== canonicalHost(opts.host))) continue;
      if (opts.since !== undefined && Date.parse(e.ts) < opts.since) continue;
      const f = follow.get(e.seq);
      const outcome = f ? f.outcome : 'signed';
      if (opts.outcome !== undefined && outcome !== opts.outcome) continue;
      const { prev: _p, hash: _h, kind: _k, ...rest } = e;
      const retry = retries.get(e.seq);
      // What an endpoint or a node said is kept printable on the way out
      // (1.14.30), for list_payments and both exports: a line written by an
      // earlier version may hold a control character or a direction override.
      const shown = (v: unknown) => typeof v === 'string' ? printableText(v) : v;
      const row: Record<string, unknown> = {};
      for (const [k, v] of Object.entries({ ...rest, outcome, outcome_detail: f?.detail ?? null, outcome_at: f?.ts ?? null })) row[k] = shown(v);
      if (retry) row.last_retry = { outcome: shown(retry.outcome), detail: shown(retry.detail), at: retry.at };
      out.push(row);
    }
    return out;
  }

  /** CSV of every spend, oldest first. RFC 4180 quoting; a cell starting with = + - @, with or without white space in front, is prefixed so a spreadsheet cannot run it. */
  csv(since?: number, until?: number): string {
    const cols = ['seq', 'ts', 'tool', 'mode', 'wallet', 'chain_id', 'asset', 'asset_label', 'amount', 'usd', 'to', 'host', 'resource', 'method', 'proof', 'outcome', 'outcome_detail', 'outcome_at'];
    const rows = this.payments({ limit: Number.MAX_SAFE_INTEGER, since }).reverse().filter(r => until === undefined || Date.parse(String(r.ts)) <= until);
    const cell = (v: unknown) => {
      let s = v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
      s = printableText(s); // a line written before 1.14.29 may hold an escape sequence an endpoint sent
      if (/^\s*[=+\-@]|^[\t\r]/.test(s)) s = "'" + s;
      return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    return [cols.join(','), ...rows.map(r => cols.map(c => cell(r[c])).join(','))].join('\r\n') + '\r\n';
  }

  /** JSONL of every spend, oldest first. */
  jsonl(since?: number, until?: number): string {
    return this.payments({ limit: Number.MAX_SAFE_INTEGER, since }).reverse().filter(r => until === undefined || Date.parse(String(r.ts)) <= until).map(r => JSON.stringify(r, printableJson)).join('\n') + '\n';
  }
}

/** What the line of a spend says, apart from its place in the chain. */
function spendBody(input: ReserveInput) {
  return {
    kind: 'spend' as const, tool: input.tool, mode: input.mode, wallet: input.wallet, chain_id: input.chainId, asset: input.asset, asset_label: input.assetLabel,
    amount: human(rawToUnits(input.raw, input.decimals)), raw: input.raw, usd: input.usd, to: input.to, host: input.host, resource: input.resource, method: input.method, proof: input.proof ?? null,
  };
}

function refusal(w: { daily?: string; monthly?: string; total?: string } | undefined, spent: Spent, amount: bigint, what: string): string | null {
  if (!w) return null;
  for (const k of ['daily', 'monthly', 'total'] as const) {
    const lim = w[k];
    if (!lim) continue;
    const l = units(lim);
    if (spent[k] + amount > l) {
      const left = l - spent[k] < 0n ? 0n : l - spent[k];
      return `policy ${what} ${k === 'total' ? 'lifetime' : k} budget of ${lim} would be exceeded: ${human(spent[k])} already spent in the window, ${human(amount)} requested, ${human(left)} remaining. Nothing was signed. Only the operator can raise the budget.`;
    }
  }
  return null;
}

function nativeDecimalsOf(chainId: number): number {
  return chainId >= 900 && chainId <= 902 ? 9 : 18;
}
