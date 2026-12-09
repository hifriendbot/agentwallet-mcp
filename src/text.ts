/**
 * Text that came from somewhere else (a payment endpoint, a node, a host)
 * and is about to be shown to a person or written to a file.
 *
 * A terminal acts on control characters: ESC [ 2 J clears the screen, an OSC
 * sequence renames the window, and a bidirectional override reorders what is
 * read. None of them belongs in a description, an error or a spreadsheet
 * cell, so they are taken out before the text goes anywhere a person reads.
 */

/**
 * True for the C0 controls, DEL, the C1 controls, the Unicode line and
 * paragraph separators (0x2028, 0x2029), the bidirectional embeddings,
 * overrides and isolates (0x202a to 0x202e, 0x2066 to 0x2069) and the byte
 * order mark (0xfeff). Written as code unit numbers so this file holds none
 * of the characters it removes.
 */
function unprintable(c: number): boolean {
  return c <= 0x1f
    || (c >= 0x7f && c <= 0x9f)
    || c === 0x2028 || c === 0x2029
    || (c >= 0x202a && c <= 0x202e)
    || (c >= 0x2066 && c <= 0x2069)
    || c === 0xfeff;
}

function clean(s: string, keepLines: boolean, replacement: string): string {
  let out = '';
  let from = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!unprintable(c)) continue;
    if (keepLines && (c === 0x09 || c === 0x0a || c === 0x0d)) continue;
    out += s.slice(from, i) + replacement;
    from = i + 1;
  }
  return from === 0 ? s : out + s.slice(from);
}

/** One line of printable text: every control character becomes a space. */
export function printableLine(s: string): string {
  return clean(s, false, ' ');
}

/** Printable text that may span lines: tab, line feed and carriage return stay, every other control character goes. */
export function printableText(s: string): string {
  return clean(s, true, '');
}

/** A short label (a token symbol, a tag) with every control character removed and nothing put in its place. */
export function printableLabel(s: string): string {
  return clean(s, false, '');
}

/**
 * A replacer for JSON.stringify that makes every string printable, the keys
 * of an object included. JSON escapes the C0 controls by itself and leaves
 * the C1 controls, the line separators and the direction overrides as they
 * are, so a result built from an endpoint's or a token's text could still
 * carry them to a terminal (1.14.30).
 */
export function printableJson(_key: string, value: unknown): unknown {
  if (typeof value === 'string') return printableText(value);
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const keys = Object.keys(value);
    if (keys.some(k => printableLine(k) !== k)) {
      const out: Record<string, unknown> = {};
      for (const k of keys) out[printableLine(k)] = (value as Record<string, unknown>)[k];
      return out;
    }
  }
  return value;
}
