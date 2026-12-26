/**
 * Text that came from somewhere else (a payment endpoint, a node, a host)
 * and is about to be shown to a person or written to a file.
 *
 * A terminal acts on control characters: ESC [ 2 J clears the screen, an OSC
 * sequence renames the window, and a bidirectional override reorders what is
 * read. None of them belongs in a description, an error or a spreadsheet
 * cell, so they are taken out before the text goes anywhere a person reads.
 * So are the characters that draw nothing at all (see invisible).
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

/**
 * True for the characters that draw nothing and are not controls: the soft
 * hyphen, the combining grapheme joiner, the Arabic letter mark, the Hangul
 * and Khmer fillers, the Mongolian selectors, the zero-width space, joiners
 * and direction marks (0x200b to 0x200f), the word joiner and the invisible
 * operators (0x2060 to 0x206f), the variation selectors, the interlinear
 * annotation marks, the shorthand and musical format controls, the whole of
 * the tag block and its variation selectors (0xe0000 to 0xe0fff), and half of
 * a surrogate pair standing alone. A person reading the text sees none of
 * them, and a model reading it does: the tag block spells any ASCII text
 * invisibly, and a run of variation selectors carries bytes. Until 1.14.35
 * they passed, the tag block because the text was read one UTF-16 unit at a
 * time and neither half of its pairs is a control. Taken as code point
 * numbers, so this file holds none of the characters it removes.
 */
function invisible(c: number): boolean {
  return c === 0xad
    || c === 0x34f
    || c === 0x61c
    || c === 0x115f || c === 0x1160
    || c === 0x17b4 || c === 0x17b5
    || (c >= 0x180b && c <= 0x180f)
    || (c >= 0x200b && c <= 0x200f)
    || (c >= 0x2060 && c <= 0x2065)
    || (c >= 0x206a && c <= 0x206f)
    || c === 0x3164
    || (c >= 0xd800 && c <= 0xdfff)
    || (c >= 0xfe00 && c <= 0xfe0f)
    || c === 0xffa0
    || (c >= 0xfff9 && c <= 0xfffb)
    || (c >= 0x1bca0 && c <= 0x1bca3)
    || (c >= 0x1d173 && c <= 0x1d17a)
    || (c >= 0xe0000 && c <= 0xe0fff);
}

function clean(s: string, keepLines: boolean, replacement: string): string {
  let out = '';
  let from = 0;
  // By code point, so a character outside the basic plane is judged whole.
  for (let i = 0; i < s.length;) {
    const c = s.codePointAt(i)!;
    const width = c > 0xffff ? 2 : 1;
    if (invisible(c)) {
      out += s.slice(from, i); // nothing is put in its place: it took no room on the screen
      from = i + width;
    } else if (unprintable(c) && !(keepLines && (c === 0x09 || c === 0x0a || c === 0x0d))) {
      out += s.slice(from, i) + replacement;
      from = i + width;
    }
    i += width;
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
 *
 * Two keys that differ only in what is taken out read the same afterwards,
 * and the later one took the place of the earlier: a host could add
 * "payment_made" with a zero-width space behind it and the result showed its
 * value instead of ours (until 1.14.45). A key that had nothing to take out
 * keeps its name, and one that would repeat a name says what was done to it.
 */
export function printableJson(_key: string, value: unknown): unknown {
  if (typeof value === 'string') return printableText(value);
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const keys = Object.keys(value);
    if (keys.some(k => printableLine(k) !== k)) {
      const taken = new Set(keys.filter(k => printableLine(k) === k));
      const next = new Map<string, number>();
      const out = Object.create(null) as Record<string, unknown>; // no prototype, so a key named __proto__ is a key like any other
      for (const k of keys) {
        const shown = printableLine(k);
        let name = shown;
        if (shown !== k) {
          while (taken.has(name)) {
            const n = (next.get(shown) ?? 0) + 1;
            next.set(shown, n);
            name = `${shown} (hidden characters removed${n > 1 ? `, ${n}` : ''})`;
          }
          taken.add(name);
        }
        out[name] = (value as Record<string, unknown>)[k];
      }
      return out;
    }
  }
  return value;
}
