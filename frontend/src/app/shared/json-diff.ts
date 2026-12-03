/**
 * A line-by-line diff of two JSON documents, built from their structure.
 *
 * The documents are walked together rather than printed and compared as text,
 * so a changed value stays inside the object it belongs to: the braces and keys
 * around it are shared context, and only the value itself is marked.
 */

export type JsonDiffKind = 'same' | 'added' | 'removed';

export interface JsonDiffLine {
  kind: JsonDiffKind;
  /** Nesting level, for indentation. */
  depth: number;
  /** The line's text without indentation, as pretty-printed JSON. */
  text: string;
}

/** A run of unchanged lines hidden behind a "show" control. */
export interface JsonDiffFold {
  fold: true;
  /** Index into the full line list of the first hidden line. */
  start: number;
  count: number;
}

export type JsonDiffRow = (JsonDiffLine & { fold?: false; index: number }) | JsonDiffFold;

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function isObject(value: unknown): value is Record<string, Json> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function equal(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Print a value as pretty JSON lines, every line with the same kind. */
function print(
  value: Json,
  depth: number,
  prefix: string,
  comma: string,
  kind: JsonDiffKind,
  out: JsonDiffLine[],
): void {
  if (Array.isArray(value) && value.length) {
    out.push({ kind, depth, text: `${prefix}[` });
    value.forEach((item, i) =>
      print(item, depth + 1, '', i < value.length - 1 ? ',' : '', kind, out),
    );
    out.push({ kind, depth, text: `]${comma}` });
  } else if (isObject(value) && Object.keys(value).length) {
    const keys = Object.keys(value);
    out.push({ kind, depth, text: `${prefix}{` });
    keys.forEach((key, i) =>
      print(
        value[key],
        depth + 1,
        `${JSON.stringify(key)}: `,
        i < keys.length - 1 ? ',' : '',
        kind,
        out,
      ),
    );
    out.push({ kind, depth, text: `}${comma}` });
  } else {
    out.push({ kind, depth, text: `${prefix}${JSON.stringify(value)}${comma}` });
  }
}

/** Keys of both objects: the earlier version's order, then keys only the later one has. */
function unionKeys(before: Record<string, Json>, after: Record<string, Json>): string[] {
  const keys = Object.keys(before);
  for (const key of Object.keys(after)) if (!(key in before)) keys.push(key);
  return keys;
}

/** Longest common subsequence of two arrays, by value. Pairs of matching indexes. */
function lcs(a: Json[], b: Json[]): [number, number][] {
  const sa = a.map((v) => JSON.stringify(v));
  const sb = b.map((v) => JSON.stringify(v));
  const table: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0),
  );
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      table[i][j] =
        sa[i] === sb[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const pairs: [number, number][] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (sa[i] === sb[j]) {
      pairs.push([i, j]);
      i++;
      j++;
    } else if (table[i + 1][j] >= table[i][j + 1]) i++;
    else j++;
  }
  return pairs;
}

function walk(
  before: Json | undefined,
  after: Json | undefined,
  depth: number,
  prefix: string,
  comma: string,
  out: JsonDiffLine[],
): void {
  if (before === undefined) {
    if (after !== undefined) print(after, depth, prefix, comma, 'added', out);
    return;
  }
  if (after === undefined) {
    print(before, depth, prefix, comma, 'removed', out);
    return;
  }
  if (equal(before, after)) {
    print(after, depth, prefix, comma, 'same', out);
    return;
  }
  if (isObject(before) && isObject(after)) {
    const keys = unionKeys(before, after);
    out.push({ kind: 'same', depth, text: `${prefix}{` });
    keys.forEach((key, i) =>
      walk(
        before[key],
        after[key],
        depth + 1,
        `${JSON.stringify(key)}: `,
        i < keys.length - 1 ? ',' : '',
        out,
      ),
    );
    out.push({ kind: 'same', depth, text: `}${comma}` });
    return;
  }
  if (Array.isArray(before) && Array.isArray(after)) {
    out.push({ kind: 'same', depth, text: `${prefix}[` });
    const pairs = lcs(before, after);
    // The entries to print, decided first so that each knows if it is last.
    const items: { before?: Json; after?: Json }[] = [];
    let i = 0;
    let j = 0;
    for (const [pi, pj] of [...pairs, [before.length, after.length] as [number, number]]) {
      const removed = before.slice(i, pi);
      const added = after.slice(j, pj);
      // Objects that moved in step (the same slot, edited) are compared field
      // by field, so an edited list entry shows only what changed inside it.
      const paired =
        removed.length === added.length && removed.every(isObject) && added.every(isObject);
      if (paired) {
        removed.forEach((item, k) => items.push({ before: item, after: added[k] }));
      } else {
        for (const item of removed) items.push({ before: item });
        for (const item of added) items.push({ after: item });
      }
      if (pi < before.length) items.push({ before: before[pi], after: after[pj] });
      i = pi + 1;
      j = pj + 1;
    }
    items.forEach((item, k) =>
      walk(item.before, item.after, depth + 1, '', k < items.length - 1 ? ',' : '', out),
    );
    out.push({ kind: 'same', depth, text: `]${comma}` });
    return;
  }
  print(before, depth, prefix, comma, 'removed', out);
  print(after, depth, prefix, comma, 'added', out);
}

/** Every line of the merged document, unchanged ones included. */
export function jsonDiffLines(before: unknown, after: unknown): JsonDiffLine[] {
  const out: JsonDiffLine[] = [];
  walk(
    before === undefined ? undefined : (before as Json),
    after === undefined ? undefined : (after as Json),
    0,
    '',
    '',
    out,
  );
  return out;
}

/**
 * Hide long runs of unchanged lines, keeping `context` lines around each
 * change and the opening and closing line of every object or list that holds
 * one, so it is always clear which object a change belongs to.
 */
export function foldJsonDiff(lines: JsonDiffLine[], context = 2): JsonDiffRow[] {
  const keep = new Array<boolean>(lines.length).fill(false);
  const stack: number[] = [];
  const closer = new Map<number, number>();
  const kept = new Set<number>();
  lines.forEach((line, index) => {
    if (line.kind !== 'same') {
      for (
        let k = Math.max(0, index - context);
        k <= Math.min(lines.length - 1, index + context);
        k++
      ) {
        keep[k] = true;
      }
      for (const open of stack) kept.add(open);
      return;
    }
    const opens = /[[{]$/.test(line.text);
    const closes = /^[\]}]/.test(line.text);
    if (closes && stack.length) closer.set(stack.pop()!, index);
    if (opens) stack.push(index);
  });
  for (const open of kept) {
    keep[open] = true;
    const close = closer.get(open);
    if (close !== undefined) keep[close] = true;
  }
  const rows: JsonDiffRow[] = [];
  let index = 0;
  while (index < lines.length) {
    if (keep[index]) {
      rows.push({ ...lines[index], index });
      index++;
      continue;
    }
    let end = index;
    while (end < lines.length && !keep[end]) end++;
    // Hiding one line saves nothing: the fold control takes a line too.
    if (end - index === 1) rows.push({ ...lines[index], index });
    else rows.push({ fold: true, start: index, count: end - index });
    index = end;
  }
  return rows;
}
