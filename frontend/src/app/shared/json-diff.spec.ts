import { foldJsonDiff, jsonDiffLines } from './json-diff';

function render(lines: ReturnType<typeof jsonDiffLines>): string[] {
  const sign = { same: ' ', added: '+', removed: '-' } as const;
  return lines.map((line) => `${sign[line.kind]}${'  '.repeat(line.depth)}${line.text}`);
}

describe('jsonDiffLines', () => {
  it('marks a changed value inside the object it belongs to', () => {
    const lines = jsonDiffLines(
      { name: 'Corp', radius: { host: 'a', port: 1812 } },
      { name: 'Corp', radius: { host: 'b', port: 1812 } },
    );
    expect(render(lines)).toEqual([
      ' {',
      '   "name": "Corp",',
      '   "radius": {',
      '-    "host": "a",',
      '+    "host": "b",',
      '     "port": 1812',
      '   }',
      ' }',
    ]);
  });

  it('shows a whole added or removed object as added or removed lines', () => {
    const lines = jsonDiffLines({ a: 1, old: { x: 1 } }, { a: 1, mqtt: { enabled: true } });
    expect(render(lines)).toEqual([
      ' {',
      '   "a": 1,',
      '-  "old": {',
      '-    "x": 1',
      '-  },',
      '+  "mqtt": {',
      '+    "enabled": true',
      '+  }',
      ' }',
    ]);
  });

  it('keeps list entries that did not move, and compares an edited entry field by field', () => {
    const lines = jsonDiffLines(
      {
        ports: [
          { id: 1, vlan: 10 },
          { id: 2, vlan: 20 },
        ],
        tags: ['a', 'b'],
      },
      {
        ports: [
          { id: 1, vlan: 10 },
          { id: 2, vlan: 30 },
        ],
        tags: ['a', 'c', 'b'],
      },
    );
    expect(render(lines)).toEqual([
      ' {',
      '   "ports": [',
      '     {',
      '       "id": 1,',
      '       "vlan": 10',
      '     },',
      '     {',
      '       "id": 2,',
      '-      "vlan": 20',
      '+      "vlan": 30',
      '     }',
      '   ],',
      '   "tags": [',
      '     "a",',
      '+    "c",',
      '     "b"',
      '   ]',
      ' }',
    ]);
  });

  it('treats a missing side as an object that did not exist', () => {
    expect(render(jsonDiffLines(undefined, { a: 1 }))).toEqual(['+{', '+  "a": 1', '+}']);
  });
});

describe('foldJsonDiff', () => {
  it('folds long unchanged runs but keeps the objects around a change', () => {
    const before: Record<string, unknown> = {};
    for (let i = 0; i < 20; i++) before[`k${i}`] = i;
    before['nested'] = { deep: { value: 1 } };
    const after = { ...before, nested: { deep: { value: 2 } } };
    const lines = jsonDiffLines(before, after);
    const rows = foldJsonDiff(lines);

    expect(rows[0]).toEqual(expect.objectContaining({ text: '{' }));
    expect(rows[1]).toEqual(expect.objectContaining({ fold: true, start: 1, count: 20 }));
    const shown = rows.filter((row) => !row.fold).map((row) => (row.fold ? '' : row.text));
    expect(shown).toEqual([
      '{',
      '"nested": {',
      '"deep": {',
      '"value": 1',
      '"value": 2',
      '}',
      '}',
      '}',
    ]);
  });

  it('leaves a short document whole', () => {
    const rows = foldJsonDiff(jsonDiffLines({ a: 1 }, { a: 2 }));
    expect(rows.some((row) => row.fold)).toBe(false);
  });
});
