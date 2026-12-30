import { describe, expect, it } from 'vitest'
import { baseName, buildMoves, folderChoices, folderOf, movablePaths, movesKey, parseMoveLines } from './secret-move-model'

describe('picker model', () => {
  it('lists movable secrets only', () => {
    expect(movablePaths([{ path: 'b/x' }, { path: 'a/y', origin: 'agent' }, { path: 'restricted/z' }, { path: 'a/w', origin: 'operator' }])).toEqual(['a/w', 'b/x'])
  })
  it('splits paths and lists every folder with its parents', () => {
    expect(folderOf('a/b/c')).toBe('a/b')
    expect(baseName('a/b/c')).toBe('c')
    expect(folderChoices(['a/b/c', 'x/y', 'top'])).toEqual(['a', 'a/b', 'x'])
  })
  it('builds moves: keeps names, renames one secret, skips no-ops, needs a destination', () => {
    expect(buildMoves(['a/x', 'a/y'], 'b/', '')).toEqual([{ from: 'a/x', to: 'b/x' }, { from: 'a/y', to: 'b/y' }])
    expect(buildMoves(['a/x'], 'a', 'z')).toEqual([{ from: 'a/x', to: 'a/z' }])
    expect(buildMoves(['a/x', 'a/y'], 'a', 'z')).toEqual([]) // a new name applies to one secret only
    expect(buildMoves(['a/x'], '', '')).toEqual([])
  })
})

describe('parseMoveLines', () => {
  it('reads OLD NEW pairs separated by spaces', () => {
    const r = parseMoveLines('shared/prod/dns/A shared/dns/A\n  hermes/prod/B   shared/hermes/B  \n')
    expect(r.errors).toEqual([])
    expect(r.moves).toEqual([
      { from: 'shared/prod/dns/A', to: 'shared/dns/A' },
      { from: 'hermes/prod/B', to: 'shared/hermes/B' },
    ])
  })

  it('takes the generator TSV as it is: header, comments, status and note columns, keep and unmapped rows', () => {
    const tsv = [
      'old\tnew\tstatus\tnote',
      '# a comment',
      'agents/prod/bots/EXAMPLE_BOT_TOKEN\tshared/example-bots/EXAMPLE_BOT_TOKEN\tok\tone folder; owner is in the NAME',
      'agents/hermes/keep\tagents/hermes/keep\tkeep\tunchanged',
      'tooling/prod/apis/NOPE\t\tUNMAPPED\tno rule',
      '',
    ].join('\n')
    const r = parseMoveLines(tsv)
    expect(r.errors).toEqual([])
    expect(r.moves).toEqual([{ from: 'agents/prod/bots/EXAMPLE_BOT_TOKEN', to: 'shared/example-bots/EXAMPLE_BOT_TOKEN' }])
    expect(r.skipped).toBe(2)
  })

  it('names the line of anything that is not a pair of paths, and a duplicate old path', () => {
    const r = parseMoveLines('a/b/c d/e/f\nnonsense\nx y\na/b/c g/h/i')
    expect(r.moves).toEqual([{ from: 'a/b/c', to: 'd/e/f' }])
    expect(r.errors.map((e) => e.split(':')[0])).toEqual(['Line 2', 'Line 3', 'Line 4'])
    expect(r.errors[2]).toContain('appears twice')
  })

  it('a pre-filled "old " (the Move / rename button) is not an error, just no move yet', () => {
    const r = parseMoveLines('shared/prod/dns/A ')
    expect(r.moves).toEqual([])
    expect(r.errors.length).toBe(1) // one path is not a pair: the operator still has to type the new one
  })
})

describe('movesKey', () => {
  it('changes with the moves and with the grace period', () => {
    const a = movesKey([{ from: 'a/b', to: 'c/d' }], 7)
    expect(a).toBe(movesKey([{ from: 'a/b', to: 'c/d' }], 7))
    expect(a).not.toBe(movesKey([{ from: 'a/b', to: 'c/e' }], 7))
    expect(a).not.toBe(movesKey([{ from: 'a/b', to: 'c/d' }], 0))
    expect(a).not.toBe(movesKey([{ from: 'a/b', to: 'c/d' }], undefined))
  })
})
