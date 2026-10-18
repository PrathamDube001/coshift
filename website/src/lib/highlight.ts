/**
 * Display-only Python tokenizer for the code preview.
 *
 * It colours a small, fixed excerpt for presentation: language keywords and
 * operators are tinted, everything else is left plain. It is not a parser and
 * must never be used to reason about real source.
 */

export type TokenKind = 'plain' | 'keyword' | 'operator'

export interface Token {
  text: string
  kind: TokenKind
}

/** Tailwind classes per token kind. */
export const TOKEN_CLASS: Record<TokenKind, string> = {
  plain: 'text-zinc-100',
  keyword: 'text-brand',
  operator: 'text-zinc-500',
}

const KEYWORDS = new Set([
  'and',
  'as',
  'assert',
  'async',
  'await',
  'break',
  'class',
  'continue',
  'def',
  'del',
  'elif',
  'else',
  'except',
  'finally',
  'for',
  'from',
  'global',
  'if',
  'import',
  'in',
  'is',
  'lambda',
  'nonlocal',
  'not',
  'or',
  'pass',
  'raise',
  'return',
  'try',
  'while',
  'with',
  'yield',
])

/** Identifier chains, string literals, numbers, runs of space, or one character. */
const CHUNK =
  /[A-Za-z_]\w*(?:\.\w+)*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\d+(?:\.\d+)?|\s+|[\s\S]/g

const OPERATOR = /^[=+\-*/%<>!&|^~]+$/

export function tokenize(source: string): Token[] {
  return (source.match(CHUNK) ?? []).map((text) => {
    let kind: TokenKind = 'plain'
    if (!/^\s+$/.test(text)) {
      if (/^[A-Za-z_]/.test(text)) {
        if (KEYWORDS.has(text)) kind = 'keyword'
      } else if (OPERATOR.test(text)) {
        kind = 'operator'
      }
    }
    return { text, kind }
  })
}
