import { describe, expect, it } from 'vitest'
import * as time from './time'
import { formatCount, formatTWDate, formatTWTime, parseTWTime } from './time'

// The console is English whatever the browser's language is. What follows the
// browser's language is kept out of the source, except in the one helper.
const HELPER = './time.ts'
const BANNED: [RegExp, string][] = [
  [/\.toLocale(?:String|DateString|TimeString|UpperCase|LowerCase)\s*\(/, 'use utils/time.ts'],
  [/\bIntl\./, 'use utils/time.ts'],
  [/\bnavigator\.languages?\b/, 'the console does not follow the browser language'],
  [/type=["'{]+(?:date|datetime-local|time|month|week|file)\b/, 'the browser draws this control in its own language'],
  [/<form(?![^>]*\bnoValidate\b)[^>]*>/, 'a form without noValidate shows the browser\'s own validation messages'],
  [/\b(?:window\.)?(?:alert|confirm|prompt)\s*\(/, 'the browser draws this dialog in its own language'],
  [/[\u2E80-\u9FFF\uF900-\uFAFF\uFF00-\uFFEF\uAC00-\uD7AF]/, 'text that is not English'],
]

const sources = import.meta.glob<string>(['../**/*.{ts,tsx}', '!../**/*.test.{ts,tsx}'], {
  query: '?raw', import: 'default', eager: true,
})

describe('the console is English only', () => {
  it('has nothing that follows the browser language outside the helper', () => {
    const found: string[] = []
    expect(Object.keys(sources).length).toBeGreaterThan(50)
    for (const [name, text] of Object.entries(sources)) {
      if (name === HELPER) continue
      text.split('\n').forEach((line, i) => {
        for (const [pattern, why] of BANNED) {
          if (pattern.test(line)) found.push(`${name}:${i + 1}: ${why}: ${line.trim()}`)
        }
      })
    }
    expect(found).toEqual([])
  })

  it('writes dates, times and counts one way, in Taipei time', () => {
    expect(formatTWTime('2026-12-27T16:05:09Z')).toBe('2026/12/28 00:05:09')
    expect(formatTWTime('2026-01-01T04:00:00Z')).toBe('2026/01/01 12:00:00')
    expect(formatTWTime('')).toBe('—')
    expect(formatTWTime('not a time')).toBe('not a time')
    expect(formatTWDate('2026-12-27T16:05:09Z')).toBe('2026/12/28')
    expect(formatTWDate(undefined)).toBe('—')
    expect(formatCount(1234567)).toBe('1,234,567')
  })

  it('writes every date with its year first', () => {
    const writers = Object.entries(time).filter(([name]) => name.startsWith('formatTW'))
    expect(writers.length).toBeGreaterThan(1)
    for (const [name, write] of writers) {
      expect((write as (iso: string) => string)('2026-12-27T16:05:09Z'), name).toMatch(/^2026\/12\/28\b/)
    }
  })

  it('reads a typed time as Taipei time', () => {
    expect(parseTWTime('2026/12/01 09:30')).toBe(Date.parse('2026-12-01T01:30:00Z'))
    expect(parseTWTime('2026-12-01 9:30')).toBe(Date.parse('2026-12-01T01:30:00Z'))
    expect(parseTWTime(' 2026/12/1 ')).toBe(Date.parse('2026-11-30T16:00:00Z'))
    for (const bad of ['', '2026/12', '2026/02/31', '2026/13/01', '2026/12/01 25:00', '12/01/2026', 'yesterday']) {
      expect(parseTWTime(bad), bad).toBeNaN()
    }
  })
})
