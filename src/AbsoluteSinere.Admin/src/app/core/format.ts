import { Pipe, PipeTransform } from '@angular/core';

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const dateOnly = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

function parse(value: string | null | undefined): Date | null {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDateTime(value: string | null | undefined, empty = '-'): string {
  const d = parse(value);
  return d ? dateTime.format(d) : empty;
}

export function formatDate(value: string | null | undefined, empty = '-'): string {
  const d = parse(value);
  return d ? dateOnly.format(d) : empty;
}

export function formatRelative(value: string | null | undefined, now: number = Date.now(), empty = '-'): string {
  const d = parse(value);
  if (!d) return empty;
  const diffSec = Math.round((d.getTime() - now) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 60) return relative.format(diffSec, 'second');
  if (abs < 3600) return relative.format(Math.round(diffSec / 60), 'minute');
  if (abs < 86400) return relative.format(Math.round(diffSec / 3600), 'hour');
  if (abs < 86400 * 60) return relative.format(Math.round(diffSec / 86400), 'day');
  return relative.format(Math.round(diffSec / (86400 * 30)), 'month');
}

/** Whole days until the instant (negative when past). */
export function daysUntil(value: string | null | undefined, now: number = Date.now()): number | null {
  const d = parse(value);
  return d ? Math.floor((d.getTime() - now) / 86_400_000) : null;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return '-';
  if (seconds === 0) return '0 seconds';
  const units: [number, string][] = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
  const parts: string[] = [];
  let rest = Math.floor(seconds);
  for (const [size, name] of units) {
    const n = Math.floor(rest / size);
    if (n > 0) { parts.push(`${n} ${name}${n === 1 ? '' : 's'}`); rest -= n * size; }
    if (parts.length === 2) break;
  }
  return parts.join(' ');
}

/** Local date-time (Intl, user's locale/time zone). Tooltip: use [title]="value | isoUtc". */
@Pipe({ name: 'dateTime' })
export class DateTimePipe implements PipeTransform {
  transform(value: string | null | undefined, empty = '-'): string { return formatDateTime(value, empty); }
}

@Pipe({ name: 'relTime' })
export class RelativeTimePipe implements PipeTransform {
  transform(value: string | null | undefined, empty = '-'): string { return formatRelative(value, Date.now(), empty); }
}

@Pipe({ name: 'isoUtc' })
export class IsoUtcPipe implements PipeTransform {
  transform(value: string | null | undefined): string {
    const d = parse(value);
    return d ? d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : '';
  }
}

@Pipe({ name: 'duration' })
export class DurationPipe implements PipeTransform {
  transform(value: number | null | undefined): string { return formatDuration(value); }
}

export const FORMAT_PIPES = [DateTimePipe, RelativeTimePipe, IsoUtcPipe, DurationPipe] as const;
