/** Small display helpers shared across pages. */

/**
 * Parse a server timestamp. The API stores and emits UTC; current versions
 * attach the +00:00 offset, but older rows, replayed stream events and
 * exports can still carry zone-less strings ("2026-12-31 22:44:49" or
 * "2026-12-31T22:44:49"). JavaScript parses those as LOCAL time, which showed
 * runs hours in the future — so treat any zone-less timestamp as UTC.
 */
export function parseServerDate(iso: string | null | undefined): Date {
  if (!iso) return new Date(NaN);
  let v = iso.trim();
  // "YYYY-MM-DD HH:MM:SS[.ffffff]" (python str()) -> ISO 'T' form
  if (/^\d{4}-\d{2}-\d{2} \d{2}:/.test(v)) v = v.replace(' ', 'T');
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(v);
  const hasTime = /T\d{2}:/.test(v);
  if (hasTime && !hasZone) v += 'Z';
  return new Date(v);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = parseServerDate(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatRelative(iso: string | null | undefined): string {
  if (!iso) return '—';
  const t = parseServerDate(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const diffMs = Date.now() - t;
  const abs = Math.abs(diffMs);
  const suffix = diffMs >= 0 ? 'ago' : 'from now';
  const minutes = Math.round(abs / 60_000);
  if (abs < 45_000) return 'just now';
  if (minutes < 60) return `${minutes}m ${suffix}`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ${suffix}`;
  const days = Math.round(hours / 24);
  return `${days}d ${suffix}`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0)} s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}m ${rem}s`;
}

export function statusLabel(status: string): string {
  return status.replace(/_/g, ' ');
}
