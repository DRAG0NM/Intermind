export function formatNumber(value: number, locale: string, options?: Intl.NumberFormatOptions): string {
  const resolved = locale === 'pseudo' ? 'en' : locale;
  return new Intl.NumberFormat(resolved, options).format(value);
}

export function formatPercent(value: number, locale: string, digits = 1): string {
  const resolved = locale === 'pseudo' ? 'en' : locale;
  return new Intl.NumberFormat(resolved, {
    style: 'percent',
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(value);
}

export function formatTimestamp(iso: string, locale: string): string {
  const resolved = locale === 'pseudo' ? 'en' : locale;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(resolved, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(date) + 'Z';
}
