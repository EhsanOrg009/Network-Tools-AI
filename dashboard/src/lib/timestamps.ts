// API instants use zoned ISO 8601 strings and, where paired, Unix seconds.
// The chart receives Unix milliseconds in the supported calendar range.
const firstMillis = Date.parse("0001-01-01T00:00:00Z");
const lastMillis = Date.parse("9999-12-31T23:59:59.999Z");
const iso = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

export function validMillis(value: unknown): value is number {
  return typeof value === "number" && value >= firstMillis && value <= lastMillis;
}

export function utcDayMillis(value: unknown): number | null {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const millis = Date.parse(value);
  return validMillis(millis) && new Date(millis).toISOString().slice(0, 10) === value ? millis : null;
}

export function utcMillis(value: unknown): number | null {
  const match = typeof value === "string" ? iso.exec(value) : null;
  if (!match || utcDayMillis(match[1]) == null) return null;
  const millis = Date.parse(match[0]);
  return validMillis(millis) ? millis : null;
}

export function unixSecondsMillis(value: unknown): number | null {
  const millis = typeof value === "number" ? value * 1000 : NaN;
  return validMillis(millis) ? millis : null;
}

export function observationMillis(timestamp: unknown, epochSeconds: unknown): number | null {
  const millis = utcMillis(timestamp);
  const epoch = unixSecondsMillis(epochSeconds);
  // The ISO string can be serialized with microseconds or rounded down to milliseconds.
  return millis != null && epoch != null && Math.abs(millis - epoch) <= 1 ? millis : null;
}
