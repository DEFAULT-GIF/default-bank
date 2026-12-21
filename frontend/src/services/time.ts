export type TimeRange = "all" | "1h" | "24h" | "7d";

export function rangeStart(range: TimeRange): string | undefined {
  if (range === "all") {
    return undefined;
  }
  const hours = range === "1h" ? 1 : range === "24h" ? 24 : 168;
  return new Date(Date.now() - hours * 3600 * 1000).toISOString();
}
