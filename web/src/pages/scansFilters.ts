// Last-applied scans list filter. Stored per-browser as `nsc.scans.filters`,
// like `nsc.findings.filters`. Offset is intentionally not persisted: a bare
// `/scans` visit starts at the first page; an explicit `?offset=` still wins.
//
// Precedence when the list opens: explicit URL filter params (deep links,
// Back/Forward), else the stored filter, else no filter.

import type { ScanFilter } from "./scansFilterRows";
import { scanListSearch } from "./scansListParams";

export const SCANS_FILTERS_KEY = "nsc.scans.filters";
export const SCANS_FILTERS_VERSION = 1;

// RFC 3339 with an explicit zone, as the API accepts and the filter rows write.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

export function emptyScanFilter(): ScanFilter {
  return { q: "", started_from: "", started_to: "" };
}

/** scanFilterIsDefault reports whether `f` filters nothing (the default list). */
export function scanFilterIsDefault(f: ScanFilter): boolean {
  return !f.q.trim() && !f.started_from && !f.started_to;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseQuery(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function parseBound(value: unknown): string {
  if (typeof value !== "string") return "";
  const v = value.trim();
  return RFC3339.test(v) && !Number.isNaN(Date.parse(v)) ? v : "";
}

/** mergeScansFilters applies a stored JSON value onto the filter shape. Invalid
 *  fields degrade to "no filter" for that field; a payload of the wrong shape,
 *  an unknown version, or one that filters nothing returns null so the caller
 *  uses the default list. */
export function mergeScansFilters(raw: unknown): ScanFilter | null {
  if (!isRecord(raw)) return null;
  if (raw.v !== undefined && raw.v !== SCANS_FILTERS_VERSION) return null;
  if (!("q" in raw) && !("started_from" in raw) && !("started_to" in raw)) return null;

  const f: ScanFilter = {
    q: parseQuery(raw.q),
    started_from: parseBound(raw.started_from),
    started_to: parseBound(raw.started_to),
  };
  // An inverted range is rejected by the API; drop both bounds rather than
  // reopen the list on an error.
  if (f.started_from && f.started_to && Date.parse(f.started_to) < Date.parse(f.started_from)) {
    f.started_from = "";
    f.started_to = "";
  }
  return scanFilterIsDefault(f) ? null : f;
}

export function scanFilterToStore(f: ScanFilter): Record<string, unknown> {
  return { v: SCANS_FILTERS_VERSION, q: f.q.trim(), started_from: f.started_from, started_to: f.started_to };
}

export function readStoredScansFilters(): unknown {
  try {
    const raw = localStorage.getItem(SCANS_FILTERS_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

export function writeStoredScansFilters(f: ScanFilter): void {
  try {
    if (scanFilterIsDefault(f)) {
      localStorage.removeItem(SCANS_FILTERS_KEY);
      return;
    }
    localStorage.setItem(SCANS_FILTERS_KEY, JSON.stringify(scanFilterToStore(f)));
  } catch {
    // private mode / storage disabled — the URL still holds the filter
  }
}

export function clearStoredScansFilters(): void {
  try {
    localStorage.removeItem(SCANS_FILTERS_KEY);
  } catch {
    // private mode / storage disabled
  }
}

/** scanFilterFromParams reads the filter half of the scans list URL. */
export function scanFilterFromParams(params: URLSearchParams): ScanFilter {
  return {
    q: params.get("q") ?? "",
    started_from: params.get("started_from") ?? "",
    started_to: params.get("started_to") ?? "",
  };
}

/**
 * restoredScansSearch returns the search to replace the current URL with when
 * the stored filter should apply, or null when the URL stays as it is. It
 * applies only to a bare visit: a URL without filter params that the list did
 * not write itself (`ownEntry`), so Back to a cleared list stays cleared. An
 * explicit `?offset=` is kept.
 */
export function restoredScansSearch(
  params: URLSearchParams,
  ownEntry: boolean,
  storedRaw: unknown
): URLSearchParams | null {
  if (ownEntry || !scanFilterIsDefault(scanFilterFromParams(params))) return null;
  const stored = mergeScansFilters(storedRaw);
  if (!stored) return null;
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  return scanListSearch({ ...emptyScanFilter(), offset }, stored, "typing").params;
}
