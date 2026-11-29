// URL state of the scans list: which filters and page a change writes, and
// whether it adds a browser history entry or replaces the current one.

export interface ScanListUrlState {
  q: string;
  started_from: string;
  started_to: string;
  offset: number;
}

// "typing" is a debounced edit in the filter panel (name or start-time bounds);
// every other change is an explicit action (pagination, removing one filter
// chip, clearing all filters) that the back button should be able to undo.
export type ScanListChange = "typing" | "page" | "remove" | "clear";

export function scanListSearch(
  current: ScanListUrlState,
  next: Partial<ScanListUrlState>,
  change: ScanListChange
): { params: URLSearchParams; replace: boolean } {
  const params = new URLSearchParams();
  if (change !== "clear") {
    const q = (next.q ?? current.q).trim();
    const from = next.started_from ?? current.started_from;
    const to = next.started_to ?? current.started_to;
    const off = next.offset ?? current.offset;
    if (q) params.set("q", q);
    if (from) params.set("started_from", from);
    if (to) params.set("started_to", to);
    if (off > 0) params.set("offset", String(off));
  }
  return { params, replace: change === "typing" };
}

// History state markers. The list tags the entries it writes itself, so a URL
// without filter params it wrote (a cleared list) is told apart from a bare
// visit, which restores the stored filter. Links from the list into a scan tag
// the detail entry, so its back control knows the previous entry is the list.
const SCANS_LIST_STATE_KEY = "gnCheckScansList";
export const SCANS_LIST_ENTRY_STATE = { [SCANS_LIST_STATE_KEY]: "list" } as const;
export const FROM_SCANS_LIST_STATE = { [SCANS_LIST_STATE_KEY]: "detail" } as const;

function scansListMarker(state: unknown): unknown {
  return typeof state === "object" && state !== null
    ? (state as Record<string, unknown>)[SCANS_LIST_STATE_KEY]
    : undefined;
}

/** isScansListEntry reports whether a history entry was written by the scans list itself. */
export function isScansListEntry(state: unknown): boolean {
  return scansListMarker(state) === "list";
}

/**
 * scanDetailBack is where the scan detail's "Scans" back control goes: one
 * history step back when the detail was opened from the list (restoring its
 * filter and page from the URL), else the bare list, which reopens with the
 * stored filter. Other ways in (a finding's first/last-seen link, a pasted
 * URL) don't have the list as their previous entry, so they never pop history.
 */
export function scanDetailBack(location: { key: string; state: unknown }): -1 | "/scans" {
  return location.key !== "default" && scansListMarker(location.state) === "detail" ? -1 : "/scans";
}
