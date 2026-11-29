import { afterEach, describe, expect, it } from "vitest";
import { createMemoryRouter } from "react-router-dom";
import {
  SCANS_FILTERS_KEY,
  SCANS_FILTERS_VERSION,
  clearStoredScansFilters,
  emptyScanFilter,
  mergeScansFilters,
  readStoredScansFilters,
  restoredScansSearch,
  scanFilterFromParams,
  scanFilterIsDefault,
  scanFilterToStore,
  writeStoredScansFilters,
} from "./scansFilters";
import type { ScanFilter } from "./scansFilterRows";
import {
  FROM_SCANS_LIST_STATE,
  SCANS_LIST_ENTRY_STATE,
  isScansListEntry,
  scanDetailBack,
  scanListSearch,
  type ScanListChange,
  type ScanListUrlState,
} from "./scansListParams";

const custom: ScanFilter = {
  q: "alpha",
  started_from: "2026-01-01T00:00:00Z",
  started_to: "2026-01-31T23:59:59.999999Z",
};

function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear() {
      data.clear();
    },
    getItem(key: string) {
      return data.get(key) ?? null;
    },
    key(index: number) {
      return [...data.keys()][index] ?? null;
    },
    removeItem(key: string) {
      data.delete(key);
    },
    setItem(key: string, value: string) {
      data.set(key, value);
    },
  };
}

afterEach(() => {
  Reflect.deleteProperty(globalThis, "localStorage");
});

describe("mergeScansFilters", () => {
  it("returns null for missing, malformed or empty payloads", () => {
    expect(mergeScansFilters(null)).toBeNull();
    expect(mergeScansFilters(undefined)).toBeNull();
    expect(mergeScansFilters("alpha")).toBeNull();
    expect(mergeScansFilters(42)).toBeNull();
    expect(mergeScansFilters([])).toBeNull();
    expect(mergeScansFilters({ nope: true })).toBeNull();
    expect(mergeScansFilters({ v: SCANS_FILTERS_VERSION, q: "", started_from: "", started_to: "" })).toBeNull();
    expect(mergeScansFilters({ q: "   " })).toBeNull();
  });

  it("rejects an unknown version", () => {
    expect(mergeScansFilters({ ...scanFilterToStore(custom), v: SCANS_FILTERS_VERSION + 1 })).toBeNull();
  });

  it("accepts a stored filter with or without a version", () => {
    expect(mergeScansFilters(scanFilterToStore(custom))).toEqual(custom);
    expect(mergeScansFilters({ q: " beta " })).toEqual({ q: "beta", started_from: "", started_to: "" });
  });

  it("degrades invalid fields to no filter for that field", () => {
    expect(mergeScansFilters({ q: 7, started_from: "2026-01-01T00:00:00Z" })).toEqual({
      q: "",
      started_from: "2026-01-01T00:00:00Z",
      started_to: "",
    });
    expect(mergeScansFilters({ q: "alpha", started_from: "yesterday", started_to: "2026-13-45T00:00:00Z" })).toEqual({
      q: "alpha",
      started_from: "",
      started_to: "",
    });
    expect(mergeScansFilters({ q: "alpha", started_from: "2026-01-01", started_to: ["x"] })).toEqual({
      q: "alpha",
      started_from: "",
      started_to: "",
    });
    // Only invalid fields: nothing left to filter.
    expect(mergeScansFilters({ q: null, started_from: 1 })).toBeNull();
  });

  it("keeps an exact bound with seconds or a zone offset", () => {
    expect(mergeScansFilters({ started_from: "2026-01-01T01:00:30+01:00" })).toEqual({
      q: "",
      started_from: "2026-01-01T01:00:30+01:00",
      started_to: "",
    });
  });

  it("drops an inverted range but keeps the name", () => {
    expect(
      mergeScansFilters({ q: "alpha", started_from: "2026-02-01T00:00:00Z", started_to: "2026-01-01T00:00:00Z" })
    ).toEqual({ q: "alpha", started_from: "", started_to: "" });
  });
});

describe("scanFilterIsDefault", () => {
  it("is true only when nothing filters", () => {
    expect(scanFilterIsDefault(emptyScanFilter())).toBe(true);
    expect(scanFilterIsDefault({ ...emptyScanFilter(), q: "  " })).toBe(true);
    expect(scanFilterIsDefault({ ...emptyScanFilter(), q: "a" })).toBe(false);
    expect(scanFilterIsDefault({ ...emptyScanFilter(), started_to: custom.started_to })).toBe(false);
  });
});

describe("localStorage read/write", () => {
  it("round-trips a filter and clears the key for no filter", () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters(custom);
    expect(JSON.parse(localStorage.getItem(SCANS_FILTERS_KEY) ?? "")).toEqual({ v: SCANS_FILTERS_VERSION, ...custom });
    expect(mergeScansFilters(readStoredScansFilters())).toEqual(custom);

    writeStoredScansFilters(emptyScanFilter());
    expect(localStorage.getItem(SCANS_FILTERS_KEY)).toBeNull();
    expect(readStoredScansFilters()).toBeNull();

    writeStoredScansFilters(custom);
    clearStoredScansFilters();
    expect(localStorage.getItem(SCANS_FILTERS_KEY)).toBeNull();
  });

  it("stores the name trimmed and never an offset", () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters({ ...emptyScanFilter(), q: "  alpha " });
    expect(JSON.parse(localStorage.getItem(SCANS_FILTERS_KEY) ?? "")).toEqual({
      v: SCANS_FILTERS_VERSION,
      q: "alpha",
      started_from: "",
      started_to: "",
    });
  });

  it("degrades when localStorage throws, is missing, or contains invalid JSON", () => {
    expect(readStoredScansFilters()).toBeNull();
    expect(() => writeStoredScansFilters(custom)).not.toThrow();

    globalThis.localStorage = {
      ...memoryStorage(),
      getItem() {
        throw new Error("blocked");
      },
      setItem() {
        throw new Error("blocked");
      },
      removeItem() {
        throw new Error("blocked");
      },
    };
    expect(readStoredScansFilters()).toBeNull();
    expect(() => writeStoredScansFilters(custom)).not.toThrow();
    expect(() => writeStoredScansFilters(emptyScanFilter())).not.toThrow();
    expect(() => clearStoredScansFilters()).not.toThrow();

    globalThis.localStorage = memoryStorage();
    localStorage.setItem(SCANS_FILTERS_KEY, "{not json");
    expect(readStoredScansFilters()).toBeNull();
    localStorage.setItem(SCANS_FILTERS_KEY, JSON.stringify({ nope: true }));
    expect(mergeScansFilters(readStoredScansFilters())).toBeNull();
  });
});

describe("restoredScansSearch", () => {
  const stored = scanFilterToStore(custom);
  const params = (s: string) => new URLSearchParams(s);

  it("explicit URL filter params win over the stored filter", () => {
    expect(restoredScansSearch(params("q=beta"), false, stored)).toBeNull();
    expect(restoredScansSearch(params("started_to=2026-03-01T00%3A00%3A00Z"), false, stored)).toBeNull();
  });

  it("a bare visit restores the stored filter on the first page", () => {
    expect(restoredScansSearch(params(""), false, stored)?.toString()).toBe(
      "q=alpha&started_from=2026-01-01T00%3A00%3A00Z&started_to=2026-01-31T23%3A59%3A59.999999Z"
    );
  });

  it("keeps an explicit offset", () => {
    expect(restoredScansSearch(params("offset=50"), false, { q: "alpha" })?.toString()).toBe("q=alpha&offset=50");
  });

  it("falls back to the default list when nothing valid is stored", () => {
    expect(restoredScansSearch(params(""), false, null)).toBeNull();
    expect(restoredScansSearch(params(""), false, { nope: true })).toBeNull();
    expect(restoredScansSearch(params(""), false, { q: "", started_from: "bad" })).toBeNull();
  });

  it("an entry the list wrote itself is never overridden (a cleared list stays cleared)", () => {
    expect(restoredScansSearch(params(""), true, stored)).toBeNull();
  });

  it("reads the filter half of the URL", () => {
    expect(scanFilterFromParams(params("q=a&offset=25"))).toEqual({ q: "a", started_from: "", started_to: "" });
  });
});

// Simulates the scans page on a memory router: the restore on a bare visit,
// the URL + storage mirror on every apply, and the detail's back control.
function scansApp(opts: { initialEntries: string[] }) {
  const router = createMemoryRouter(
    [
      { path: "/scans", element: null },
      { path: "/scans/:id", element: null },
      { path: "/findings/:id", element: null },
    ],
    opts
  );
  const loc = () => router.state.location;
  const stateOf = (search: string): ScanListUrlState => ({
    ...scanFilterFromParams(new URLSearchParams(search)),
    offset: Number(new URLSearchParams(search).get("offset")) || 0,
  });
  // What the page does after each navigation that lands on the list.
  const settle = async () => {
    if (loc().pathname !== "/scans") return;
    const restore = restoredScansSearch(
      new URLSearchParams(loc().search),
      isScansListEntry(loc().state),
      readStoredScansFilters()
    );
    if (restore) {
      await router.navigate(
        { pathname: "/scans", search: `?${restore}` },
        { replace: true, state: SCANS_LIST_ENTRY_STATE }
      );
    }
    writeStoredScansFilters(scanFilterFromParams(new URLSearchParams(loc().search)));
  };
  const apply = async (next: Partial<ScanListUrlState>, change: ScanListChange) => {
    const { params, replace } = scanListSearch(stateOf(loc().search), next, change);
    await router.navigate(
      { pathname: "/scans", search: params.toString() ? `?${params}` : "" },
      { replace, state: SCANS_LIST_ENTRY_STATE }
    );
    await settle();
  };
  const openScan = async (id: string, state?: unknown) => {
    await router.navigate(`/scans/${id}`, { state });
  };
  const backToScans = async () => {
    const to = scanDetailBack(loc());
    if (to === -1) await router.navigate(-1);
    else await router.navigate(to);
    await settle();
  };
  return { router, loc, settle, apply, openScan, backToScans };
}

describe("scan detail back control", () => {
  it("pops history when the list opened the scan", () => {
    expect(scanDetailBack({ key: "abc", state: FROM_SCANS_LIST_STATE })).toBe(-1);
  });

  it("opens the bare list on a direct visit or from elsewhere", () => {
    expect(scanDetailBack({ key: "default", state: null })).toBe("/scans");
    expect(scanDetailBack({ key: "default", state: FROM_SCANS_LIST_STATE })).toBe("/scans");
    expect(scanDetailBack({ key: "abc", state: null })).toBe("/scans");
    expect(scanDetailBack({ key: "abc", state: SCANS_LIST_ENTRY_STATE })).toBe("/scans");
    expect(scanDetailBack({ key: "abc", state: "detail" })).toBe("/scans");
  });

  it("returns to the filtered, paged list it came from", async () => {
    globalThis.localStorage = memoryStorage();
    const app = scansApp({ initialEntries: ["/scans"] });
    await app.settle();
    await app.apply({ q: "alpha", offset: 0 }, "typing");
    await app.apply({ offset: 50 }, "page");
    await app.openScan("s1", FROM_SCANS_LIST_STATE);

    await app.backToScans();
    expect(app.loc().pathname).toBe("/scans");
    expect(app.loc().search).toBe("?q=alpha&offset=50");
    // One more Back leaves the paged entry for the first page: history is intact.
    await app.router.navigate(-1);
    expect(app.loc().search).toBe("?q=alpha");
    app.router.dispose();
  });

  it("a scan opened from a finding goes to the list with the stored filter, not back to the finding", async () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters({ ...emptyScanFilter(), q: "alpha" });
    const app = scansApp({ initialEntries: ["/findings/f1"] });
    await app.openScan("s1");

    await app.backToScans();
    expect(app.loc().pathname).toBe("/scans");
    expect(app.loc().search).toBe("?q=alpha");
    app.router.dispose();
  });

  it("a directly opened scan goes to the list with the stored filter on its first page", async () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters(custom);
    const app = scansApp({ initialEntries: ["/scans/s1"] });

    await app.backToScans();
    expect(app.loc().search).toBe(
      "?q=alpha&started_from=2026-01-01T00%3A00%3A00Z&started_to=2026-01-31T23%3A59%3A59.999999Z"
    );
    app.router.dispose();
  });
});

describe("scans filter across visits", () => {
  it("a later bare visit reopens with the last applied filter, without its offset", async () => {
    globalThis.localStorage = memoryStorage();
    const first = scansApp({ initialEntries: ["/scans"] });
    await first.settle();
    expect(first.loc().search).toBe("");
    await first.apply({ q: "alpha", offset: 0 }, "typing");
    await first.apply({ offset: 25 }, "page");
    first.router.dispose();

    const second = scansApp({ initialEntries: ["/scans"] });
    await second.settle();
    expect(second.loc().search).toBe("?q=alpha");
    second.router.dispose();
  });

  it("an explicit link wins and becomes the stored filter", async () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters({ ...emptyScanFilter(), q: "alpha" });
    const app = scansApp({ initialEntries: ["/scans?q=beta"] });
    await app.settle();
    expect(app.loc().search).toBe("?q=beta");
    expect(mergeScansFilters(readStoredScansFilters())?.q).toBe("beta");
    app.router.dispose();
  });

  it("clearing forgets the stored filter, and Back to the cleared entry stays cleared", async () => {
    globalThis.localStorage = memoryStorage();
    writeStoredScansFilters({ ...emptyScanFilter(), q: "alpha" });
    const app = scansApp({ initialEntries: ["/scans"] });
    await app.settle();
    expect(app.loc().search).toBe("?q=alpha");
    await app.apply({}, "clear");
    expect(readStoredScansFilters()).toBeNull();
    await app.openScan("s1", FROM_SCANS_LIST_STATE);
    await app.backToScans();
    expect(app.loc().search).toBe("");

    const later = scansApp({ initialEntries: ["/scans"] });
    await later.settle();
    expect(later.loc().search).toBe("");
    later.router.dispose();
    app.router.dispose();
  });

  it("works without storage: the URL alone carries the filter", async () => {
    const app = scansApp({ initialEntries: ["/scans"] });
    await app.settle();
    await app.apply({ q: "alpha", offset: 0 }, "typing");
    await app.openScan("s1", FROM_SCANS_LIST_STATE);
    await app.backToScans();
    expect(app.loc().search).toBe("?q=alpha");
    app.router.dispose();
  });
});
