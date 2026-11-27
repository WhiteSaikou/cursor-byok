import { useSyncExternalStore } from "react";
import { api, type ProtocolDriftKey, type ProtocolDriftSnapshot } from "../api";

export type DriftSnapshot = {
  data: ProtocolDriftSnapshot | null;
  busy: boolean;
  inspecting: boolean;
  error: string | null;
};

const empty: ProtocolDriftSnapshot = {
  status: "ok",
  unread: false,
  fail_open_count: 0,
  kinds: [],
  recent: [],
  inspect: null,
};

let snapshot: DriftSnapshot = {
  data: null,
  busy: false,
  inspecting: false,
  error: null,
};

const listeners = new Set<() => void>();
let pollTimer: number | null = null;
let pending: Promise<void> | null = null;

function update(patch: Partial<DriftSnapshot>) {
  snapshot = { ...snapshot, ...patch };
  listeners.forEach((listener) => listener());
}

async function load() {
  if (pending) return pending;
  pending = (async () => {
    update({ busy: true, error: null });
    try {
      const data = await api.protocolDrift();
      update({ data, busy: false });
    } catch (cause) {
      update({ error: cause instanceof Error ? cause.message : String(cause), busy: false });
    } finally {
      pending = null;
    }
  })();
  return pending;
}

function shouldPoll() {
  if (document.visibilityState !== "visible") return false;
  const data = snapshot.data;
  return Boolean(data && (data.unread || data.status !== "ok"));
}

function startPolling() {
  stopPolling();
  pollTimer = window.setInterval(() => {
    if (shouldPoll() || document.visibilityState === "visible") void load();
  }, 20_000);
}

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

export const driftStore = {
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
  getSnapshot: () => snapshot,
  empty,
  refresh: () => load(),
  startPolling() {
    const onVisible = () => {
      if (document.visibilityState === "visible") void load();
    };
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    startPolling();
    void load();
    return () => {
      window.removeEventListener("focus", onVisible);
      document.removeEventListener("visibilitychange", onVisible);
      stopPolling();
    };
  },
  async ack(keys?: ProtocolDriftKey[]) {
    update({ busy: true, error: null });
    try {
      const data = await api.ackProtocolDrift(keys);
      update({ data, busy: false });
    } catch (cause) {
      update({ error: cause instanceof Error ? cause.message : String(cause), busy: false });
    }
  },
  async clear() {
    update({ busy: true, error: null });
    try {
      const data = await api.clearProtocolDrift(false);
      update({ data, busy: false });
    } catch (cause) {
      update({ error: cause instanceof Error ? cause.message : String(cause), busy: false });
    }
  },
  async inspect() {
    update({ inspecting: true, error: null });
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 60_000);
    try {
      const data = await api.inspectProtocolDrift({}, controller.signal);
      update({ data, inspecting: false });
    } catch (cause) {
      update({
        error: cause instanceof Error ? cause.message : String(cause),
        inspecting: false,
      });
    } finally {
      window.clearTimeout(timer);
    }
  },
};

export function useDriftStore(): DriftSnapshot {
  return useSyncExternalStore(driftStore.subscribe, driftStore.getSnapshot);
}
