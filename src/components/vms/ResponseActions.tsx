import { useCallback, useEffect, useState } from "react";
import { Ban, Bell, BookmarkPlus, Lock, RefreshCw, ShieldOff } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  type BlockedAddress,
  type ResponseActionName,
  type ResponseActionRecord,
  type ResponseConfig,
  fetchAlertResponse,
  fetchBlocklist,
  fetchResponseActions,
  fetchResponseConfig,
  removeBlock,
  runResponseAction,
} from "@/lib/cyber-api";

const ACTION_META: Record<
  ResponseActionName,
  { label: string; icon: typeof Bell; confirm?: string }
> = {
  notify: { label: "Notify", icon: Bell },
  block_ip: {
    label: "Block IP",
    icon: Ban,
    confirm: "Block sign-ins from this alert's source address?",
  },
  lock_user: { label: "Lock user", icon: Lock, confirm: "Lock this account and sign it out?" },
  bookmark: { label: "Bookmark footage", icon: BookmarkPlus },
};

const ACTION_LABEL: Record<string, string> = {
  notify: "Notification",
  block_ip: "IP blocked",
  unblock_ip: "IP unblocked",
  lock_user: "Account locked",
  bookmark: "Footage bookmarked",
};

function statusClass(status: ResponseActionRecord["status"]) {
  return cn(
    "rounded px-1.5 py-0.5 font-mono text-sm",
    status === "done" && "bg-success/15 text-success",
    status === "failed" && "bg-critical/15 text-critical",
    status === "skipped" && "bg-muted text-muted-foreground",
    status === "pending" && "bg-warning/15 text-warning",
  );
}

function ActionRow({ a }: { a: ResponseActionRecord }) {
  return (
    <li className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-sm">
      <span className="font-mono text-muted-foreground">
        {new Date(a.created_at).toLocaleTimeString()}
      </span>
      <span className="font-medium text-foreground">{ACTION_LABEL[a.action] ?? a.action}</span>
      {a.target && <span className="font-mono text-cyan">{a.target}</span>}
      <span className={statusClass(a.status)}>{a.status}</span>
      <span className="text-muted-foreground">
        {a.mode === "auto" ? "automatic" : `by ${a.actor}`}
      </span>
      {a.detail && <span className="basis-full text-muted-foreground">{a.detail}</span>}
    </li>
  );
}

/** Response buttons and history for one alert (shown in the expanded alert row). */
export function AlertResponseActions({
  alertId,
  onDone,
}: {
  alertId: string;
  onDone?: (() => void) | undefined;
}) {
  const [available, setAvailable] = useState<ResponseActionName[] | null>(null);
  const [history, setHistory] = useState<ResponseActionRecord[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetchAlertResponse(alertId);
      setAvailable(res.available);
      setHistory(res.history);
      setError(null);
    } catch {
      setAvailable(null);
      setError("Response actions need the live cyber backend.");
    }
  }, [alertId]);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (action: ResponseActionName) => {
    const confirmText = ACTION_META[action].confirm;
    if (confirmText && !window.confirm(confirmText)) return;
    setBusy(action);
    try {
      await runResponseAction(alertId, action);
      await load();
      onDone?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="mt-2 space-y-2 rounded-md border border-border/80 bg-card p-2.5">
      <p className="text-sm font-semibold text-foreground">Respond</p>
      {available && (
        <div className="flex flex-wrap gap-1.5">
          {available.map((action) => {
            const { label, icon: Icon } = ACTION_META[action];
            return (
              <button
                key={action}
                type="button"
                disabled={busy !== null}
                onClick={() => void run(action)}
                className={cn(
                  "inline-flex items-center gap-1 rounded border px-2 py-1 text-sm font-medium transition-colors disabled:opacity-50",
                  action === "block_ip" || action === "lock_user"
                    ? "border-critical/40 bg-critical/10 text-critical hover:bg-critical hover:text-destructive-foreground"
                    : "border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan hover:text-black",
                )}
              >
                <Icon className={cn("size-3.5", busy === action && "animate-pulse")} /> {label}
              </button>
            );
          })}
        </div>
      )}
      {error && <p className="text-sm text-warning">{error}</p>}
      {history.length > 0 && (
        <ul className="space-y-1 border-t border-border/60 pt-2">
          {history.map((a) => (
            <ActionRow key={a.id} a={a} />
          ))}
        </ul>
      )}
    </div>
  );
}

/** Response policy, active IP blocks and the recent action log. */
export function ResponseActionsPanel({ refreshKey }: { refreshKey?: number }) {
  const [config, setConfig] = useState<ResponseConfig | null>(null);
  const [blocks, setBlocks] = useState<BlockedAddress[]>([]);
  const [actions, setActions] = useState<ResponseActionRecord[]>([]);
  const [offline, setOffline] = useState(false);

  const load = useCallback(async () => {
    try {
      const [cfg, bl, acts] = await Promise.all([
        fetchResponseConfig(),
        fetchBlocklist(),
        fetchResponseActions(15),
      ]);
      setConfig(cfg);
      setBlocks(bl);
      setActions(acts);
      setOffline(false);
    } catch {
      setOffline(true);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  if (offline) {
    return (
      <p className="text-sm text-muted-foreground">
        Response actions are available when the cyber backend is connected.
      </p>
    );
  }

  const on = (v: boolean) => (v ? "text-success" : "text-muted-foreground");
  return (
    <div className="space-y-4">
      {config && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
          <span className="text-muted-foreground">Automatic:</span>
          <span className={on(config.auto_enabled && config.notification_channels.length > 0)}>
            notify ≥ {config.auto_notify_min_severity}
            {config.notification_channels.length > 0
              ? ` (${config.notification_channels.join(", ")})`
              : " (no channel set)"}
          </span>
          <span className={on(config.auto_enabled && config.auto_bookmark)}>
            bookmark camera footage
          </span>
          <span className={on(config.auto_enabled && config.auto_block)}>
            block attacker IPs {config.auto_block ? `(${config.block_minutes} min)` : "(off)"}
          </span>
          <span className={on(config.auto_enabled && config.auto_lock)}>
            lock suspicious accounts {config.auto_lock ? `(${config.lock_minutes} min)` : "(off)"}
          </span>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-2 flex items-center justify-between">
            <p className="text-sm font-semibold text-foreground">
              Blocked addresses ({blocks.length})
            </p>
            <button
              type="button"
              onClick={() => void load()}
              className="text-muted-foreground hover:text-cyan"
              title="Refresh"
            >
              <RefreshCw className="size-3.5" />
            </button>
          </div>
          {blocks.length === 0 ? (
            <p className="text-sm text-muted-foreground">No address is blocked.</p>
          ) : (
            <ul className="space-y-1.5">
              {blocks.map((b) => (
                <li
                  key={b.id}
                  className="flex items-start justify-between gap-2 rounded border border-border/70 p-2 text-sm"
                >
                  <div className="min-w-0">
                    <p className="font-mono text-critical">{b.masked_ip ?? "hidden address"}</p>
                    <p className="truncate text-muted-foreground" title={b.reason}>
                      {b.reason}
                    </p>
                    <p className="text-muted-foreground">
                      {b.expires_at
                        ? `until ${new Date(b.expires_at).toLocaleTimeString()}`
                        : "no expiry"}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void removeBlock(b.id).then(load)}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-border px-2 py-1 text-sm text-muted-foreground hover:border-success hover:text-success"
                  >
                    <ShieldOff className="size-3.5" /> Unblock
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <p className="mb-2 text-sm font-semibold text-foreground">Recent actions</p>
          {actions.length === 0 ? (
            <p className="text-sm text-muted-foreground">No response actions yet.</p>
          ) : (
            <ul className="space-y-1.5">
              {actions.map((a) => (
                <ActionRow key={a.id} a={a} />
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
