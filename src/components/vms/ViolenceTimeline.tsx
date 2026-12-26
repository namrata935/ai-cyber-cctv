import type { VideoWindow } from "@/lib/threat-model";
import { cn } from "@/lib/utils";

const clock = (s: number) => `${Math.floor(s / 60)}:${Math.floor(s % 60).toString().padStart(2, "0")}`;

/** Violence score along an uploaded recording. Click a bar to jump the player to that moment. */
export function ViolenceTimeline({
  windows,
  threshold,
  onSeek,
}: {
  windows: VideoWindow[];
  threshold: number;
  onSeek: (seconds: number) => void;
}) {
  if (windows.length === 0) return null;
  const last = windows[windows.length - 1]!;
  return (
    <div className="mt-4 rounded-md border bg-panel/60 p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="font-medium text-foreground">Violence score over time</span>
        <span className="text-muted-foreground">Click a bar to jump there</span>
      </div>
      <div className="relative flex h-24 items-end gap-0.5">
        {windows.map((w) => {
          const flagged = w.score >= threshold;
          const label = `${clock(w.start)} to ${clock(w.end)}, score ${Math.round(w.score * 100)}%${flagged ? ", flagged" : ""}`;
          return (
            <button
              key={w.start}
              type="button"
              title={label}
              aria-label={`Jump to ${label}`}
              onClick={() => onSeek(w.start)}
              className="group flex h-full min-w-0 flex-1 cursor-pointer items-end rounded-sm focus-visible:outline-2 focus-visible:outline-primary"
            >
              <span
                className={cn("w-full rounded-t-sm transition-opacity group-hover:opacity-70", flagged ? "bg-critical" : "bg-success/60")}
                style={{ height: `${Math.max(3, w.score * 100)}%` }}
              />
            </button>
          );
        })}
        <div aria-hidden className="pointer-events-none absolute inset-x-0 border-t border-dashed border-foreground/50" style={{ bottom: `${threshold * 100}%` }}>
          <span className="absolute right-0 -top-5 text-xs text-muted-foreground">alarm at {Math.round(threshold * 100)}%</span>
        </div>
      </div>
      <div className="mt-1 flex justify-between font-mono text-xs text-muted-foreground">
        <span>{clock(windows[0]!.start)}</span>
        <span>{clock(last.end)}</span>
      </div>
    </div>
  );
}
