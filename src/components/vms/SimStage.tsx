import { Check, Link2, Loader2, RotateCcw, ScanEye, X } from "lucide-react";
import { SIM_STEPS, SIM_VIDEO, registerVideo, resetSimulation, startSimulation, useSim } from "@/lib/simulation";
import { cn } from "@/lib/utils";

const kindTone: Record<string, string> = {
  Physical: "bg-primary/15 text-primary",
  Cyber: "bg-cyan/15 text-cyan",
  Correlated: "bg-critical/15 text-critical",
};

/** Popup shown over the Cameras page for the CCTV + AI detection stages, and over the Vault at the end. */
export function SimStage() {
  const sim = useSim();
  const live = (sim.status === "running" || sim.status === "paused") && sim.step <= 1;
  if (live) return <FeedWindow />;
  if (sim.status === "done") return <Summary />;
  return null;
}

function FeedWindow() {
  const sim = useSim();
  const d = sim.detection;
  return (
    <div className="fixed inset-0 z-[65] flex items-start justify-center overflow-y-auto bg-[#050816]/75 px-4 pb-44 pt-[6vh] backdrop-blur-md">
      <div className="sim-pop w-full max-w-4xl rounded-3xl border border-white/10 bg-popover/95 p-4 shadow-[0_40px_120px_-20px_rgb(0_0_0/0.95)]">
        <div className="mb-3 flex items-center justify-between gap-3 px-1">
          <div>
            <p className="font-mono text-[0.75rem] uppercase tracking-widest text-primary">Live feed</p>
            <h2 className="text-[1.3rem] font-semibold tracking-[-0.03em]">CAM-014 · Lobby Main</h2>
          </div>
          <span className="flex items-center gap-2 rounded-full bg-critical/15 px-3 py-1 font-mono text-[0.8rem] text-critical"><span className="size-2 animate-pulse rounded-full bg-critical" />REC</span>
        </div>
        <div className="relative overflow-hidden rounded-2xl border bg-terminal">
          <video ref={registerVideo} src={SIM_VIDEO} muted playsInline loop preload="auto" className="aspect-video w-full object-cover" />
          <span className="absolute left-3 top-3 rounded-md bg-black/60 px-2 py-1 font-mono text-[0.75rem]">CAM-014 · 25 FPS</span>
          {sim.analyzing && (
            <div className="absolute inset-0 flex items-center justify-center bg-black/55 backdrop-blur-[2px]">
              <div className="flex items-center gap-3 rounded-xl border border-primary/50 bg-popover/90 px-5 py-3 text-[1rem] font-medium"><Loader2 className="size-5 animate-spin text-primary" />{sim.analyzing}</div>
            </div>
          )}
          {d && !sim.analyzing && (
            <span className="absolute inset-x-3 top-3 ml-auto flex w-fit items-center gap-2 rounded-md bg-critical px-3 py-1.5 font-mono text-[0.8rem] font-bold text-white"><ScanEye className="size-4 shrink-0" />{d.threatType.toUpperCase()} · {(d.confidence * 100).toFixed(0)}%</span>
          )}
        </div>
        {d && !sim.analyzing && (
          <div className="sim-pop mt-3 grid gap-3 md:grid-cols-[1fr_15rem]">
            <dl className="grid grid-cols-2 gap-2.5 text-[0.9rem]">
              {[["Threat", d.threatType], ["Severity", d.severity], ["Frames analysed", String(d.frames)], ["Processing", `${d.processingMs} ms`]].map(([k, v]) => (
                <div key={k} className="rounded-xl border bg-white/[0.03] p-2.5"><dt className="text-[0.75rem] text-muted-foreground">{k}</dt><dd className="mt-0.5 line-clamp-2 font-semibold">{v}</dd></div>
              ))}
              <div className="col-span-2 rounded-xl border bg-white/[0.03] p-2.5">
                <dt className="flex justify-between text-[0.75rem] text-muted-foreground"><span>Confidence</span><span className="font-mono text-foreground">{(d.confidence * 100).toFixed(1)}%</span></dt>
                <dd className="mt-1.5 h-2 rounded-full bg-white/[0.08]"><div className="h-full rounded-full bg-critical transition-all duration-700" style={{ width: `${d.confidence * 100}%` }} /></dd>
              </div>
            </dl>
            {d.frame && <img src={d.frame} alt="Annotated frame from the detection" className="aspect-video w-full rounded-xl border object-cover" />}
          </div>
        )}
      </div>
    </div>
  );
}

function Summary() {
  const sim = useSim();
  const d = sim.detection;
  return (
    <div className="fixed inset-0 z-[65] flex items-start justify-center overflow-y-auto bg-[#050816]/80 px-4 py-[6vh] backdrop-blur-md">
      <div className="sim-pop w-full max-w-3xl rounded-3xl border border-white/10 bg-popover/95 p-6 shadow-[0_40px_120px_-20px_rgb(0_0_0/0.95)]">
        <div className="flex items-start justify-between gap-4">
          <div>
            <p className="flex items-center gap-2 font-mono text-[0.75rem] uppercase tracking-widest text-success"><Check className="size-4" />Simulation complete</p>
            <h2 className="mt-1 text-[1.7rem] font-semibold tracking-[-0.04em]">From camera to evidence vault</h2>
            <p className="mt-1 max-w-xl text-[0.95rem] text-muted-foreground">A violent incident, a password attack and a camera tamper were detected, correlated, responded to and sealed in one hash-chained record.</p>
          </div>
          <button onClick={resetSimulation} aria-label="Close summary" className="rounded-xl p-2 text-muted-foreground hover:bg-white/[0.07] hover:text-foreground"><X className="size-5" /></button>
        </div>

        <div className="mt-5 grid gap-3 sm:grid-cols-3">
          {[
            ["Detection", d ? `${(d.confidence * 100).toFixed(0)}% · ${d.severity}` : "n/a"],
            ["Records sealed", String(sim.records.length)],
            ["Steps completed", `${SIM_STEPS.length}/${SIM_STEPS.length}`],
          ].map(([k, v]) => (
            <div key={k} className="rounded-2xl border bg-white/[0.03] p-3.5"><p className="text-[0.8rem] text-muted-foreground">{k}</p><p className="mt-1 text-[1.3rem] font-semibold tracking-[-0.03em]">{v}</p></div>
          ))}
        </div>

        <h3 className="mb-2 mt-6 flex items-center gap-2 text-[1.05rem] font-semibold"><Link2 className="size-4 text-primary" />Chain of custody</h3>
        <ol className="space-y-2">
          {sim.records.map((r, i) => (
            <li key={r.evidenceId} className="flex items-center gap-3 rounded-xl border bg-white/[0.025] px-3.5 py-2.5">
              <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/20 font-mono text-[0.7rem] text-primary">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <p className="truncate text-[0.95rem] font-medium">{r.type}</p>
                <p className="truncate font-mono text-[0.75rem] text-success">{r.hash}</p>
              </div>
              <span className={cn("shrink-0 rounded-full px-2 py-0.5 text-[0.75rem] font-medium", kindTone[r.kind] ?? "bg-muted")}>{r.kind}</span>
            </li>
          ))}
        </ol>

        <div className="mt-6 flex flex-wrap justify-end gap-2.5">
          <button onClick={resetSimulation} className="rounded-xl border px-4 py-2.5 text-[0.95rem] text-muted-foreground hover:text-foreground">Close</button>
          <button onClick={startSimulation} className="flex items-center gap-2 rounded-xl bg-primary px-4 py-2.5 text-[0.95rem] font-semibold text-primary-foreground"><RotateCcw className="size-4" />Replay simulation</button>
        </div>
      </div>
    </div>
  );
}
