import { useEffect } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Pause, Play, SkipForward, Square, Hand } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  SIM_STEPS, pauseSimulation, registerNavigator, resumeSimulation, skipStep, stopSimulation, useSim,
} from "@/lib/simulation";

/** Floating controller shown on every page while a simulation is running. */
export function SimulationBar() {
  const sim = useSim();
  const navigate = useNavigate();

  useEffect(() => {
    registerNavigator((to) => { void (navigate as (o: { to: string }) => Promise<void>)({ to }); });
    return () => registerNavigator(null);
  }, [navigate]);

  const active = sim.status === "running" || sim.status === "paused";
  if (!active) return null;
  const meta = SIM_STEPS[sim.step];
  const waiting = !!sim.waitingFor;

  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-4 z-[70] flex justify-center px-4">
      <div className={cn(
        "pointer-events-auto w-full max-w-3xl rounded-2xl border bg-popover/95 p-3.5 shadow-[0_30px_80px_-20px_rgb(0_0_0/0.9)] backdrop-blur-xl",
        waiting ? "border-primary/70" : "border-white/10",
      )}>
        <div className="flex items-center gap-3">
          <span className="shrink-0 rounded-full bg-primary/15 px-2.5 py-1 font-mono text-[0.75rem] font-semibold text-primary">
            SIMULATION · {sim.step + 1}/{SIM_STEPS.length}
          </span>
          <div className="min-w-0 flex-1">
            <p className="truncate text-[1rem] font-semibold">{meta?.label}</p>
            <p className="truncate text-[0.85rem] text-muted-foreground">{sim.caption}</p>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            {sim.status === "paused" ? (
              <button onClick={resumeSimulation} className="flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-[0.85rem] font-medium text-primary-foreground"><Play className="size-3.5" />Resume</button>
            ) : (
              <button onClick={pauseSimulation} className="flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[0.85rem] text-muted-foreground hover:text-foreground"><Pause className="size-3.5" />Pause</button>
            )}
            <button onClick={skipStep} className="flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[0.85rem] text-muted-foreground hover:text-foreground"><SkipForward className="size-3.5" />Skip</button>
            <button onClick={stopSimulation} className="flex items-center gap-1.5 rounded-lg border border-critical/40 px-3 py-1.5 text-[0.85rem] text-critical hover:bg-critical/10"><Square className="size-3.5" />Stop</button>
          </div>
        </div>
        {waiting && sim.instruction && (
          <div className="mt-3 flex items-center gap-2.5 rounded-xl bg-primary/12 px-3.5 py-2 text-[0.9rem] font-medium text-foreground">
            <Hand className="size-4 shrink-0 animate-pulse text-primary" />
            <span>Your turn · {sim.instruction}</span>
          </div>
        )}
        <div className="mt-3 flex gap-1.5">
          {SIM_STEPS.map((s, i) => (
            <span key={s.id} title={s.label} className={cn("h-1 flex-1 rounded-full", i < sim.step ? "bg-primary" : i === sim.step ? "animate-pulse bg-primary" : "bg-white/10")} />
          ))}
        </div>
      </div>
    </div>
  );
}
