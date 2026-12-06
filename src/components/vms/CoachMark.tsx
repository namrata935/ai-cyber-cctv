import { useEffect, useRef, useState } from "react";
import { Hand } from "lucide-react";
import { SIM_STEPS, useSim } from "@/lib/simulation";

interface Box { top: number; left: number; width: number; height: number; right?: boolean }

const CARD_W = 340;

/**
 * Guides the operator to the next control: dims the page, rings the target with a
 * soft pulse, and shows a small card (what to do and why) with a pointer to it.
 * Targets are found via `data-sim="<id>"`.
 */
export function CoachMark() {
  const sim = useSim();
  const [box, setBox] = useState<Box | null>(null);
  const lastScrolled = useRef<string>("");

  useEffect(() => {
    if (!sim.waitingFor || sim.status !== "running" || sim.targets.length === 0) { setBox(null); return; }
    const measure = () => {
      let hit: { el: HTMLElement; id: string } | null = null;
      for (const t of sim.targets) {
        const el = document.querySelector<HTMLElement>(`[data-sim="${t}"]`);
        if (el) { hit = { el, id: t }; break; }
      }
      if (!hit) { setBox(null); return; }
      const r = hit.el.getBoundingClientRect();
      const key = `${sim.waitingFor}:${hit.id}`;
      if (lastScrolled.current !== key) {
        lastScrolled.current = key;
        hit.el.scrollIntoView({ block: "center", behavior: "smooth" });
      }
      setBox({ top: r.top, left: r.left, width: r.width, height: r.height, right: hit.el.dataset["simPlace"] === "right" });
    };
    measure();
    const iv = setInterval(measure, 200);
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);
    return () => { clearInterval(iv); window.removeEventListener("resize", measure); window.removeEventListener("scroll", measure, true); };
  }, [sim.waitingFor, sim.targets, sim.status]);

  useEffect(() => { if (!sim.waitingFor) lastScrolled.current = ""; }, [sim.waitingFor]);

  if (!box || !sim.instruction) return null;
  const pad = 7;
  const gap = 18;
  if (box.right) return <SideCard box={box} pad={pad} gap={gap} step={sim.step} instruction={sim.instruction} detail={sim.detail} />;
  // Keep clear of the floating controller bar at the bottom of the screen.
  const below = box.top + box.height + 210 < window.innerHeight - 170;
  const targetCx = box.left + box.width / 2;
  const left = Math.min(Math.max(targetCx - CARD_W / 2, 16), window.innerWidth - CARD_W - 16);
  const caretX = Math.min(Math.max(targetCx - left, 28), CARD_W - 28);
  const top = below ? box.top + box.height + pad + gap : box.top - pad - gap;

  return (
    <div className="pointer-events-none fixed inset-0 z-[60]">
      <div
        className="sim-spot absolute rounded-xl"
        style={{
          top: box.top - pad, left: box.left - pad, width: box.width + pad * 2, height: box.height + pad * 2,
          boxShadow: "0 0 0 9999px rgb(3 6 20 / 0.66)",
        }}
      >
        <span className="absolute inset-0 rounded-xl ring-2 ring-primary" />
        <span className="sim-ping absolute inset-0 rounded-xl ring-2 ring-primary/70" />
      </div>

      <div
        className="absolute"
        style={{ left, top, width: CARD_W, transform: below ? "none" : "translateY(-100%)" }}
      >
        <div className="sim-pop relative rounded-2xl border border-primary/40 bg-popover/95 p-4 shadow-[0_24px_70px_-12px_rgb(0_0_0/0.9),0_0_40px_-8px_var(--primary)] backdrop-blur-xl">
          <span
            className={`absolute size-3.5 rotate-45 border-primary/40 bg-popover ${below ? "-top-[8px] border-l border-t" : "-bottom-[8px] border-b border-r"}`}
            style={{ left: caretX - 7 }}
          />
          <div className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-1.5 rounded-full bg-primary/15 px-2.5 py-1 text-[0.72rem] font-semibold uppercase tracking-wider text-primary">
              <Hand className="size-3.5" />Your turn
            </span>
            <span className="font-mono text-[0.72rem] text-muted-foreground">Step {sim.step + 1} of {SIM_STEPS.length}</span>
          </div>
          <p className="mt-3 text-[1.1rem] font-semibold leading-snug tracking-[-0.02em]">{sim.instruction}</p>
          {sim.detail && <p className="mt-1.5 text-[0.9rem] leading-relaxed text-muted-foreground">{sim.detail}</p>}
        </div>
      </div>
    </div>
  );
}

/** Card placed to the right of a sidebar tab, with a pointer back to it. */
function SideCard({ box, pad, gap, step, instruction, detail }: {
  box: Box; pad: number; gap: number; step: number; instruction: string; detail: string | null;
}) {
  const cy = box.top + box.height / 2;
  return (
    <div className="pointer-events-none fixed inset-0 z-[60]">
      <div
        className="sim-spot absolute rounded-2xl"
        style={{
          top: box.top - 3, left: box.left - 3, width: box.width + 6, height: box.height + 6,
          boxShadow: "0 0 0 9999px rgb(3 6 20 / 0.66)",
        }}
      >
        <span className="absolute inset-0 rounded-2xl ring-2 ring-primary" />
        <span className="sim-ping absolute inset-0 rounded-2xl ring-2 ring-primary/70" />
      </div>
      <div className="absolute" style={{ left: box.left + box.width + pad + gap, top: cy, width: CARD_W, transform: "translateY(-50%)" }}>
        <div className="sim-pop relative rounded-2xl border border-primary/40 bg-popover/95 p-4 shadow-[0_24px_70px_-12px_rgb(0_0_0/0.9),0_0_40px_-8px_var(--primary)] backdrop-blur-xl">
          <span className="absolute -left-[8px] top-1/2 size-3.5 -translate-y-1/2 rotate-45 border-b border-l border-primary/40 bg-popover" />
          <div className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-1.5 rounded-full bg-primary/15 px-2.5 py-1 text-[0.72rem] font-semibold uppercase tracking-wider text-primary">
              <Hand className="size-3.5" />Your turn
            </span>
            <span className="font-mono text-[0.72rem] text-muted-foreground">Step {step + 1} of {SIM_STEPS.length}</span>
          </div>
          <p className="mt-3 text-[1.1rem] font-semibold leading-snug tracking-[-0.02em]">{instruction}</p>
          {detail && <p className="mt-1.5 text-[0.9rem] leading-relaxed text-muted-foreground">{detail}</p>}
        </div>
      </div>
    </div>
  );
}
