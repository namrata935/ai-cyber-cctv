import { Link2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { useSim } from "@/lib/simulation";
import { incidents } from "@/lib/mock-data";

const kindTone: Record<string, string> = {
  Physical: "bg-primary/15 text-primary",
  Cyber: "bg-cyan/15 text-cyan",
  Correlated: "bg-critical/15 text-critical",
};

/** Shows how each sealed record is hashed and linked to the one before it. */
export function SimChain({ className }: { className?: string }) {
  const sim = useSim();
  if (sim.records.length === 0) return null;
  return (
    <section className={cn("panel p-5", className)} data-sim="chain-panel">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[1.2rem] font-semibold tracking-[-0.03em]">How this evidence is stored</h2>
        <span className="flex items-center gap-1.5 font-mono text-[0.8rem] text-muted-foreground"><Link2 className="size-3.5" />hash-chained</span>
      </div>
      <p className="rounded-xl border bg-white/[0.03] px-3.5 py-2.5 font-mono text-[0.82rem] leading-relaxed text-cyan">
        sha256( id | time | type | source | severity | <span className="text-warning">previous_hash</span> | description )
      </p>
      <p className="mt-2 text-[0.9rem] text-muted-foreground">
        Each record's hash includes the hash of the record before it, so changing any past record breaks every link after it.
      </p>
      <ol className="mt-4 space-y-0">
        {sim.records.map((r, i) => (
          <li key={r.evidenceId} className="relative pl-8">
            {i < sim.records.length - 1 && <span className="absolute left-[0.7rem] top-8 h-[calc(100%-1rem)] w-px bg-primary/40" />}
            <span className="absolute left-0 top-3 flex size-6 items-center justify-center rounded-full bg-primary/20 font-mono text-[0.7rem] text-primary">{i + 1}</span>
            <div className="mb-3 rounded-xl border bg-white/[0.025] p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[0.9rem] text-cyan">{r.evidenceId}</span>
                <span className="font-mono text-[0.85rem] text-muted-foreground">{r.incidentId}</span>
                <span className={cn("rounded-full px-2 py-0.5 text-[0.75rem] font-medium", kindTone[r.kind] ?? "bg-muted")}>{r.kind}</span>
                <span className="ml-auto font-mono text-[0.75rem] text-muted-foreground">{r.time}</span>
              </div>
              <p className="mt-1.5 text-[0.95rem] font-medium">{r.type}</p>
              <dl className="mt-2 grid gap-1 font-mono text-[0.78rem] sm:grid-cols-[5.5rem_1fr]">
                <dt className="text-muted-foreground">hash</dt>
                <dd className="break-all text-success">{r.hash}</dd>
                <dt className="text-muted-foreground">previous</dt>
                <dd className="break-all text-warning">
                  {r.prevHash}
                  <span className="ml-2 font-sans text-[0.72rem] text-muted-foreground">
                    ← {incidents.find((x) => x.hash === r.prevHash)?.id ?? "genesis"}
                  </span>
                </dd>
              </dl>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
