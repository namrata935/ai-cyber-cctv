import { useState, useEffect } from "react";
import { createFileRoute } from "@tanstack/react-router";
import {
  ShieldCheck,
  Download,
  Film,
  ImageIcon,
  Loader2,
  ShieldX,
  Sparkles,
  Layers,
  Database,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader, Panel, VideoPlaceholder } from "@/components/vms/ui";
import { evidence, subscribeEvidence, syncWithBackendDb, type EvidenceItem } from "@/lib/mock-data";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { pageHead } from "@/lib/meta";
import { simAction, useSim } from "@/lib/simulation";
import { SimChain } from "@/components/vms/SimChain";

export const Route = createFileRoute("/evidence")({
  head: pageHead(
    "Digital Evidence Vault",
    "Tamper-evident snapshots and clips with SHA-256 integrity verification stored in local SQLite database."
  ),
  component: Evidence,
});

function Evidence() {
  const [items, setItems] = useState<EvidenceItem[]>(evidence);
  const [sel, setSel] = useState<EvidenceItem>(evidence[0]!);
  const [checking, setChecking] = useState<string | null>(null);
  const [checked, setChecked] = useState<Record<string, boolean>>({});
  const sim = useSim();

  useEffect(() => {
    setItems(evidence);
    syncWithBackendDb();
    return subscribeEvidence((newItems) => {
      setItems(newItems);
      if (newItems.length > 0 && newItems[0]) {
        setSel(newItems[0]);
      }
    });
  }, []);

  // During a guided simulation, preselect the evidence it just sealed so the prompted action applies to it.
  const simEvidenceId = sim.records[0]?.evidenceId;
  useEffect(() => {
    if (sim.waitingFor !== "evidence-verify" || !simEvidenceId || sel.id === simEvidenceId) return;
    const target = items.find((e) => e.id === simEvidenceId);
    if (target) setSel(target);
  }, [sim.waitingFor, simEvidenceId, items, sel]);

  const verify = (id: string, ok: boolean) => {
    setChecking(id);
    setTimeout(() => {
      setChecking(null);
      setChecked((c) => ({ ...c, [id]: ok }));
      ok
        ? toast.success(`${id}: SHA-256 matches chain-of-custody record`)
        : toast.error(`${id}: hash mismatch — possible tampering`);
      if (ok) simAction("evidence-verify", id);
    }, 1200);
  };

  const handleDownloadDb = async () => {
    try {
      const res = await fetch("http://localhost:5005/api/db/download");
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "vms_security.db";
        a.click();
        URL.revokeObjectURL(url);
        toast.success("Downloaded vms_security.db from local server");
        return;
      }
    } catch {
      // Server offline fallback
    }
    toast.info("Database stored locally at: vms_security.db in workspace root", {
      description: "Query directly using: sqlite3 vms_security.db",
    });
  };

  return (
    <>
      <PageHeader
        title="Digital Evidence Vault"
        subtitle="Immutable forensic artifacts · SHA-256 chain of custody · Stored in vms_security.db"
        actions={
          <div className="flex items-center gap-2">
            <span className="hidden sm:inline-flex items-center gap-1.5 rounded border border-primary/40 bg-primary/10 px-2.5 py-1 font-mono text-sm text-primary">
              <Database className="size-3.5" /> vms_security.db
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={handleDownloadDb}
              className="text-sm gap-1.5 font-mono"
            >
              <Download className="size-3.5" /> Export .db
            </Button>
          </div>
        }
      />
      {sim.status !== "idle" && <SimChain className="mb-4" />}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-3">
          {items.map((e) => {
            const ok = checked[e.id] ?? e.verified;
            return (
              <button
                key={e.id}
                onClick={() => setSel(e)}
                className={cn(
                  "flex w-full items-center gap-5 rounded-2xl border bg-white/[0.025] p-4 text-left transition-all hover:-translate-y-0.5 hover:border-primary/50 hover:bg-white/[0.05]",
                  sel.id === e.id && "border-primary/60 bg-white/[0.06]",
                )}
              >
                <span className={cn("flex size-14 shrink-0 items-center justify-center rounded-2xl", e.kind === "Video" ? "bg-primary/15 text-primary" : "bg-cyan/15 text-cyan")}>
                  {e.kind === "Video" ? <Film className="size-6" /> : <ImageIcon className="size-6" />}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-3">
                    <span className="font-mono text-[1.02rem] text-cyan">{e.id}</span>
                    <span className="font-mono text-base text-muted-foreground">{e.incident}</span>
                    {e.snapshotData && <span className="rounded-full bg-critical/15 px-2.5 py-0.5 font-mono text-[0.8rem] font-semibold text-critical">LIVE</span>}
                  </span>
                  <span className="mt-1 block truncate text-[1.2rem] font-semibold tracking-[-0.02em]">{e.file}</span>
                  <span className="mt-0.5 block truncate font-mono text-[0.95rem] text-muted-foreground">{e.time} · {e.hash.slice(0, 12)}…</span>
                </span>
                <span className={cn("inline-flex shrink-0 items-center gap-2 rounded-full border px-3.5 py-1.5 text-[0.95rem] font-medium", ok ? "border-success/35 bg-success/10 text-success" : "border-critical/40 bg-critical/15 text-critical")}>
                  {ok ? "Verified" : "Mismatch"}
                </span>
              </button>
            );
          })}
        </div>

        <Panel title={`Preview · ${sel.id}`}>
          {sel.snapshotData ? (
            <div className="relative aspect-video overflow-hidden rounded-md border border-cyan/30 bg-black">
              <img
                src={sel.snapshotData}
                alt={sel.file}
                className="size-full object-contain"
              />
              <span className="absolute left-2 top-2 flex items-center gap-1 rounded bg-critical/90 px-1.5 py-0.5 font-mono text-sm text-destructive-foreground">
                ● AI EVIDENCE CAPTURED
              </span>
            </div>
          ) : (
            <VideoPlaceholder label={`${sel.kind.toUpperCase()} · ${sel.file}`} />
          )}

          {sel.tags && sel.tags.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-1.5">
              {sel.tags.map((t) => (
                <span
                  key={t}
                  className="rounded bg-primary/10 px-2 py-0.5 font-mono text-sm text-primary"
                >
                  {t}
                </span>
              ))}
            </div>
          )}

          <dl className="mt-4 space-y-2 text-base">
            <div>
              <dt className="text-sm text-muted-foreground">Incident ID</dt>
              <dd className="font-mono text-sm font-semibold text-cyan">{sel.incident}</dd>
            </div>
            <div>
              <dt className="text-sm text-muted-foreground">Captured Timestamp</dt>
              <dd className="font-mono text-sm">{sel.time}</dd>
            </div>
            <div>
              <dt className="text-sm text-muted-foreground">Forensic SHA-256 Digest</dt>
              <dd className="break-all rounded bg-terminal p-2 font-mono text-sm text-cyan border border-border/40">
                {sel.hash}
              </dd>
            </div>
          </dl>

          <div className="mt-4 flex gap-2">
            <Button
              className="flex-1"
              data-sim="evidence-verify"
              onClick={() => verify(sel.id, sel.verified)}
              disabled={checking === sel.id}
            >
              {checking === sel.id ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (checked[sel.id] ?? sel.verified) ? (
                <ShieldCheck className="size-4" />
              ) : (
                <ShieldX className="size-4" />
              )}
              {" "}Verify Integrity
            </Button>
            <Button
              variant="secondary"
              onClick={() => toast.success(`Download of ${sel.file} started (simulated)`)}
            >
              <Download className="size-4" /> Download
            </Button>
          </div>
        </Panel>
      </div>
    </>
  );
}
