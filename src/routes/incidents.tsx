import { useMemo, useState, useEffect } from "react";
import { Count } from "@/components/vms/fx";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  Search,
  ShieldCheck,
  ShieldAlert,
  Copy,
  Check,
  Loader2,
  ExternalLink,
  Lock,
  History,
  AlertTriangle,
  RotateCcw,
  Database,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader, Panel, SeverityBadge } from "@/components/vms/ui";
import {
  incidents as seed,
  type Incident,
  type EventKind,
  saveIncidents,
  syncWithBackendDb,
} from "@/lib/mock-data";
import { verifyIncidentIntegrity, computeIncidentHashSync } from "@/lib/incident-crypto";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { pageHead } from "@/lib/meta";
import { simAction, useSim } from "@/lib/simulation";

export const Route = createFileRoute("/incidents")({
  head: pageHead(
    "Live Incidents",
    "Searchable and filterable live feed of physical, cyber and correlated incidents with SHA-256 chain-of-custody verification."
  ),
  component: Incidents,
});

const kinds: ("All" | EventKind)[] = ["All", "Physical", "Cyber", "Correlated"];
const integrityFilters = ["All", "Verified Only", "Tampered Only"] as const;

export function Incidents() {
  const [data, setData] = useState<Incident[]>(seed);
  const [q, setQ] = useState("");
  const [kind, setKind] = useState<(typeof kinds)[number]>("All");
  const [sev, setSev] = useState("All");
  const [integrityFilter, setIntegrityFilter] = useState<(typeof integrityFilters)[number]>("All");
  const [sel, setSel] = useState<Incident | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);
  const sim = useSim();

  const rows = useMemo(() => {
    return data.filter((i) => {
      const matchKind = kind === "All" || i.kind === kind;
      const matchSev = sev === "All" || i.severity === sev;
      const matchIntegrity =
        integrityFilter === "All"
          ? true
          : integrityFilter === "Tampered Only"
          ? i.tampered
          : !i.tampered;
      const matchQuery = `${i.id} ${i.type} ${i.source} ${i.hash}`
        .toLowerCase()
        .includes(q.toLowerCase());
      return matchKind && matchSev && matchIntegrity && matchQuery;
    });
  }, [data, q, kind, sev, integrityFilter]);

  useEffect(() => {
    setData(seed);
    syncWithBackendDb();
  }, []);

  // During a guided simulation, open the incident the operator is meant to act on.
  useEffect(() => {
    if (!sim.waitingFor?.startsWith("incident") || !sim.highlightId || sel?.id === sim.highlightId) return;
    const target = data.find((i) => i.id === sim.highlightId);
    if (target) setSel(target);
  }, [sim.waitingFor, sim.highlightId, data, sel]);

  const update = (status: Incident["status"]) => {
    if (!sel) return;
    const live = seed.find((i) => i.id === sel.id);
    if (live) live.status = status; // keep the shared store in step so the change survives navigation
    const next = data.map((i) => (i.id === sel.id ? { ...i, status } : i));
    setData(next);
    saveIncidents(next);
    setSel({ ...sel, status });
    toast.success(`${sel.id} marked ${status}`);
    if (status === "Investigating") simAction("incident-investigate", sel.id);
    if (status === "Resolved") simAction("incident-resolve", sel.id);
  };

  const handleCopyHash = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(true);
    toast.success("SHA-256 Hash copied to clipboard");
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const handleVerifyIntegrity = async () => {
    if (!sel) return;
    setVerifying(true);
    
    // Perform cryptographic SHA-256 verification
    const res = await verifyIncidentIntegrity(sel);
    setVerifying(false);

    if (res.verified) {
      toast.success(`${sel.id}: Cryptographic SHA-256 seal & chain verified!`, {
        description: `Digest matches registered hash: ${res.computedHash.slice(0, 16)}...`,
      });
    } else {
      toast.error(`${sel.id}: CRYPTOGRAPHIC INTEGRITY VIOLATION DETECTED!`, {
        description: `Computed hash (${res.computedHash.slice(0, 10)}...) does not match recorded seal (${res.expectedHash.slice(0, 10)}...).`,
      });
    }
  };

  const toggleTamperSimulation = () => {
    if (!sel) return;
    const isNowTampered = !sel.tampered;

    let updatedIncident: Incident;
    if (isNowTampered) {
      // Modify payload maliciously (e.g., downgrade Critical to Low, change description) without updating hash
      updatedIncident = {
        ...sel,
        severity: "Low",
        description: `[UNAUTHORIZED EDIT] Triage altered. Severity downgraded without valid cryptographic key.`,
        tampered: true,
      };
      toast.warning(`${sel.id}: Simulated unauthorized data modification applied.`);
    } else {
      // Restore valid original state
      const seedOriginal = seed.find((item) => item.id === sel.id);
      if (seedOriginal) {
        updatedIncident = { ...seedOriginal, tampered: false };
      } else {
        const correctHash = computeIncidentHashSync({
          id: sel.id,
          time: sel.time,
          type: sel.type,
          source: sel.source,
          severity: sel.severity,
          description: sel.description,
          prevHash: sel.prevHash,
        });
        updatedIncident = { ...sel, hash: correctHash, tampered: false };
      }
      toast.success(`${sel.id}: Cryptographic integrity restored to valid state.`);
    }

    const next = data.map((item) => (item.id === sel.id ? updatedIncident : item));
    setData(next);
    saveIncidents(next);
    setSel(updatedIncident);
  };

  return (
    <>
      <PageHeader
        title="Live Incidents"
        subtitle={`${rows.length} incidents match current filters · SHA-256 Ledger · Stored in vms_security.db`}
        actions={
          <span className="inline-flex items-center gap-2 rounded-full border border-cyan/40 bg-cyan/10 px-4 py-2 font-mono text-[0.95rem] text-cyan">
            <Database className="size-4" /> SQLite: vms_security.db
          </span>
        }
      />

      <div className="mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { l: "Open", v: data.filter((d) => d.status === "Open").length, c: "text-warning" },
          { l: "Investigating", v: data.filter((d) => d.status === "Investigating").length, c: "text-primary" },
          { l: "Critical", v: data.filter((d) => d.severity === "Critical").length, c: "text-critical" },
          { l: "Tampered records", v: data.filter((d) => d.tampered).length, c: data.some((d) => d.tampered) ? "text-critical" : "text-success" },
        ].map((st) => (
          <div key={st.l} className="panel p-6">
            <p className="text-[1.05rem] text-muted-foreground">{st.l}</p>
            <p className={cn("mt-3 text-[2.4rem] font-semibold leading-none tracking-[-0.045em]", st.c)}><Count to={st.v} /></p>
          </div>
        ))}
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="relative min-w-56 flex-1">
          <Search className="absolute left-5 top-1/2 size-5 -translate-y-1/2 text-muted-foreground" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search ID, type, source or SHA-256 hash" className="h-12 rounded-full pl-12 text-[1.05rem]" />
        </div>
        <div className="flex rounded-full border bg-white/[0.04] p-1">
          {kinds.map((k) => (
            <button key={k} onClick={() => setKind(k)} className={cn("h-10 rounded-full px-4 text-[1.02rem] font-medium transition-colors", kind === k ? "bg-primary text-primary-foreground shadow-[0_6px_20px_-8px_var(--primary)]" : "text-muted-foreground hover:text-foreground")}>{k}</button>
          ))}
        </div>
        <Select value={sev} onValueChange={setSev}>
          <SelectTrigger className="h-12 w-44 rounded-full px-5 text-[1.05rem]"><SelectValue /></SelectTrigger>
          <SelectContent>{["All", "Low", "Medium", "High", "Critical"].map((s) => <SelectItem key={s} value={s}>{s === "All" ? "All severities" : s}</SelectItem>)}</SelectContent>
        </Select>
        <Select value={integrityFilter} onValueChange={(v) => setIntegrityFilter(v as (typeof integrityFilters)[number])}>
          <SelectTrigger className="h-12 w-44 rounded-full px-5 text-[1.05rem]"><SelectValue /></SelectTrigger>
          <SelectContent>{integrityFilters.map((f) => <SelectItem key={f} value={f}>{f}</SelectItem>)}</SelectContent>
        </Select>
      </div>

      <ul className="space-y-3">
        {rows.map((i) => {
          const hot = i.severity === "Critical" || i.severity === "High";
          const bar = hot ? "bg-critical" : i.severity === "Medium" ? "bg-warning" : "bg-success";
          return (
            <li key={i.id}>
              <button
                onClick={() => setSel(i)}
                data-sim={i.id === sim.highlightId && sim.status !== "idle" ? "incident-row" : undefined}
                className={cn(
                  i.id === sim.highlightId && sim.status !== "idle" && "ring-2 ring-primary/60",
                  "group flex w-full flex-wrap items-center gap-x-4 gap-y-3 rounded-2xl 2xl:flex-nowrap border bg-white/[0.025] px-5 py-4 text-left transition-all hover:-translate-y-0.5 hover:border-primary/50 hover:bg-white/[0.05]",
                  sel?.id === i.id && "border-primary/60 bg-white/[0.06]",
                  i.tampered && "border-critical/40 bg-critical/[0.05]",
                )}
              >
                <span className={cn("h-14 w-1.5 shrink-0 rounded-full", bar)} />
                <span className="min-w-0 flex-1 basis-56">
                  <span className="flex items-center gap-3">
                    <span className="font-mono text-[1.02rem] text-cyan">{i.id}</span>
                    <span className="rounded-full border px-3 py-0.5 text-[0.9rem] text-muted-foreground">{i.kind}</span>
                  </span>
                  <span className="mt-1.5 block truncate text-[1.3rem] font-semibold tracking-[-0.02em]">{i.type}</span>
                  <span className="mt-0.5 block truncate text-[1.02rem] text-muted-foreground">{i.source} · <span className="font-mono text-[0.95rem]">{i.time}</span></span>
                </span>
                <span className="flex w-28 shrink-0 flex-col gap-1.5">
                  <span className="flex items-baseline justify-between text-[0.95rem] text-muted-foreground"><span>Risk</span><span className="font-mono text-[1.15rem] font-semibold text-foreground">{i.risk}</span></span>
                  <span className="h-2 rounded-full bg-white/[0.07]"><span className={cn("block h-full rounded-full", bar)} style={{ width: `${Math.min(100, (i.risk / 140) * 100)}%` }} /></span>
                </span>
                <SeverityBadge severity={i.severity} />
                {i.tampered ? (
                  <span className="inline-flex items-center gap-2 rounded-full border border-critical/40 bg-critical/15 px-3.5 py-1.5 text-[0.95rem] font-semibold text-critical"><ShieldAlert className="size-4" /> Tampered</span>
                ) : (
                  <span className="inline-flex items-center gap-2 rounded-full border border-success/35 bg-success/10 px-3.5 py-1.5 text-[0.95rem] font-medium text-success"><ShieldCheck className="size-4" /> Verified</span>
                )}
                <span className={cn("w-28 shrink-0 rounded-full px-3.5 py-1.5 text-center text-[0.95rem] font-medium", i.status === "Open" ? "bg-warning/12 text-warning" : i.status === "Investigating" ? "bg-primary/15 text-primary" : "bg-white/[0.06] text-muted-foreground")}>{i.status}</span>
              </button>
            </li>
          );
        })}
        {rows.length === 0 && <li className="panel p-10 text-center text-xl text-muted-foreground">No incidents match current filters.</li>}
      </ul>

      <Sheet open={!!sel} onOpenChange={(o) => !o && setSel(null)}>
        <SheetContent className="sm:max-w-xl overflow-y-auto max-h-screen">
          {sel && (
            <>
              <SheetHeader>
                <div className="flex items-center justify-between">
                  <SheetTitle className="font-mono text-lg text-cyan">{sel.id}</SheetTitle>
                  {sel.tampered ? (
                    <span className="inline-flex items-center gap-1 rounded bg-critical/20 px-2 py-0.5 font-mono text-sm text-critical">
                      <ShieldAlert className="size-3.5" /> TAMPER DETECTED
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded bg-success/20 px-2 py-0.5 font-mono text-sm text-success">
                      <ShieldCheck className="size-3.5" /> CHAIN VERIFIED
                    </span>
                  )}
                </div>
                <SheetDescription>{sel.type}</SheetDescription>
              </SheetHeader>

              <div className="space-y-5 px-1 py-4">
                {/* Core incident attributes */}
                <dl className="grid grid-cols-2 gap-3 rounded-lg border bg-panel/50 p-3 text-sm">
                  {[
                    ["Timestamp", sel.time],
                    ["Category", sel.kind],
                    ["Source", sel.source],
                    ["Risk Score", sel.risk],
                    ["Status", sel.status],
                  ].map(([k, v]) => (
                    <div key={k as string}>
                      <dt className="text-sm text-muted-foreground">{k}</dt>
                      <dd className="font-medium">{v}</dd>
                    </div>
                  ))}
                  <div>
                    <dt className="text-sm text-muted-foreground">Severity</dt>
                    <dd>
                      <SeverityBadge severity={sel.severity} />
                    </dd>
                  </div>
                </dl>

                {/* Incident description */}
                <div className="space-y-1">
                  <label className="text-sm font-medium text-muted-foreground">
                    Incident Description
                  </label>
                  <p
                    className={cn(
                      "rounded-md border p-3 text-sm leading-relaxed",
                      sel.tampered
                        ? "border-critical/40 bg-critical/10 text-critical"
                        : "border-border bg-panel text-foreground"
                    )}
                  >
                    {sel.description}
                  </p>
                </div>

                {/* Forensic Cryptographic Seal & Ledger Card */}
                <div className="rounded-lg border border-cyan/20 bg-terminal/70 p-3.5 space-y-3 font-mono text-sm">
                  <div className="flex items-center justify-between border-b border-border/40 pb-2">
                    <div className="flex items-center gap-1.5 font-semibold text-cyan">
                      <Lock className="size-3.5" /> Forensic Cryptographic Seal
                    </div>
                    <span className="rounded bg-cyan/10 px-1.5 py-0.5 text-sm text-cyan">
                      SHA-256 + Ed25519
                    </span>
                  </div>

                  {/* SHA-256 Digest */}
                  <div>
                    <div className="flex items-center justify-between text-sm text-muted-foreground">
                      <span>Content Digest (SHA-256)</span>
                      <button
                        onClick={() => handleCopyHash(sel.hash)}
                        className="flex items-center gap-1 text-cyan hover:underline"
                      >
                        {copiedHash ? (
                          <Check className="size-3 text-success" />
                        ) : (
                          <Copy className="size-3" />
                        )}
                        <span>{copiedHash ? "Copied" : "Copy"}</span>
                      </button>
                    </div>
                    <div className="mt-1 break-all rounded bg-background/80 p-2 text-sm text-cyan border border-border/40">
                      {sel.hash}
                    </div>
                  </div>

                  {/* Previous Block Hash */}
                  <div>
                    <span className="text-sm text-muted-foreground flex items-center gap-1">
                      <History className="size-3" /> Previous Block Hash (Ledger Link)
                    </span>
                    <div className="mt-1 truncate rounded bg-background/80 p-1.5 text-sm text-muted-foreground border border-border/40">
                      {sel.prevHash}
                    </div>
                  </div>

                  {/* Edge Signature */}
                  <div>
                    <span className="text-sm text-muted-foreground">Edge Signature Seal</span>
                    <div className="mt-1 truncate rounded bg-background/80 p-1.5 text-sm text-muted-foreground border border-border/40">
                      {sel.signature}
                    </div>
                  </div>

                  {/* Evidence Link */}
                  {sel.evidenceRef && (
                    <div className="flex items-center justify-between pt-1 text-sm">
                      <span className="text-muted-foreground">Forensic Evidence File:</span>
                      <Link
                        to="/evidence"
                        className="flex items-center gap-1 text-cyan hover:underline font-mono"
                      >
                        {sel.evidenceRef} <ExternalLink className="size-3" />
                      </Link>
                    </div>
                  )}
                </div>

                {/* Tamper Simulation & Verification Controls */}
                <div className="space-y-2">
                  <div className="flex gap-2">
                    <Button
                      className="flex-1"
                      onClick={handleVerifyIntegrity}
                      disabled={verifying}
                    >
                      {verifying ? (
                        <Loader2 className="mr-1.5 size-4 animate-spin" />
                      ) : (
                        <ShieldCheck className="mr-1.5 size-4" />
                      )}
                      Verify SHA-256 Integrity
                    </Button>

                    <Button
                      variant={sel.tampered ? "outline" : "destructive"}
                      className="flex-1 text-sm"
                      onClick={toggleTamperSimulation}
                    >
                      {sel.tampered ? (
                        <>
                          <RotateCcw className="mr-1.5 size-3.5" /> Restore Original
                        </>
                      ) : (
                        <>
                          <AlertTriangle className="mr-1.5 size-3.5" /> Simulate Tamper
                        </>
                      )}
                    </Button>
                  </div>

                  {sel.tampered && (
                    <div className="rounded-md border border-critical/40 bg-critical/10 p-2.5 text-sm text-critical">
                      <p className="font-semibold flex items-center gap-1">
                        <AlertTriangle className="size-3.5" /> Tamper Detection Active
                      </p>
                      <p className="mt-1 text-sm text-critical/90">
                        The incident payload was modified, but the registered SHA-256 digest remains
                        fixed. Click <strong>Verify SHA-256 Integrity</strong> to observe how the
                        cryptographic checksum catches unauthorized changes immediately.
                      </p>
                    </div>
                  )}
                </div>

                {/* Incident Status Workflow */}
                <div className="border-t pt-3">
                  <label className="text-sm font-medium text-muted-foreground block mb-2">
                    Operator Workflow Action
                  </label>
                  <div className="flex gap-2">
                    <Button
                      className="flex-1"
                      variant="secondary"
                      data-sim="incident-investigate"
                      onClick={() => update("Investigating")}
                      disabled={sel.status === "Investigating"}
                    >
                      Investigate
                    </Button>
                    <Button
                      className="flex-1"
                      data-sim="incident-resolve"
                      onClick={() => update("Resolved")}
                      disabled={sel.status === "Resolved"}
                    >
                      Resolve
                    </Button>
                  </div>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}
