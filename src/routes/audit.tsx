import { useMemo, useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { Download, Search, ShieldAlert, Check, X } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/vms/ui";
import { Count } from "@/components/vms/fx";
import { auditLogs } from "@/lib/mock-data";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { pageHead } from "@/lib/meta";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/audit")({
  head: pageHead("Audit Logs", "Searchable record of operator actions, IP addresses and outcomes with CSV export."),
  component: Audit,
});

const users: string[] = ["All", ...Array.from(new Set(auditLogs.map((l) => l.user)))];
const isExternal = (ip: string) => !(ip.startsWith("10.") || ip.startsWith("127."));
const initials = (u: string) => u.replace(/[^a-z]/gi, " ").trim().split(/\s+/).map((w) => w[0]?.toUpperCase()).join("").slice(0, 2) || "?";

type Row = (typeof auditLogs)[number];

function Audit() {
  const [q, setQ] = useState("");
  const [user, setUser] = useState("All");
  const [result, setResult] = useState("All");
  const rows = useMemo(() => auditLogs.filter((l) =>
    (user === "All" || l.user === user) && (result === "All" || l.result === result) &&
    `${l.action} ${l.ip} ${l.user}`.toLowerCase().includes(q.toLowerCase())), [q, user, result]);

  const groups = useMemo(() => {
    const m = new Map<string, Row[]>();
    for (const r of rows) {
      const key = `${r.time.slice(0, 10)} · ${r.time.slice(11, 13)}:00`;
      m.set(key, [...(m.get(key) ?? []), r]);
    }
    return [...m.entries()];
  }, [rows]);

  const failures = rows.filter((r) => r.result === "Failure").length;
  const external = rows.filter((r) => isExternal(r.ip)).length;

  const exportCsv = () => {
    const csv = ["timestamp,user,action,ip,result", ...rows.map((r) => [r.time, r.user, `"${r.action}"`, r.ip, r.result].join(","))].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = "audit-logs-demo.csv"; a.click(); URL.revokeObjectURL(a.href);
    toast.success(`Exported ${rows.length} rows`);
  };

  return (
    <>
      <PageHeader title="Audit Logs" subtitle="Every operator action, with the address it came from and how it ended"
        actions={<Button variant="secondary" onClick={exportCsv}><Download className="size-5" /> Export CSV</Button>} />

      <div className="mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { l: "Entries shown", v: rows.length, c: "text-foreground" },
          { l: "Failed actions", v: failures, c: failures ? "text-critical" : "text-success" },
          { l: "Distinct users", v: new Set(rows.map((r) => r.user)).size, c: "text-foreground" },
          { l: "From outside the network", v: external, c: external ? "text-warning" : "text-success" },
        ].map((s) => (
          <div key={s.l} className="panel p-6">
            <p className="text-[1.05rem] text-muted-foreground">{s.l}</p>
            <p className={cn("mt-3 text-[2.4rem] font-semibold leading-none tracking-[-0.045em]", s.c)}><Count to={s.v} /></p>
          </div>
        ))}
      </div>

      <div className="mb-8 flex flex-wrap gap-3">
        <div className="relative min-w-72 flex-1"><Search className="absolute left-5 top-1/2 size-5 -translate-y-1/2 text-muted-foreground" /><Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search action, IP or user" className="h-12 rounded-full pl-12 text-[1.05rem]" /></div>
        <Select value={user} onValueChange={setUser}><SelectTrigger className="h-12 w-44 rounded-full px-5 text-[1.05rem]"><SelectValue /></SelectTrigger><SelectContent>{users.map((u) => <SelectItem key={u} value={u}>{u === "All" ? "All users" : u}</SelectItem>)}</SelectContent></Select>
        <Select value={result} onValueChange={setResult}><SelectTrigger className="h-12 w-44 rounded-full px-5 text-[1.05rem]"><SelectValue /></SelectTrigger><SelectContent>{["All", "Success", "Failure"].map((u) => <SelectItem key={u} value={u}>{u === "All" ? "All results" : u}</SelectItem>)}</SelectContent></Select>
      </div>

      {groups.length === 0 && <p className="panel p-10 text-center text-xl text-muted-foreground">No entries match those filters.</p>}

      <div className="space-y-10">
        {groups.map(([label, items]) => (
          <section key={label}>
            <h2 className="mb-4 flex items-center gap-4 text-[1.1rem] font-medium text-muted-foreground"><span className="font-mono">{label}</span><span className="h-px flex-1 bg-border" /><span className="text-base">{items.length} entries</span></h2>
            <ul className="space-y-3">
              {items.map((l, i) => {
                const bad = l.result === "Failure";
                return (
                  <li key={i} className={cn("flex flex-wrap items-center gap-x-5 gap-y-3 rounded-2xl border bg-white/[0.025] px-5 py-4 transition-colors hover:bg-white/[0.05]", bad && "border-critical/30 bg-critical/[0.05]")}>
                    <span className={cn("flex size-12 shrink-0 items-center justify-center rounded-full text-base font-semibold", bad ? "bg-critical/15 text-critical" : "bg-primary/15 text-primary")}>{initials(l.user)}</span>
                    <div className="min-w-0 flex-1 basis-64">
                      <p className="text-[1.15rem] leading-snug"><span className="font-semibold">{l.user}</span> <span className="text-muted-foreground">{l.action}</span></p>
                      <p className="mt-0.5 font-mono text-[0.92rem] text-muted-foreground">{l.time.slice(11)}</p>
                    </div>
                    <span className={cn("inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 font-mono text-[0.95rem]", isExternal(l.ip) ? "border-warning/40 bg-warning/10 text-warning" : "text-cyan")}>
                      {isExternal(l.ip) && <ShieldAlert className="size-4" />}{l.ip}
                    </span>
                    <span className={cn("inline-flex w-28 items-center justify-center gap-1.5 rounded-full px-3.5 py-1.5 text-[0.95rem] font-medium", bad ? "bg-critical/15 text-critical" : "bg-success/12 text-success")}>
                      {bad ? <X className="size-4" /> : <Check className="size-4" />}{l.result}
                    </span>
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
      </div>
    </>
  );
}
