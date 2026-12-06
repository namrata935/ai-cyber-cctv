import { useCallback, useEffect, useState } from "react";
import { useSim } from "@/lib/simulation";
import { Cctv, DoorOpen, Eye, KeyRound, Play, RefreshCw, ShieldAlert, UserX, WifiOff } from "lucide-react";
import { Panel } from "@/components/vms/ui";
import { cn } from "@/lib/utils";
import {
  type AlertSeverity,
  type InsiderUser,
  type PlaybooksResponse,
  type RiskResponse,
  type RiskRow,
  type Story,
  type TimelineEntry,
  type TimelineResponse,
  fetchInsiderUsers,
  fetchPlaybooks,
  fetchRiskScores,
  fetchTimeline,
  runPlaybooks,
} from "@/lib/cyber-api";

const sevCls: Record<AlertSeverity, string> = {
  low: "border-success/30 bg-success/15 text-success",
  medium: "border-warning/30 bg-warning/15 text-warning",
  high: "border-critical/30 bg-critical/15 text-critical",
  critical: "border-critical bg-critical text-destructive-foreground",
};

function Sev({ s }: { s: AlertSeverity }) {
  return <span className={cn("inline-flex rounded border px-2 py-0.5 text-sm font-medium capitalize", sevCls[s])}>{s}</span>;
}

/** "RULE_CAMERA_TAMPERING" -> "Camera tampering"; "failed login → badge swipe" -> "Failed login → badge swipe" */
export function humanize(text: string): string {
  const t = text.replace(/\b(RULE|PB)_/gi, "").replace(/_/g, " ").toLowerCase().replace(/\bcam-\d+/g, (m) => m.toUpperCase());
  return t.charAt(0).toUpperCase() + t.slice(1);
}

const time = (iso: string) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

function entryIcon(e: TimelineEntry) {
  if (e.domain === "physical") return <Cctv className="size-4 text-primary" />;
  if (e.kind === "BADGE_SWIPE") return <DoorOpen className="size-4 text-cyan" />;
  if (e.kind === "LOGIN_FAILED") return <KeyRound className="size-4 text-warning" />;
  if (e.kind === "CAMERA_OFFLINE") return <WifiOff className="size-4 text-critical" />;
  return <ShieldAlert className="size-4 text-cyan" />;
}

const TABS = ["Timeline", "Risk scores", "Playbooks", "Insider threat"] as const;
type Tab = (typeof TABS)[number];

export function CyberPhysicalCorrelation() {
  const [tab, setTab] = useState<Tab>("Timeline");
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);
  const [risk, setRisk] = useState<RiskResponse | null>(null);
  const [playbooks, setPlaybooks] = useState<PlaybooksResponse | null>(null);
  const [insider, setInsider] = useState<InsiderUser[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [crossOnly, setCrossOnly] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [t, r, p, i] = await Promise.all([
        fetchTimeline(24, crossOnly),
        fetchRiskScores(24),
        fetchPlaybooks(),
        fetchInsiderUsers(7),
      ]);
      setTimeline(t); setRisk(r); setPlaybooks(p); setInsider(i.users); setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "request failed");
    } finally {
      setLoading(false);
    }
  }, [crossOnly]);

  const simVersion = useSim().version;
  useEffect(() => { void load(); }, [load, simVersion]);

  const evaluate = async () => {
    try {
      const res = await runPlaybooks();
      setNote(`${res.hits.length} playbook match(es), ${res.alerts_created} new alert(s) raised`);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : "evaluation failed");
    }
  };

  return (
    <Panel
      title="Live cyber-physical correlation"
      action={
        <button onClick={() => void load()} className="flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          <RefreshCw className={cn("size-3", loading && "animate-spin")} /> Refresh
        </button>
      }
    >
      {!error && timeline && risk && playbooks && (
        <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Stat label="Cross-domain stories" value={timeline.cross_domain_count} tone={timeline.cross_domain_count ? "text-primary" : undefined} hint={`${timeline.story_count} stories in ${timeline.hours}h`} />
          <Stat label="Playbook matches" value={playbooks.hits.length} tone={playbooks.hits.length ? "text-critical" : "text-success"} hint="last hour" />
          <Stat label="Highest-risk entity" value={topEntity(risk)?.entity_id ?? "—"} hint={topEntity(risk) ? `${topEntity(risk)!.entity_type} · score ${topEntity(risk)!.score}` : "no activity"} mono />
          <Stat label="Insider flags" value={(insider ?? []).filter((u) => u.score > 0).length} tone={(insider ?? []).some((u) => u.score >= 25) ? "text-warning" : undefined} hint="users outside policy" />
        </div>
      )}
      <div className="mb-4 flex flex-wrap gap-1 border-b">
        {TABS.map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={cn("-mb-px border-b-2 px-3 py-2 text-base", tab === t ? "border-primary text-primary" : "border-transparent text-muted-foreground hover:text-foreground")}>
            {t}
            {t === "Playbooks" && playbooks && playbooks.hits.length > 0 && (
              <span className="ml-1.5 rounded-full bg-critical px-1.5 text-sm text-destructive-foreground">{playbooks.hits.length}</span>
            )}
          </button>
        ))}
      </div>

      {error ? (
        <div className="rounded-md border border-warning/40 bg-warning/10 p-4 text-base">
          <p className="font-medium">Cyber analytics service unreachable</p>
          <p className="mt-1 text-muted-foreground">
            Start it with <code className="font-mono">docker compose up</code> (port 8001). This panel shows live data only and has no demo fallback. ({error})
          </p>
        </div>
      ) : (
        <>
          {tab === "Timeline" && timeline && <TimelineView data={timeline} crossOnly={crossOnly} setCrossOnly={setCrossOnly} />}
          {tab === "Risk scores" && risk && <RiskView data={risk} />}
          {tab === "Playbooks" && playbooks && <PlaybookView data={playbooks} onRun={evaluate} note={note} />}
          {tab === "Insider threat" && insider && <InsiderView users={insider} />}
        </>
      )}
    </Panel>
  );
}

function StoryCard({ s }: { s: Story }) {
  const accent = s.severity === "critical" || s.severity === "high" ? "border-l-critical" : s.severity === "medium" ? "border-l-warning" : "border-l-success";
  return (
    <div className={cn("rounded-lg border border-l-4 p-4", accent, s.cross_domain && "bg-primary/5")}>
      <div className="mb-1 flex flex-wrap items-center gap-2">
        {s.cross_domain && <span className="rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-sm font-medium text-primary">Cyber + physical</span>}
        <Sev s={s.severity} />
        <span className="ml-auto font-mono text-sm text-muted-foreground">{time(s.start)} – {time(s.end)}</span>
      </div>
      <p className="text-base font-semibold">{humanize(s.headline)}</p>
      <p className="mb-3 mt-0.5 flex flex-wrap gap-x-3 text-sm text-muted-foreground">
        {[...s.zones, ...s.cameras, ...s.users].map((x) => <span key={x} className="font-mono">{x}</span>)}
      </p>
      <ol className="relative ml-2 space-y-3 border-l pl-6">
        {s.entries.map((e) => (
          <li key={e.id} className="relative flex items-start gap-3 text-base">
            <span className="absolute -left-[37px] top-0 rounded-full border bg-card p-1.5">{entryIcon(e)}</span>
            <div className="min-w-0 flex-1">
              <p className="font-medium">{humanize(e.title.replace(/^Alert: /, ""))}</p>
              <p className="text-sm leading-relaxed text-muted-foreground">{e.detail}</p>
            </div>
            <span className="shrink-0 font-mono text-sm text-muted-foreground">{time(e.timestamp)}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

function TimelineView({ data, crossOnly, setCrossOnly }: { data: TimelineResponse; crossOnly: boolean; setCrossOnly: (v: boolean) => void }) {
  const [showSingles, setShowSingles] = useState(false);
  const chains = data.stories.filter((s) => s.cross_domain || s.entries.length > 1);
  const singles = data.stories.filter((s) => !(s.cross_domain || s.entries.length > 1));
  return (
    <div>
      <div className="mb-3 flex items-center justify-between text-sm text-muted-foreground">
        <span>Attack chains first · last {data.hours}h</span>
        <label className="flex cursor-pointer items-center gap-2">
          <input type="checkbox" checked={crossOnly} onChange={(e) => setCrossOnly(e.target.checked)} /> Cross-domain only
        </label>
      </div>
      {data.stories.length === 0 && <p className="py-8 text-center text-base text-muted-foreground">No correlated activity in this window.</p>}
      <div className="space-y-3">{chains.map((s) => <StoryCard key={s.id} s={s} />)}</div>
      {singles.length > 0 && (
        <div className="mt-4">
          <button onClick={() => setShowSingles((v) => !v)} className="text-sm text-muted-foreground hover:text-foreground">
            {showSingles ? "Hide" : "Show"} {singles.length} isolated event{singles.length > 1 ? "s" : ""}
          </button>
          {showSingles && (
            <div className="mt-2 divide-y rounded-lg border">
              {singles.map((s) => (
                <div key={s.id} className="flex items-center gap-3 px-3 py-2 text-base">
                  {s.entries[0] && entryIcon(s.entries[0])}
                  <span className="min-w-0 flex-1 truncate">{humanize(s.headline)}</span>
                  <span className="hidden font-mono text-sm text-muted-foreground sm:inline">{[...s.cameras, ...s.users].join(" · ")}</span>
                  <span className="font-mono text-sm text-muted-foreground">{time(s.start)}</span>
                  <Sev s={s.severity} />
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function RiskList({ title, rows }: { title: string; rows: RiskRow[] }) {
  return (
    <div>
      <p className="mb-2 text-sm font-semibold text-muted-foreground">{title}</p>
      <div className="space-y-2">
        {rows.length === 0 && <p className="text-sm text-muted-foreground">No activity</p>}
        {rows.slice(0, 8).map((r) => (
          <div key={r.entity_id} className="rounded-md border bg-panel p-2.5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-base">{r.entity_id}</span>
              <span className="flex items-center gap-2">
                {r.correlated && <span className="text-sm text-primary" title="Cyber and physical signals within the correlation window">×1.5</span>}
                <span className="font-mono text-lg font-semibold tabular-nums">{r.score}</span>
              </span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded bg-muted">
              <div className={cn("h-full", r.level === "low" ? "bg-success" : r.level === "medium" ? "bg-warning" : "bg-critical")} style={{ width: `${r.score}%` }} />
            </div>
            <p className="mt-1.5 truncate text-sm text-muted-foreground">
              {r.cyber_signals} cyber · {r.physical_signals} physical{r.top_reasons.length ? ` · ${r.top_reasons.join(", ")}` : ""}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}

function RiskView({ data }: { data: RiskResponse }) {
  return (
    <div className="grid gap-4 md:grid-cols-3">
      <RiskList title="Users" rows={data.user} />
      <RiskList title="Cameras" rows={data.camera} />
      <RiskList title="Zones" rows={data.zone} />
    </div>
  );
}

function PlaybookView({ data, onRun, note }: { data: PlaybooksResponse; onRun: () => void; note: string | null }) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted-foreground">{data.hits.length} active match(es) in the last hour</p>
        <div className="flex items-center gap-3">
          {note && <span className="text-sm text-muted-foreground">{note}</span>}
          <button onClick={onRun} className="flex items-center gap-1 rounded-md border border-primary/40 px-2.5 py-1 text-sm text-primary hover:bg-primary/10">
            <Play className="size-3" /> Evaluate &amp; raise alerts
          </button>
        </div>
      </div>
      {data.hits.map((h) => (
        <div key={h.playbook_id + h.first_seen + (h.camera_id ?? h.user_id ?? "")} className="rounded-lg border border-critical/40 bg-critical/5 p-4">
          <div className="mb-1 flex items-center justify-between"><span className="font-semibold">{h.name}</span><Sev s={h.severity} /></div>
          <p className="text-base text-muted-foreground">{h.narrative}</p>
        </div>
      ))}
      <div className="grid gap-3 md:grid-cols-2">
        {data.playbooks.map((p) => {
          const hit = data.hits.find((h) => h.playbook_id === p.id);
          return (
            <div key={p.id} className="rounded-lg border bg-panel p-3">
              <div className="mb-1 flex items-center justify-between"><span className="text-base font-medium">{p.name}</span><Sev s={p.severity} /></div>
              <p className="mb-2 text-sm text-muted-foreground">{p.description}</p>
              <ul className="space-y-1 text-sm">
                {p.conditions.map((c, i) => (
                  <li key={c} className="flex items-center gap-2">
                    <span className={cn("size-1.5 rounded-full", hit?.conditions[i]?.met ? "bg-critical" : "bg-muted-foreground/40")} />{c}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function InsiderView({ users }: { users: InsiderUser[] }) {
  const [open, setOpen] = useState<string | null>(null);
  if (users.length === 0) return <p className="py-6 text-center text-base text-muted-foreground">No footage access recorded.</p>;
  return (
    <div className="space-y-2">
      {users.map((u) => (
        <div key={u.user_id} className="rounded-lg border bg-panel">
          <button onClick={() => setOpen(open === u.user_id ? null : u.user_id)} className="flex w-full items-center gap-3 p-3 text-left">
            <UserX className="size-4 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <p className="text-base"><span className="font-mono">{u.user_id}</span> <span className="text-sm text-muted-foreground">{u.role ?? "no profile"} · assigned: {u.authorized_zones.join(", ") || "—"}</span></p>
              <p className="truncate text-sm text-muted-foreground">{u.flags.join(" · ") || "No policy violations"}</p>
            </div>
            <span className="font-mono text-lg font-semibold tabular-nums">{u.score}</span>
            <Sev s={u.level} />
          </button>
          {open === u.user_id && (
            <div className="border-t p-3 text-sm">
              <p className="mb-2 text-muted-foreground">{u.views} views · {u.downloads} downloads · {u.distinct_cameras} cameras · {u.denied} denied</p>
              {u.flagged_accesses.length === 0 && <p className="text-muted-foreground">Nothing flagged.</p>}
              {u.flagged_accesses.map((a, i) => (
                <div key={i} className="flex items-start gap-2 py-1">
                  <Eye className="mt-0.5 size-3 text-warning" />
                  <span className="font-mono">{time(a.timestamp)}</span>
                  <span className="capitalize">{a.action}</span>
                  <span className="font-mono">{a.camera_id ?? "?"}</span>
                  <span className="text-muted-foreground">{a.reasons.join("; ")}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function topEntity(r: RiskResponse): RiskRow | undefined {
  return [...r.user, ...r.camera, ...r.zone].sort((a, b) => b.score - a.score)[0];
}

function Stat({ label, value, hint, tone, mono }: { label: string; value: React.ReactNode; hint?: string; tone?: string | undefined; mono?: boolean }) {
  return (
    <div className="rounded-lg border bg-panel px-4 py-3">
      <p className="text-sm font-medium text-muted-foreground">{label}</p>
      <p className={cn("mt-1 truncate text-2xl font-semibold tabular-nums", mono && "font-mono text-xl", tone)}>{value}</p>
      {hint && <p className="mt-0.5 text-sm text-muted-foreground">{hint}</p>}
    </div>
  );
}
