import { useEffect, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Video, Siren, Flame, ShieldAlert, Footprints, Gauge, ArrowRight, GitMerge, Workflow, UserSearch } from "lucide-react";
import { ResponsiveContainer, Tooltip, AreaChart, Area, XAxis, YAxis, CartesianGrid, Legend } from "recharts";
import { KpiCard, PageHeader, Panel, SeverityBadge, VideoPlaceholder, RadialGauge, DemoBadge, chartColors, tooltipStyle, axisProps } from "@/components/vms/ui";
import { Count, FxGround } from "@/components/vms/fx";
import { cameras, incidents, threatDistribution, hourly } from "@/lib/mock-data";
import { fetchInsiderUsers, fetchPlaybooks, fetchRiskScores, fetchTimeline } from "@/lib/cyber-api";
import { pageHead } from "@/lib/meta";

export const Route = createFileRoute("/overview")({
  head: pageHead("Overview", "Real-time overview of cameras, incidents, cyber events and system risk."),
  component: Overview,
});

const health = [
  { name: "Video ingest", v: 98, tone: "success" as const },
  { name: "AI inference nodes", v: 91, tone: "success" as const },
  { name: "SIEM connector", v: 76, tone: "warning" as const },
  { name: "Evidence storage", v: 64, tone: "warning" as const },
];

interface Live { posture: number; topName: string; topType: string; chains: number; playbooks: number; insiders: number }

function useLiveCorrelation(): Live | null {
  const [live, setLive] = useState<Live | null>(null);
  useEffect(() => {
    let alive = true;
    Promise.all([fetchTimeline(24), fetchRiskScores(24), fetchPlaybooks(), fetchInsiderUsers(7)])
      .then(([t, r, p, i]) => {
        if (!alive) return;
        const top = [...r.user, ...r.camera, ...r.zone].sort((x, y) => y.score - x.score)[0];
        setLive({
          posture: Math.round(top?.score ?? 0), topName: top?.entity_id ?? "—", topType: top?.entity_type ?? "",
          chains: t.cross_domain_count, playbooks: p.hits.length, insiders: i.users.filter((u) => u.score > 0).length,
        });
      })
      .catch(() => alive && setLive(null));
    return () => { alive = false; };
  }, []);
  return live;
}

function postureLabel(v: number) { return v >= 75 ? "Critical exposure" : v >= 50 ? "Elevated risk" : v >= 25 ? "Guarded" : "Stable"; }

function Ring({ v, tone, name }: { v: number; tone: "success" | "warning"; name: string }) {
  const r = 34, c = 2 * Math.PI * r;
  const col = tone === "success" ? "var(--success)" : "var(--warning)";
  return (
    <div className="flex items-center gap-4 rounded-2xl border bg-white/[0.03] p-4">
      <svg viewBox="0 0 80 80" className="size-[4.5rem] shrink-0 -rotate-90" role="img" aria-label={`${name}: ${v}%`}>
        <circle cx="40" cy="40" r={r} fill="none" stroke="var(--muted)" strokeWidth="8" />
        <circle cx="40" cy="40" r={r} fill="none" stroke={col} strokeWidth="8" strokeLinecap="round" strokeDasharray={`${(v / 100) * c} ${c}`} />
      </svg>
      <div><p className="text-[2rem] font-semibold leading-none tabular-nums tracking-[-0.03em]">{v}%</p><p className="mt-1.5 text-base text-muted-foreground">{name}</p></div>
    </div>
  );
}

function Overview() {
  const open = incidents.filter((i) => i.status !== "Resolved");
  const live = useLiveCorrelation();
  const spot = cameras.find((c) => c.online) ?? cameras[0];
  const latest = incidents[0];
  const posture = live?.posture ?? 72;
  const phys = hourly.map((h) => h.physical ?? 0);
  const cyb = hourly.map((h) => h.cyber ?? 0);
  const ticker = incidents.slice(0, 10);
  const maxThreat = Math.max(...threatDistribution.map((t) => t.value));
  return (
    <>
      <PageHeader title="Command Overview" subtitle="Unified physical and cyber situational awareness" />

      <div className="mb-4 grid gap-4 xl:grid-cols-[1.85fr_1fr]">
        <section className="panel fade-up relative isolate overflow-hidden p-7 sm:p-9" style={{ ["--i" as string]: 1 }}>
          <FxGround id="grid-pulse" seed={3} params={{ calm: 0.55, calmX: 0.7, calmY: 0.5 }} className="absolute inset-0 -z-10 opacity-70" />
          <div className="grid items-center gap-8 md:grid-cols-[220px_1fr]">
            <div>
              <RadialGauge value={posture} label="Threat posture" sublabel={postureLabel(posture)} />
              {!live && <div className="mt-4 flex justify-center"><DemoBadge /></div>}
            </div>
            <div>
              <p className="text-[1.05rem] font-medium text-cyan">{live ? "Live correlation engine" : "Cyber analytics offline · showing demo posture"}</p>
              <h2 className="mt-2 text-balance text-[2.1rem] font-semibold leading-[1.08] tracking-[-0.04em]">
                {live ? (live.chains || live.playbooks ? "Cross-domain activity needs your attention" : "No coordinated attacks detected") : "Start the cyber service for live correlation"}
              </h2>
              <p className="mt-3 max-w-xl text-lg leading-relaxed text-muted-foreground">
                {live
                  ? <>Highest-risk entity right now is <span className="font-mono text-foreground">{live.topName}</span> ({live.topType}). Signals from cameras, badge readers and the network are fused into one score.</>
                  : "Physical detections, badge swipes and cyber events are fused into a single risk score once the analytics service is running."}
              </p>
            </div>
          </div>
          <div className="mt-9 grid gap-4 sm:grid-cols-3">
            {[
              { icon: GitMerge, label: "Attack chains", value: live?.chains, tone: "text-primary", to: "/correlation" },
              { icon: Workflow, label: "Playbook matches", value: live?.playbooks, tone: "text-critical", to: "/correlation" },
              { icon: UserSearch, label: "Insider flags", value: live?.insiders, tone: "text-warning", to: "/correlation" },
            ].map((t) => (
              <Link key={t.label} to={t.to} className="lift group rounded-2xl border bg-[#0b0e19]/80 p-5 backdrop-blur">
                <div className="flex items-center justify-between"><t.icon className={`size-6 ${t.tone}`} /><ArrowRight className="size-5 text-muted-foreground transition-transform group-hover:translate-x-1 group-hover:text-foreground" /></div>
                <p className={`mt-3 text-[2.6rem] font-semibold leading-none tabular-nums tracking-[-0.04em] ${t.tone}`}>{t.value === undefined ? "—" : <Count to={t.value} />}</p>
                <p className="mt-2 text-base text-muted-foreground">{t.label}</p>
              </Link>
            ))}
          </div>
        </section>

        <section className="panel fade-up flex flex-col overflow-hidden p-5" style={{ ["--i" as string]: 2 }}>
          <div className="mb-4 flex items-center justify-between px-1.5 pt-1">
            <h2 className="text-[1.45rem] font-semibold tracking-[-0.03em]">Live spotlight</h2>
            <span className="flex items-center gap-2 rounded-full border border-critical/40 bg-critical/10 px-3 py-1 font-mono text-[0.85rem] font-medium text-critical"><span className="blink size-2 rounded-full bg-critical" />LIVE</span>
          </div>
          <div className="relative flex-1">
            <VideoPlaceholder label={spot?.id ?? "CAM"} name={spot?.name ?? ""} offline={!spot?.online} className="h-full min-h-[240px]" />
          </div>
          <div className="mt-5 flex items-center justify-between gap-3 px-1.5">
            <div className="min-w-0"><p className="truncate text-xl font-medium">{spot?.name}</p><p className="truncate text-base text-muted-foreground">{spot?.location}</p></div>
            {latest && <SeverityBadge severity={latest.severity} />}
          </div>
          {latest && <p className="mt-3 truncate rounded-xl border bg-white/[0.03] px-4 py-3 text-base text-muted-foreground"><span className="font-mono text-cyan">{latest.id}</span> · {latest.type}</p>}
        </section>
      </div>

      <div className="mb-4 overflow-hidden rounded-2xl border bg-white/[0.03] py-3.5" aria-label="Latest incidents">
        <div className="marquee flex w-max gap-10 whitespace-nowrap">
          {[...ticker, ...ticker].map((i, k) => (
            <span key={k} className="flex items-center gap-3 text-[1.05rem]">
              <span className={`size-2.5 rounded-full ${i.severity === "Critical" || i.severity === "High" ? "bg-critical" : i.severity === "Medium" ? "bg-warning" : "bg-success"}`} />
              <span className="font-mono text-base text-muted-foreground">{i.id}</span>{i.type}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-6">
        <KpiCard label="Total cameras" value={cameras.length * 16} icon={Video} hint={`${cameras.filter((c) => c.online).length * 16} online`} spark={[8, 9, 9, 10, 10, 11, 11, 12]} />
        <KpiCard label="Active incidents" value={open.length} icon={Siren} tone="warning" hint="needs triage" spark={phys} />
        <KpiCard label="Critical threats" value={incidents.filter((i) => i.severity === "Critical").length} icon={Flame} tone="critical" hint="this shift" spark={[1, 2, 1, 3, 2, 4, 5]} />
        <KpiCard label="Cyber events" value={1749} icon={ShieldAlert} tone="cyan" hint="last 24 hours" spark={cyb} />
        <KpiCard label="Physical events" value={312} icon={Footprints} hint="last 24 hours" spark={phys} />
        <KpiCard label="Risk score" value={72} icon={Gauge} tone="warning" hint="High" spark={[40, 48, 55, 52, 61, 66, 72]} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel title="Physical vs cyber activity" className="xl:col-span-2" action={<span className="text-base text-muted-foreground">Last 24 hours</span>}>
          <div className="h-80">
            <ResponsiveContainer>
              <AreaChart data={hourly}>
                <defs>
                  <linearGradient id="gPhys" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="var(--chart-1)" stopOpacity={0.35} /><stop offset="100%" stopColor="var(--chart-1)" stopOpacity={0} /></linearGradient>
                  <linearGradient id="gCyb" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="var(--chart-2)" stopOpacity={0.3} /><stop offset="100%" stopColor="var(--chart-2)" stopOpacity={0} /></linearGradient>
                </defs>
                <CartesianGrid stroke="var(--border)" strokeDasharray="3 6" vertical={false} />
                <XAxis dataKey="t" {...axisProps} /><YAxis {...axisProps} />
                <Tooltip contentStyle={tooltipStyle} /><Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="physical" isAnimationActive={false} stroke="var(--chart-1)" strokeWidth={3} fill="url(#gPhys)" />
                <Area type="monotone" dataKey="cyber" isAnimationActive={false} stroke="var(--chart-2)" strokeWidth={3} fill="url(#gCyb)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>
        <Panel title="Threat distribution">
          <ul className="space-y-5">
            {threatDistribution.map((t, i) => (
              <li key={t.name}>
                <div className="mb-2 flex items-baseline justify-between text-[1.05rem]"><span>{t.name}</span><span className="font-mono text-base text-muted-foreground">{t.value}</span></div>
                <div className="h-3 rounded-full bg-white/[0.06]"><div className="h-full rounded-full" style={{ width: `${(t.value / maxThreat) * 100}%`, background: chartColors[i] }} /></div>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel title="Recent incidents" className="xl:col-span-2" action={<Link to="/incidents" className="text-base font-medium text-primary hover:underline">View all</Link>}>
          <ul className="space-y-2.5">
            {incidents.slice(0, 6).map((i) => (
              <li key={i.id} className="flex items-center gap-4 rounded-2xl border bg-white/[0.02] px-5 py-4 transition-colors hover:bg-white/[0.05]">
                <span className={`h-10 w-1 shrink-0 rounded-full ${i.severity === "Critical" || i.severity === "High" ? "bg-critical" : i.severity === "Medium" ? "bg-warning" : "bg-success"}`} />
                <span className="w-24 shrink-0 font-mono text-base text-muted-foreground">{i.id}</span>
                <span className="min-w-0 flex-1"><span className="block truncate text-[1.1rem] font-medium">{i.type}</span><span className="block truncate text-base text-muted-foreground">{i.source}</span></span>
                <SeverityBadge severity={i.severity} />
              </li>
            ))}
          </ul>
        </Panel>
        <Panel title="System health">
          <div className="grid gap-3">
            {health.map((h) => <Ring key={h.name} v={h.v} tone={h.tone} name={h.name} />)}
          </div>
        </Panel>
      </div>

      <Panel title="Camera previews" className="mt-4" action={<Link to="/cameras" className="text-base font-medium text-primary hover:underline">Manage cameras</Link>}>
        <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4">
          {cameras.slice(0, 4).map((c) => (
            <div key={c.id}>
              <VideoPlaceholder label={c.id} name={c.name} offline={!c.online} />
              <p className="mt-3 text-[1.05rem]"><span className="font-medium">{c.name}</span> <span className="text-muted-foreground">· {c.location}</span></p>
            </div>
          ))}
        </div>
      </Panel>
    </>
  );
}
