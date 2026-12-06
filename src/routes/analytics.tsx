import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from "recharts";
import { ArrowDownRight, ArrowUpRight } from "lucide-react";
import { PageHeader, Panel, tooltipStyle, axisProps } from "@/components/vms/ui";
import { Count, camPhoto } from "@/components/vms/fx";
import { trends, severityDist, cameraStats, cameras } from "@/lib/mock-data";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { pageHead } from "@/lib/meta";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/analytics")({
  head: pageHead("Analytics", "Incident trends, severity distribution and risk progression across cameras."),
  component: Analytics,
});

const sevColors = ["var(--success)", "var(--warning)", "oklch(0.7 0.19 45)", "var(--critical)"];

function riskTone(v: number) {
  return v >= 75 ? "var(--critical)" : v >= 55 ? "oklch(0.7 0.19 45)" : v >= 40 ? "var(--warning)" : "var(--success)";
}

function Stat({ label, value, suffix, delta, up }: { label: string; value: number; suffix?: string; delta: string; up: boolean }) {
  return (
    <div className="panel p-4">
      <p className="text-[0.95rem] text-muted-foreground">{label}</p>
      <p className="mt-2 text-[2rem] font-semibold leading-none tracking-[-0.045em]"><Count to={value} suffix={suffix ?? ""} /></p>
      <p className={cn("mt-3 inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[0.85rem] font-medium", up ? "bg-critical/12 text-critical" : "bg-success/12 text-success")}>
        {up ? <ArrowUpRight className="size-4" /> : <ArrowDownRight className="size-4" />}{delta}
      </p>
    </div>
  );
}

function Analytics() {
  const [range, setRange] = useState<keyof typeof trends>("weekly");
  const data = trends[range].map((d) => ({ label: d.label, incidents: d.incidents ?? 0, risk: d.risk ?? 0, physical: d.physical ?? 0, cyber: d.cyber ?? 0 }));
  const total = data.reduce((a, d) => a + d.incidents, 0);
  const avgRisk = Math.round(data.reduce((a, d) => a + d.risk, 0) / data.length);
  const peak = data.reduce((m, d) => (d.incidents > m.incidents ? d : m), data[0] ?? { label: "-", incidents: 0, risk: 0, physical: 0, cyber: 0 });
  const half = Math.floor(data.length / 2);
  const first = data.slice(0, half).reduce((a, d) => a + d.incidents, 0);
  const second = data.slice(half).reduce((a, d) => a + d.incidents, 0);
  const pct = Math.round(((second - first) / Math.max(1, first)) * 100);
  const sevTotal = severityDist.reduce((a, s) => a + s.value, 0);
  const ranked = [...cameraStats].sort((a, b) => b.events - a.events);
  const maxEv = Math.max(...ranked.map((r) => r.events));
  const camByName = (id: string) => cameras.find((c) => c.id === id);

  return (
    <>
      <PageHeader title="Analytics" subtitle="Trends across physical and cyber domains"
        actions={<Tabs value={range} onValueChange={(v) => setRange(v as keyof typeof trends)}><TabsList><TabsTrigger value="daily">Daily</TabsTrigger><TabsTrigger value="weekly">Weekly</TabsTrigger><TabsTrigger value="monthly">Monthly</TabsTrigger></TabsList></Tabs>} />

      <div className="mb-4 grid gap-4 sm:grid-cols-3">
        <Stat label="Incidents in range" value={total} delta={`${Math.abs(pct)}% ${pct >= 0 ? "higher" : "lower"} than the first half`} up={pct >= 0} />
        <Stat label="Average risk score" value={avgRisk} delta={avgRisk >= 55 ? "Above the 55 alert line" : "Below the 55 alert line"} up={avgRisk >= 55} />
        <Stat label={`Peak: ${peak.label}`} value={peak.incidents} delta={`${peak.physical} physical, ${peak.cyber} cyber`} up />
      </div>

      <Panel title="Incident volume" className="mb-4" action={<span className="text-base text-muted-foreground">Physical and cyber, stacked</span>}>
        <div className="h-64">
          <ResponsiveContainer>
            <AreaChart data={data}>
              <defs>
                <linearGradient id="aP" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="var(--chart-1)" stopOpacity={0.55} /><stop offset="100%" stopColor="var(--chart-1)" stopOpacity={0.04} /></linearGradient>
                <linearGradient id="aC" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="var(--chart-2)" stopOpacity={0.5} /><stop offset="100%" stopColor="var(--chart-2)" stopOpacity={0.04} /></linearGradient>
              </defs>
              <CartesianGrid stroke="var(--border)" strokeDasharray="3 6" vertical={false} />
              <XAxis dataKey="label" {...axisProps} /><YAxis {...axisProps} />
              <Tooltip contentStyle={tooltipStyle} /><Legend wrapperStyle={{ fontSize: 12 }} />
              <Area stackId="1" type="monotone" dataKey="physical" name="Physical" isAnimationActive={false} stroke="var(--chart-1)" strokeWidth={3} fill="url(#aP)" />
              <Area stackId="1" type="monotone" dataKey="cyber" name="Cyber" isAnimationActive={false} stroke="var(--chart-2)" strokeWidth={3} fill="url(#aC)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </Panel>

      <div className="mb-4 grid gap-4 lg:grid-cols-[1.1fr_1fr]">
        <Panel title="Risk heat strip" action={<span className="text-base text-muted-foreground">Score per period</span>}>
          <div className="flex gap-2">
            {data.map((d) => (
              <div key={d.label} className="flex min-w-0 flex-1 flex-col items-center gap-2">
                <div className="flex h-20 w-full items-end overflow-hidden rounded-xl bg-white/[0.04]">
                  <div className="w-full rounded-xl transition-all" style={{ height: `${d.risk}%`, background: riskTone(d.risk) }} />
                </div>
                <span className="font-mono text-[0.95rem] font-medium tabular-nums">{d.risk}</span>
                <span className="w-full truncate text-center text-[0.9rem] text-muted-foreground">{d.label}</span>
              </div>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-[0.9rem] text-muted-foreground">
            {[["Under 40", "var(--success)"], ["40 to 54", "var(--warning)"], ["55 to 74", "oklch(0.7 0.19 45)"], ["75 and over", "var(--critical)"]].map(([l, c]) => (
              <span key={l} className="flex items-center gap-2"><span className="size-3 rounded-full" style={{ background: c }} />{l}</span>
            ))}
          </div>
        </Panel>

        <Panel title="Severity split" action={<span className="text-base text-muted-foreground">{sevTotal} incidents</span>}>
          <div className="flex h-5 overflow-hidden rounded-full">
            {severityDist.map((s, i) => <div key={s.name} style={{ width: `${(s.value / sevTotal) * 100}%`, background: sevColors[i] }} title={`${s.name}: ${s.value}`} />)}
          </div>
          <ul className="mt-5 grid grid-cols-4 gap-3">
            {severityDist.map((s, i) => (
              <li key={s.name} className="rounded-xl border bg-white/[0.03] p-3">
                <p className="flex items-center gap-2 text-[0.9rem] text-muted-foreground"><span className="size-3 rounded-full" style={{ background: sevColors[i] }} />{s.name}</p>
                <p className="mt-1.5 text-[1.6rem] font-semibold leading-none tracking-[-0.04em] tabular-nums">{s.value}<span className="ml-1.5 text-[0.85rem] font-normal text-muted-foreground">{Math.round((s.value / sevTotal) * 100)}%</span></p>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel title="Busiest cameras" action={<span className="text-base text-muted-foreground">Events, ranked</span>}>
        <ol className="grid gap-x-8 gap-y-3 lg:grid-cols-2 2xl:grid-cols-3">
          {ranked.map((r, i) => {
            const cam = camByName(r.camera);
            return (
              <li key={r.camera} className="flex items-center gap-4">
                <span className="w-6 font-mono text-base text-muted-foreground">{String(i + 1).padStart(2, "0")}</span>
                <img src={camPhoto(cam?.name ?? r.camera)} alt="" className="h-10 w-16 shrink-0 rounded-md object-cover" loading="lazy" />
                <div className="min-w-0 flex-1">
                  <div className="mb-1.5 flex items-baseline justify-between gap-3"><span className="truncate text-[0.95rem] font-medium">{cam?.name ?? r.camera} <span className="font-mono text-[0.9rem] text-muted-foreground">{r.camera}</span></span><span className="font-mono text-[0.95rem] tabular-nums">{r.events}</span></div>
                  <div className="h-2.5 rounded-full bg-white/[0.06]"><div className="h-full rounded-full bg-cyan" style={{ width: `${(r.events / maxEv) * 100}%` }} /></div>
                </div>
              </li>
            );
          })}
        </ol>
      </Panel>
    </>
  );
}
