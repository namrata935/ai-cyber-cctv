import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { useRouterState } from "@tanstack/react-router";
import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/mock-data";
import { navFlat } from "./nav";
import { Count, camPhoto } from "./fx";

export function DemoBadge() {
  return (
    <span className="inline-flex items-center rounded-full border border-warning/40 bg-warning/10 px-3 py-1 text-[0.9rem] font-medium text-warning">
      Demo data
    </span>
  );
}

export function PageHeader({ title, subtitle, actions, demo = true }: { title: string; subtitle?: string; actions?: ReactNode; demo?: boolean }) {
  const path = useRouterState({ select: (r) => r.location.pathname });
  const section = navFlat.find((n) => n.to === path)?.section;
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-6 pt-2">
      <div className="min-w-0">
        {section && <p className="mb-2 text-[1.05rem] font-medium text-primary">{section}</p>}
        <div className="flex flex-wrap items-center gap-4">
          <h1 className="text-[1.9rem] font-semibold leading-[1.05] tracking-[-0.035em] text-foreground">{title}</h1>
          {demo && <DemoBadge />}
        </div>
        {subtitle && <p className="mt-3 max-w-3xl text-[1.05rem] leading-relaxed text-muted-foreground">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-3">{actions}</div>}
    </div>
  );
}

const sevStyles: Record<Severity, string> = {
  Low: "bg-success/10 text-success border-success/30",
  Medium: "bg-warning/10 text-warning border-warning/30",
  High: "bg-critical/10 text-critical border-critical/35",
  Critical: "bg-critical text-destructive-foreground border-critical",
};
const sevDot: Record<Severity, string> = { Low: "bg-success", Medium: "bg-warning", High: "bg-critical", Critical: "bg-white" };
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[0.9rem] font-medium", sevStyles[severity])}>
      <span className={cn("size-1.5 rounded-full", sevDot[severity])} />
      {severity}
    </span>
  );
}

export function StatusDot({ tone }: { tone: "success" | "warning" | "critical" | "muted" }) {
  const c = { success: "bg-success", warning: "bg-warning", critical: "bg-critical", muted: "bg-muted-foreground" }[tone];
  return <span className={cn("inline-block size-2 rounded-full", c)} />;
}

/** Tiny inline trend line. Pure SVG; a flat tint under the line, no gradient. */
export function Sparkline({ data, color = "var(--primary)", className }: { data: number[]; color?: string; className?: string }) {
  if (data.length < 2) return null;
  const w = 100, h = 28, max = Math.max(...data), min = Math.min(...data), span = max - min || 1;
  const pts = data.map((v, i) => [(i / (data.length - 1)) * w, h - 3 - ((v - min) / span) * (h - 6)] as const);
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={cn("h-7 w-full", className)} aria-hidden>
      <path d={`${line} L${w},${h} L0,${h} Z`} fill={color} fillOpacity="0.12" />
      <path d={line} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

const toneColor = { primary: "var(--primary)", cyan: "var(--cyan)", critical: "var(--critical)", warning: "var(--warning)", success: "var(--success)" } as const;
const toneText = { primary: "text-primary", cyan: "text-cyan", critical: "text-critical", warning: "text-warning", success: "text-success" } as const;

export function KpiCard({ label, value, icon: Icon, tone = "primary", hint, spark }: {
  label: string; value: ReactNode; icon: LucideIcon; tone?: "primary" | "cyan" | "critical" | "warning" | "success"; hint?: string; spark?: number[];
}) {
  const tile = { primary: "bg-primary/15 text-primary", cyan: "bg-cyan/15 text-cyan", critical: "bg-critical/15 text-critical", warning: "bg-warning/15 text-warning", success: "bg-success/15 text-success" }[tone];
  const num = typeof value === "number" ? <Count to={value} /> : value;
  return (
    <div className="panel lift group p-4">
      <div className="flex items-center gap-3.5">
        <span className={cn("flex size-9 shrink-0 items-center justify-center rounded-xl", tile)}><Icon className="size-[1.15rem]" /></span>
        <p className="text-[0.95rem] font-medium leading-snug text-muted-foreground">{label}</p>
      </div>
      <p className="mt-3 text-[1.9rem] font-semibold leading-none tracking-[-0.04em] tabular-nums">{num}</p>
      <div className="mt-2 flex items-end justify-between gap-3">
        {hint ? <p className="min-w-0 text-base leading-tight text-muted-foreground">{hint}</p> : <span />}
        {spark && <div className="w-16 shrink-0"><Sparkline data={spark} color={toneColor[tone]} /></div>}
      </div>
    </div>
  );
}

/** Semi-circular gauge, 0-100. One flat colour that follows the band. */
export function RadialGauge({ value, label, sublabel }: { value: number; label: string; sublabel?: string }) {
  const v = Math.max(0, Math.min(100, value));
  const r = 70, c = Math.PI * r;
  const color = v >= 75 ? "var(--critical)" : v >= 50 ? "var(--warning)" : v >= 25 ? "var(--primary)" : "var(--success)";
  return (
    <div className="mx-auto w-full max-w-[260px] text-center">
      <div className="relative">
        <svg viewBox="0 0 180 100" className="w-full" role="img" aria-label={`${label}: ${v} out of 100`}>
          <path d="M20,90 A70,70 0 0 1 160,90" fill="none" stroke="var(--muted)" strokeWidth="12" strokeLinecap="round" />
          <path d="M20,90 A70,70 0 0 1 160,90" fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(v / 100) * c} ${c}`} style={{ transition: "stroke-dasharray 0.8s ease" }} />
        </svg>
        <p className="absolute inset-x-0 bottom-0 text-[2.6rem] font-semibold leading-none tabular-nums tracking-[-0.04em]" style={{ color }}>{v}</p>
      </div>
      <p className="mt-3 text-lg font-medium">{label}</p>
      {sublabel && <p className="text-base text-muted-foreground">{sublabel}</p>}
    </div>
  );
}

export function Panel({ title, children, className, action }: { title?: string; children: ReactNode; className?: string; action?: ReactNode }) {
  return (
    <section className={cn("panel p-5", className)}>
      {title && (
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="text-[1.2rem] font-semibold tracking-[-0.03em]">{title}</h2>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function VideoPlaceholder({ label, offline, name, className }: { label: string; offline?: boolean; name?: string; className?: string }) {
  const src = camPhoto(name ?? label);
  return (
    <div className={cn("relative aspect-video overflow-hidden rounded-xl border bg-terminal", className)}>
      <img src={src} alt="" aria-hidden loading="lazy" className={cn("absolute inset-0 size-full object-cover", offline && "opacity-25 grayscale")} />
      {offline ? (
        <span className="absolute inset-0 flex items-center justify-center font-mono text-base font-medium tracking-wide text-white/80">NO SIGNAL</span>
      ) : (
        <>
          <span className="absolute left-3 top-3 flex items-center gap-1.5 rounded-md bg-critical px-2 py-0.5 font-mono text-[0.8rem] font-medium text-white"><span className="blink size-1.5 rounded-full bg-white" /> REC</span>
          <span className="absolute bottom-3 left-3 rounded-md bg-black/60 px-2.5 py-1 font-mono text-[0.85rem] text-white backdrop-blur">{label}</span>
        </>
      )}
    </div>
  );
}

export const chartColors = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];
export const tooltipStyle = { background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 10, color: "var(--foreground)", fontSize: 15 };
export const axisProps = { stroke: "var(--muted-foreground)", fontSize: 12, tickLine: false, axisLine: false } as const;
