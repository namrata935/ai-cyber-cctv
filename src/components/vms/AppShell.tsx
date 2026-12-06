import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { Menu, Bell, Search, ShieldCheck, X, LogOut, Loader2, Swords } from "lucide-react";
import { cn } from "@/lib/utils";
import { checkBackendStatus } from "@/lib/cyber-api";
import { checkModelServer } from "@/lib/threat-model";
import { navFlat, navSections } from "./nav";
import { CommandPalette } from "./CommandPalette";
import { SimulationBar } from "./SimulationBar";
import { CoachMark } from "./CoachMark";
import { SimStage } from "./SimStage";
import { simAction, startSimulation, useSim } from "@/lib/simulation";
import { useAuth } from "@/lib/auth";

const PUBLIC_PATHS = new Set(["/", "/login"]);

function initials(name: string) {
  return name.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]?.toUpperCase()).join("") || "?";
}

type Health = { cyber: boolean | null; ai: boolean | null };

function useServiceHealth(): Health {
  const [h, setH] = useState<Health>({ cyber: null, ai: null });
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const [c, a] = await Promise.allSettled([checkBackendStatus(), checkModelServer()]);
      if (!alive) return;
      setH({
        cyber: c.status === "fulfilled" ? c.value.online : false,
        ai: a.status === "fulfilled" ? a.value.status === "online" : false,
      });
    };
    void tick();
    const id = setInterval(tick, 20000);
    return () => { alive = false; clearInterval(id); };
  }, []);
  return h;
}

function useClock() {
  const [now, setNow] = useState<Date | null>(null);
  useEffect(() => {
    setNow(new Date());
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

const RAIL_SHOW = "transition-opacity duration-200 opacity-0 group-hover/rail:opacity-100 group-has-[:focus-visible]/rail:opacity-100 group-data-[open=true]/rail:opacity-100";

function Brand({ rail }: { rail?: boolean }) {
  return (
    <Link to="/overview" className="flex items-center gap-3.5 px-1">
      <span className="flex size-11 items-center justify-center rounded-2xl bg-primary text-primary-foreground shadow-[0_8px_26px_-8px_var(--primary)]"><ShieldCheck className="size-6" /></span>
      <span className={cn("whitespace-nowrap text-[1.25rem] font-semibold tracking-tight", rail && RAIL_SHOW)}>Secure VMS</span>
    </Link>
  );
}

function NavList({ path, onNavigate, rail }: { path: string; onNavigate?: () => void; rail?: boolean }) {
  return (
    <nav className="min-h-0 flex-1 space-y-3 overflow-y-auto px-1 py-1" aria-label="Primary">
      {navSections.map((sec) => (
        <div key={sec.label}>
          <p className={cn("mb-1 whitespace-nowrap px-3 text-[0.85rem] font-medium text-muted-foreground", rail && RAIL_SHOW)}>{sec.label}</p>
          <div className="space-y-0.5">
            {sec.items.map((n) => {
              const active = path === n.to;
              return (
                <Link
                  key={n.to} to={n.to} onClick={onNavigate} aria-current={active ? "page" : undefined} data-sim={`nav:${n.to}`} data-sim-place="right"
                  className={cn(
                    "group flex items-center gap-3 rounded-2xl p-1 pr-3 text-[1rem] transition-colors",
                    active ? "bg-white/[0.07] font-medium text-foreground" : "text-sidebar-foreground hover:bg-white/[0.04] hover:text-foreground",
                  )}
                >
                  <span className={cn(
                    "flex size-9 shrink-0 items-center justify-center rounded-xl transition-all",
                    active ? "bg-primary text-primary-foreground shadow-[0_6px_22px_-6px_var(--primary)]" : "bg-white/[0.05] text-muted-foreground group-hover:bg-primary/20 group-hover:text-primary",
                  )}><n.icon className="size-[1.1rem]" /></span>
                  <span className={cn("truncate whitespace-nowrap", rail && RAIL_SHOW)}>{n.label}</span>
                </Link>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );
}

function ServiceCard({ h }: { h: Health }) {
  const pill = (label: string, up: boolean | null) => (
    <span className={cn("flex items-center gap-2 whitespace-nowrap text-[0.88rem] font-medium", up === null ? "text-muted-foreground" : up ? "text-success" : "text-critical")}>
      <span className={cn("size-2 rounded-full", up === null ? "bg-muted-foreground" : up ? "pulse-ring bg-success text-success" : "bg-critical")} />{label}
    </span>
  );
  return (
    <div className="mb-2 flex items-center justify-between gap-3 rounded-2xl border bg-white/[0.03] px-3 py-3" title="Service status">
      {pill("Cyber API", h.cyber)}{pill("AI engine", h.ai)}
    </div>
  );
}

function SimLauncher({ rail }: { rail?: boolean }) {
  const sim = useSim();
  const busy = sim.status === "running" || sim.status === "paused";
  return (
    <button
      type="button"
      disabled={busy}
      onClick={startSimulation}
      title="Run a guided threat simulation"
      className={cn(
        "group/sim mb-2 flex w-full items-center gap-3 rounded-2xl border border-primary/30 bg-primary/10 p-1 pr-4 text-left transition-colors hover:bg-primary/20 disabled:opacity-50",
      )}
    >
      <span className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-[0_8px_24px_-6px_var(--primary)]"><Swords className="size-[1.15rem]" /></span>
      <span className={cn("min-w-0 flex-1 whitespace-nowrap leading-tight", rail && RAIL_SHOW)}>
        <span className="block text-[0.95rem] font-semibold text-foreground">{busy ? "Simulation running" : "Simulate a threat"}</span>
        <span className="block text-[0.78rem] text-muted-foreground">Walk through an attack</span>
      </span>
    </button>
  );
}

function UserBlock({ health, rail }: { health: Health; rail?: boolean }) {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  return (
    <div className="pt-1">
      <SimLauncher rail={rail ?? false} />
      <div className={cn(rail && RAIL_SHOW)}><ServiceCard h={health} /></div>
      <div className="flex items-center gap-3 rounded-2xl p-1">
        <span className="flex size-11 shrink-0 items-center justify-center rounded-full bg-primary/20 text-base font-semibold text-primary">{initials(user?.fullName ?? "")}</span>
        <span className={cn("min-w-0 flex-1 whitespace-nowrap leading-tight", rail && RAIL_SHOW)}><span className="block truncate text-[1rem] font-medium">{user?.fullName}</span><span className="block text-[0.9rem] capitalize text-muted-foreground">{user?.role}</span></span>
        <button aria-label="Sign out" title="Sign out" onClick={async () => { await signOut(); void navigate({ to: "/login" }); }} className={cn("rounded-xl p-2.5 text-muted-foreground transition-colors hover:bg-white/[0.07] hover:text-foreground", rail && RAIL_SHOW)}>
          <LogOut className="size-5" />
        </button>
      </div>
    </div>
  );
}

function ProtectedShell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const navPrompt = useSim().waitingFor === "nav";
  // Any way of arriving on a page (sidebar click, palette, link) completes a "go to this page" prompt.
  useEffect(() => {
    simAction("nav", path);
    // A mouse click leaves focus on the link; drop it so the rail closes once the pointer leaves.
    const el = document.activeElement as HTMLElement | null;
    if (el && el.closest("aside")) el.blur();
  }, [path]);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const health = useServiceHealth();
  const now = useClock();
  const current = navFlat.find((n) => n.to === path);

  useEffect(() => {
    document.documentElement.classList.add("app-scale");
    return () => document.documentElement.classList.remove("app-scale");
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPaletteOpen((o) => !o); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="min-h-screen w-full">
      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
      <CoachMark />
      <SimStage />
      <SimulationBar />

      {/* Icon rail that opens only while the pointer (or keyboard focus) is on it. */}
      <aside data-open={navPrompt} className="group/rail fixed bottom-4 left-4 top-4 z-40 hidden w-[5.25rem] overflow-hidden rounded-[1.75rem] border border-white/10 bg-sidebar/95 shadow-[0_30px_80px_-30px_rgb(0_0_0/0.9)] backdrop-blur-xl transition-[width,box-shadow] duration-300 ease-out hover:w-[19rem] hover:shadow-[0_40px_100px_-20px_rgb(0_0_0/0.95)] has-[:focus-visible]:w-[19rem] data-[open=true]:w-[19rem] lg:block">
        <div className="flex h-full w-[19rem] flex-col p-4">
          <div className="pb-4 pt-1"><Brand rail /></div>
          <NavList path={path} rail />
          <UserBlock health={health} rail />
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="absolute inset-y-3 left-3 flex w-[19rem] max-w-[calc(100vw-1.5rem)] flex-col rounded-[1.75rem] border border-white/10 bg-sidebar p-4">
            <div className="flex items-center justify-between pb-5 pt-2"><Brand /><button onClick={() => setMobileOpen(false)} aria-label="Close menu" className="rounded-xl p-2 hover:bg-white/[0.07]"><X className="size-5" /></button></div>
            <NavList path={path} onNavigate={() => setMobileOpen(false)} />
            <UserBlock health={health} />
          </aside>
        </div>
      )}

      <div className="lg:pl-[7.25rem]">
        <header className="sticky top-0 z-30 flex h-[4.75rem] items-center gap-4 px-4 backdrop-blur-xl lg:pl-4 lg:pr-8">
          <button className="rounded-xl border p-2.5 hover:bg-white/[0.06] lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu"><Menu className="size-6" /></button>
          <p className="hidden shrink-0 text-[1.05rem] md:block"><span className="text-muted-foreground">{current?.section ?? "Secure VMS"}</span><span className="mx-2.5 text-muted-foreground/50">/</span><span className="font-medium">{current?.label ?? "Page"}</span></p>
          <button onClick={() => setPaletteOpen(true)} className="ml-auto flex h-12 w-full max-w-md items-center gap-3 rounded-full border bg-white/[0.04] px-5 text-left text-[1.05rem] text-muted-foreground transition-colors hover:border-primary/50 hover:bg-white/[0.07] md:ml-auto">
            <Search className="size-5" />
            <span className="flex-1 truncate">Search or jump to a page</span>
            <kbd className="rounded-md border bg-white/[0.05] px-2 py-0.5 font-mono text-[0.8rem]">⌘K</kbd>
          </button>
          <span className="hidden font-mono text-[0.95rem] tabular-nums text-muted-foreground xl:block" suppressHydrationWarning>{now ? `${now.toISOString().slice(11, 19)} UTC` : "--:--:-- UTC"}</span>
          <button className="relative flex size-12 items-center justify-center rounded-full border bg-white/[0.04] transition-colors hover:bg-white/[0.08]" aria-label="Notifications">
            <Bell className="size-5" />
            <span className="absolute right-3 top-3 size-2.5 rounded-full bg-critical ring-2 ring-background" />
          </button>
        </header>
        <main key={path} className="page-in mx-auto w-full max-w-[1600px] px-5 pb-20 pt-5 sm:px-8 lg:pl-6 lg:pr-10">{children}</main>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const { status } = useAuth();
  const navigate = useNavigate();
  const isPublic = PUBLIC_PATHS.has(path);

  useEffect(() => {
    if (!isPublic && status === "anon") void navigate({ to: "/login", search: { redirect: path } });
  }, [isPublic, status, path, navigate]);

  if (isPublic) return <>{children}</>;
  if (status !== "authed") {
    return (
      <div className="flex min-h-screen items-center justify-center text-muted-foreground">
        <Loader2 className="size-6 animate-spin text-primary" />
      </div>
    );
  }
  return <ProtectedShell>{children}</ProtectedShell>;
}
