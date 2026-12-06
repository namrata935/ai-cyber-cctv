import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowRight, ArrowUpRight, Cctv, DoorOpen, Fingerprint, Network, ScanFace, ShieldAlert, ShieldCheck, UserSearch, Vault, Workflow,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { pageHead } from "@/lib/meta";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/")({
  head: pageHead("Secure VMS: video management with cyber correlation", "One command center for cameras, access control and cyber security. Detect, correlate and respond to threats across the physical and digital worlds."),
  component: Landing,
});

/* ───────────────────────── helpers ───────────────────────── */

const FX_PALETTE = { bg: "#080a12", surface: "#101426", ink: "#f4f6fb", muted: "#9aa8d0", accent: "#4f86ff", accentInk: "#ffffff" };

type FxHandle = { destroy?: () => void };
type FxApi = { mount: (el: HTMLElement, id: string, o: object) => Promise<FxHandle> };

let fxPromise: Promise<FxApi> | null = null;
/** The effect kit lives in /public/fx as plain files; a module script loads it outside the bundler. */
function loadFx(): Promise<FxApi> {
  fxPromise ??= new Promise<FxApi>((resolve, reject) => {
    const w = window as unknown as { __fx?: FxApi };
    if (w.__fx) return resolve(w.__fx);
    window.addEventListener("fx-ready", () => (w.__fx ? resolve(w.__fx) : reject(new Error("fx"))), { once: true });
    const sc = document.createElement("script");
    sc.type = "module";
    sc.textContent = "import fx from '/fx/fx.js'; window.__fx = fx; window.dispatchEvent(new Event('fx-ready'));";
    sc.onerror = () => reject(new Error("fx"));
    document.head.appendChild(sc);
  });
  return fxPromise;
}

/** Mounts one of the shader grounds from /fx. Silently does nothing if WebGL is refused. */
function FxGround({ id, seed = 7, params, className }: { id: string; seed?: number; params?: Record<string, number>; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const paramKey = JSON.stringify(params ?? {});
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let ctl: FxHandle | null = null;
    let dead = false;
    loadFx()
      .then(async (fx) => {
        if (dead) return;
        ctl = await fx.mount(el, id, { palette: FX_PALETTE, seed, params: JSON.parse(paramKey) });
        if (dead) ctl?.destroy?.();
      })
      .catch(() => { /* decorative */ });
    return () => { dead = true; ctl?.destroy?.(); };
  }, [id, seed, paramKey]);
  return <div ref={ref} aria-hidden className={cn("isolate", className)} />;
}

function useInView<T extends HTMLElement>(threshold = 0.3) {
  const ref = useRef<T>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([e]) => { if (e?.isIntersecting) { setSeen(true); io.disconnect(); } }, { threshold });
    io.observe(el);
    return () => io.disconnect();
  }, [threshold]);
  return [ref, seen] as const;
}

function Count({ to, suffix = "" }: { to: number; suffix?: string }) {
  const [ref, seen] = useInView<HTMLSpanElement>(0.6);
  const [v, setV] = useState(0);
  useEffect(() => {
    if (!seen) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { setV(to); return; }
    const t0 = performance.now();
    let raf = 0;
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / 1400);
      setV(Math.round(to * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [seen, to]);
  return <span ref={ref} className="tabular-nums">{v}{suffix}</span>;
}

/** Words light up one by one as the block scrolls through the middle of the screen. */
function WordHighlight({ text, className }: { text: string; className?: string }) {
  const ref = useRef<HTMLParagraphElement>(null);
  const [p, setP] = useState(0);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { setP(1); return; }
    const on = () => {
      const el = ref.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      const vh = window.innerHeight;
      setP(Math.min(1, Math.max(0, (vh * 0.85 - r.top) / (vh * 0.6 + r.height * 0.4))));
    };
    on();
    window.addEventListener("scroll", on, { passive: true });
    window.addEventListener("resize", on);
    return () => { window.removeEventListener("scroll", on); window.removeEventListener("resize", on); };
  }, []);
  const words = text.split(" ");
  return (
    <p ref={ref} className={className}>
      {words.map((w, i) => (
        <span key={i} className="transition-colors duration-300" style={{ color: p * words.length > i ? "var(--foreground)" : "color-mix(in oklab, var(--foreground) 22%, transparent)" }}>{w}{" "}</span>
      ))}
    </p>
  );
}

function Reveal({ children, className, delay = 0 }: { children: ReactNode; className?: string; delay?: number }) {
  const [ref, seen] = useInView<HTMLDivElement>(0.12);
  return (
    <div ref={ref} style={{ transitionDelay: `${delay}ms` }} className={cn("transition-[opacity,transform] duration-700 ease-out motion-reduce:transition-none", seen ? "translate-y-0 opacity-100" : "translate-y-8 opacity-0 motion-reduce:translate-y-0 motion-reduce:opacity-100", className)}>
      {children}
    </div>
  );
}

const btnPrimary = "group inline-flex h-14 items-center justify-center gap-2.5 rounded-full bg-primary px-8 text-lg font-medium text-primary-foreground shadow-[0_10px_40px_-10px_var(--primary)] transition-all hover:-translate-y-0.5 hover:bg-[color-mix(in_oklab,var(--primary)_88%,white)] active:translate-y-0";
const btnGhost = "inline-flex h-14 items-center justify-center gap-2.5 rounded-full border border-white/20 bg-white/[0.04] px-8 text-lg font-medium backdrop-blur transition-all hover:-translate-y-0.5 hover:bg-white/10 active:translate-y-0";

function Logo({ className }: { className?: string }) {
  return (
    <Link to="/" className={cn("flex items-center gap-3", className)}>
      <span className="flex size-10 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-[0_6px_24px_-6px_var(--primary)]"><ShieldCheck className="size-6" /></span>
      <span className="text-xl font-semibold tracking-tight">Secure VMS</span>
    </Link>
  );
}

/* ───────────────────────── nav ───────────────────────── */

function Nav() {
  const { status } = useAuth();
  const authed = status === "authed";
  return (
    <header className="fixed inset-x-0 top-0 z-50 px-4 pt-4">
      <div className="mx-auto flex h-16 max-w-[1280px] items-center justify-between rounded-full border border-white/10 bg-[#080a12]/60 pl-5 pr-2.5 backdrop-blur-xl">
        <Logo />
        <nav className="hidden items-center gap-9 text-lg md:flex" aria-label="Page">
          {[["Product", "#product"], ["Platform", "#platform"], ["Attack story", "#story"]].map(([l, h]) => (
            <a key={h} href={h} className="text-white/70 transition-colors hover:text-white">{l}</a>
          ))}
        </nav>
        <div className="flex items-center gap-2">
          {!authed && <Link to="/login" className="hidden px-4 text-lg text-white/70 transition-colors hover:text-white sm:block">Sign in</Link>}
          <Link to={authed ? "/overview" : "/login"} className="inline-flex h-11 items-center gap-2 rounded-full bg-white px-5 text-base font-medium text-black transition-transform hover:scale-[1.03]">
            {authed ? "Open dashboard" : "Start free"} <ArrowUpRight className="size-4" />
          </Link>
        </div>
      </div>
    </header>
  );
}

/* ───────────────────────── hero ───────────────────────── */

function AlertCard() {
  return (
    <div className="drift w-[340px] rounded-2xl border border-white/12 bg-[#0d1020]/80 p-5 shadow-[0_30px_80px_-30px_rgb(0_0_0/0.9)] backdrop-blur-xl">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-2 text-sm font-medium text-critical"><span className="blink size-2 rounded-full bg-critical" /> Critical · 4 signals matched</span>
        <span className="font-mono text-sm text-white/50">21:14</span>
      </div>
      <p className="mt-3 text-xl font-medium leading-snug">Server room intrusion after a badge swipe</p>
      <div className="mt-4 flex flex-wrap gap-1.5">
        {["Login", "Badge", "CAM-07", "Motion"].map((t, i) => (
          <span key={t} className={cn("rounded-full border px-3 py-1 text-sm", i === 3 ? "border-critical/50 bg-critical/15 text-critical" : "border-white/15 text-white/75")}>{t}</span>
        ))}
      </div>
    </div>
  );
}

function Hero() {
  const { status } = useAuth();
  const authed = status === "authed";
  return (
    <section className="relative isolate flex min-h-[100svh] items-center overflow-hidden bg-[#080a12]">
      <FxGround id="dot-terrain" seed={11} params={{ calm: 0.8, calmX: 0.22, calmY: 0.5 }} className="absolute inset-0 -z-10" />
      <div className="mx-auto grid w-full max-w-[1280px] items-center gap-12 px-6 pb-20 pt-36 lg:grid-cols-[1.6fr_1fr] lg:px-10">
        <div className="hero-in">
          <p className="mb-7 inline-flex items-center gap-2.5 rounded-full border border-white/15 bg-white/[0.04] px-4 py-2 text-base text-white/80 backdrop-blur">
            <span className="size-2 rounded-full bg-success" /> Cameras, badges and network in one timeline
          </p>
          <h1 className="text-balance text-[clamp(3rem,6vw,5.9rem)] font-semibold leading-[0.95] tracking-[-0.045em] text-white">
            See the attack,<br />not three alarms.
          </h1>
          <p className="mt-8 max-w-xl text-xl leading-relaxed text-white/75 sm:text-2xl sm:leading-relaxed">
            Secure VMS is video management that understands cyber attacks. It joins camera detections, door swipes and network alerts into one case your team can act on.
          </p>
          <div className="mt-10 flex flex-wrap gap-3">
            <Link to={authed ? "/overview" : "/login"} className={btnPrimary}>{authed ? "Open dashboard" : "Start free"} <ArrowRight className="size-5 transition-transform group-hover:translate-x-1" /></Link>
            <a href="#product" className={btnGhost}>See the product</a>
          </div>
        </div>
        <div className="hidden justify-self-end lg:block"><AlertCard /></div>
      </div>
    </section>
  );
}

/* ───────────────────────── marquee ───────────────────────── */

function Marquee() {
  const items = ["Camera wall", "Badge readers", "Network logs", "Attack playbooks", "Insider threats", "Risk scores", "Sealed evidence", "Audit trail"];
  const row = [...items, ...items];
  return (
    <section aria-label="Capabilities" className="overflow-hidden border-y border-white/10 bg-[#0a0d18] py-7">
      <div className="marquee flex w-max gap-12 whitespace-nowrap">
        {row.map((t, i) => (
          <span key={i} className="flex items-center gap-12 text-3xl font-medium tracking-tight text-white/85 sm:text-4xl">{t}<span className="size-2 rounded-full bg-primary" /></span>
        ))}
      </div>
    </section>
  );
}

/* ───────────────────────── statement ───────────────────────── */

function Statement() {
  return (
    <section className="mx-auto flex min-h-[90svh] max-w-[1280px] items-center px-6 py-28 lg:px-10">
      <WordHighlight
        className="text-balance text-[clamp(2.2rem,5vw,4.6rem)] font-semibold leading-[1.06] tracking-[-0.04em]"
        text="A failed login is noise. A badge swipe is noise. A camera that blinks off is noise. Together, in the right order, on the same door, they are an intrusion."
      />
    </section>
  );
}

/* ───────────────────────── product window ───────────────────────── */

function Spark({ d, color }: { d: string; color: string }) {
  return <svg viewBox="0 0 100 30" className="h-8 w-full" preserveAspectRatio="none" aria-hidden><path d={d} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" vectorEffect="non-scaling-stroke" /></svg>;
}

function ProductWindow() {
  const kpis = [
    { l: "Cameras online", v: "96/128", c: "var(--success)", d: "M0,22 L15,20 L30,21 L45,14 L60,16 L75,9 L100,6" },
    { l: "Open incidents", v: "16", c: "var(--warning)", d: "M0,10 L18,14 L36,8 L54,18 L72,12 L100,20" },
    { l: "Critical threats", v: "5", c: "var(--critical)", d: "M0,24 L20,22 L40,18 L60,19 L80,8 L100,4" },
    { l: "Risk score", v: "72", c: "var(--primary)", d: "M0,22 L25,18 L50,20 L75,10 L100,6" },
  ];
  const nav: [string, boolean][] = [["Overview", true], ["Live Incidents", false], ["Cameras", false], ["AI Analysis", false], ["Threat Correlation", false], ["Evidence Vault", false]];
  return (
    <div className="overflow-hidden rounded-[1.6rem] border border-white/12 bg-[#0b0e19] shadow-[0_60px_140px_-40px_color-mix(in_oklab,var(--primary)_60%,transparent)]">
      <div className="flex items-center gap-2 border-b border-white/10 bg-[#0e1220] px-5 py-3.5">
        <span className="size-3 rounded-full bg-[#ff5f57]" /><span className="size-3 rounded-full bg-[#febc2e]" /><span className="size-3 rounded-full bg-[#28c840]" />
        <span className="mx-auto rounded-md bg-white/[0.06] px-14 py-1 text-sm text-white/50">securevms.app / overview</span>
      </div>
      <div className="grid md:grid-cols-[220px_1fr]">
        <aside className="hidden border-r border-white/10 p-4 md:block">
          <div className="mb-5 flex items-center gap-2.5 px-2"><span className="flex size-8 items-center justify-center rounded-lg bg-primary"><ShieldCheck className="size-4" /></span><span className="font-semibold">Secure VMS</span></div>
          {nav.map(([n, a]) => (
            <div key={n} className={cn("mb-0.5 rounded-lg px-3 py-2.5 text-base", a ? "bg-white/[0.08] font-medium text-white" : "text-white/55")}>{n}</div>
          ))}
        </aside>
        <div className="p-5 sm:p-7">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {kpis.map((k) => (
              <div key={k.l} className="rounded-xl border border-white/10 bg-white/[0.03] p-4">
                <p className="text-sm text-white/55">{k.l}</p>
                <p className="mt-1 text-3xl font-semibold tabular-nums">{k.v}</p>
                <Spark d={k.d} color={k.c} />
              </div>
            ))}
          </div>
          <div className="mt-3 grid gap-3 lg:grid-cols-[1.4fr_1fr]">
            <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
              <div className="flex items-center justify-between"><p className="text-base font-medium">Physical vs cyber activity</p><p className="text-sm text-white/45">Last 24 hours</p></div>
              <svg viewBox="0 0 400 140" className="mt-3 h-40 w-full" preserveAspectRatio="none" aria-hidden>
                {[35, 70, 105].map((y) => <line key={y} x1="0" x2="400" y1={y} y2={y} stroke="white" strokeOpacity="0.07" />)}
                <path d="M0,110 C40,100 60,70 100,82 C140,95 170,40 210,52 C250,64 280,30 320,36 C350,40 380,22 400,18 L400,140 L0,140 Z" fill="var(--primary)" fillOpacity="0.16" />
                <path d="M0,110 C40,100 60,70 100,82 C140,95 170,40 210,52 C250,64 280,30 320,36 C350,40 380,22 400,18" fill="none" stroke="var(--primary)" strokeWidth="2.5" />
                <path d="M0,120 C50,112 80,100 120,104 C160,108 190,84 230,90 C270,96 300,70 340,74 C370,77 385,62 400,58" fill="none" stroke="var(--cyan)" strokeWidth="2.5" />
              </svg>
            </div>
            <div className="rounded-xl border border-critical/30 bg-critical/[0.06] p-5">
              <p className="flex items-center gap-2 text-base font-medium"><ShieldAlert className="size-4 text-critical" /> Attack chain · usr_carol</p>
              {[["21:02", "Failed logins, new IP", "bg-warning"], ["21:09", "Badge swipe, server room", "bg-primary"], ["21:11", "CAM-07 offline", "bg-warning"], ["21:14", "Motion detected", "bg-critical"]].map(([t, l, c]) => (
                <div key={t} className="flex items-center gap-3 border-b border-white/10 py-3 text-base last:border-0">
                  <span className="font-mono text-sm text-white/50">{t}</span><span className={cn("size-2 rounded-full", c)} />{l}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function Product() {
  return (
    <section id="product" className="relative px-6 py-28 lg:px-10">
      <div className="mx-auto max-w-[1280px]">
        <Reveal className="mb-14 max-w-3xl">
          <h2 className="text-balance text-5xl font-semibold leading-[1] tracking-[-0.04em] sm:text-6xl">One screen for the whole site</h2>
          <p className="mt-6 text-xl leading-relaxed text-muted-foreground sm:text-2xl sm:leading-relaxed">Camera health, open incidents and the risk score sit beside the attack chain that explains them.</p>
        </Reveal>
        <Reveal delay={100}><ProductWindow /></Reveal>
      </div>
    </section>
  );
}

/* ───────────────────────── platform bento ───────────────────────── */

function Card({ className, children, style }: { className?: string; children: ReactNode; style?: CSSProperties }) {
  return <article style={style} className={cn("group relative overflow-hidden rounded-[1.6rem] border border-white/10 bg-[#0d101c] transition-all duration-300 hover:-translate-y-1 hover:border-white/25", className)}>{children}</article>;
}

function Platform() {
  return (
    <section id="platform" className="px-6 py-28 lg:px-10">
      <div className="mx-auto max-w-[1280px]">
        <Reveal className="mb-14 flex flex-wrap items-end justify-between gap-6">
          <h2 className="max-w-2xl text-balance text-5xl font-semibold leading-[1] tracking-[-0.04em] sm:text-6xl">Everything your operators open first</h2>
          <p className="max-w-md text-xl leading-relaxed text-muted-foreground">Six tools on one incident record. Open any of them from the sidebar.</p>
        </Reveal>

        <div className="grid auto-rows-[minmax(300px,auto)] gap-5 lg:grid-cols-6">
          <Card className="min-h-[460px] lg:col-span-4 lg:row-span-2">
            <img src="/img/cctv-night.jpg" alt="Four CCTV cameras on one pole against a night sky" loading="lazy" className="absolute inset-0 size-full object-cover transition-transform duration-700 group-hover:scale-[1.03]" />
            <div className="absolute inset-0 bg-gradient-to-t from-[#080a12] via-[#080a12]/40 to-transparent" />
            <div className="absolute left-6 top-6 flex flex-wrap gap-2">
              {[["Person · 98%", "border-success/60 text-success"], ["Intruder · 91%", "border-critical/70 text-critical"], ["Camera tamper · 87%", "border-warning/60 text-warning"]].map(([t, c]) => (
                <span key={t} className={cn("rounded-md border bg-black/55 px-3 py-1.5 font-mono text-sm backdrop-blur", c)}>{t}</span>
              ))}
            </div>
            <div className="absolute inset-x-0 bottom-0 p-8">
              <Cctv className="size-8 text-primary" />
              <h3 className="mt-4 text-4xl font-semibold tracking-[-0.03em]">Live camera wall with AI detection</h3>
              <p className="mt-3 max-w-xl text-xl leading-relaxed text-white/75">Weapons, fights, intruders and tampering are flagged on the feed as they appear.</p>
            </div>
          </Card>

          <Card className="p-8 lg:col-span-2">
            <Network className="size-8 text-primary" />
            <h3 className="mt-5 text-3xl font-semibold tracking-[-0.03em]">One incident timeline</h3>
            <p className="mt-3 text-lg leading-relaxed text-muted-foreground">Login, badge and camera events land in order, as one case.</p>
            <div className="mt-6 space-y-2.5">
              {[["21:02", "w-3/5", "bg-warning"], ["21:09", "w-4/5", "bg-primary"], ["21:14", "w-full", "bg-critical"]].map(([t, w, c]) => (
                <div key={t} className="flex items-center gap-3"><span className="w-12 font-mono text-sm text-white/50">{t}</span><span className={cn("h-2.5 rounded-full", w, c)} /></div>
              ))}
            </div>
          </Card>

          <Card className="p-8 lg:col-span-2">
            <Workflow className="size-8 text-cyan" />
            <h3 className="mt-5 text-3xl font-semibold tracking-[-0.03em]">Attack playbooks</h3>
            <p className="mt-3 text-lg leading-relaxed text-muted-foreground">Camera offline, plus a new device on the camera VLAN, plus a login from a new IP: critical.</p>
            <div className="mt-6 flex flex-wrap items-center gap-2 font-mono text-sm">
              <span className="rounded-md bg-white/[0.07] px-2.5 py-1.5">offline</span><span className="text-white/40">+</span>
              <span className="rounded-md bg-white/[0.07] px-2.5 py-1.5">new MAC</span><span className="text-white/40">+</span>
              <span className="rounded-md bg-white/[0.07] px-2.5 py-1.5">new IP</span><span className="text-white/40">=</span>
              <span className="rounded-md bg-critical px-2.5 py-1.5 text-white">critical</span>
            </div>
          </Card>

          <Card className="min-h-[340px] lg:col-span-3">
            <img src="/img/server-aisle.jpg" alt="A server aisle lit by green and blue status lights" loading="lazy" className="absolute inset-0 size-full object-cover transition-transform duration-700 group-hover:scale-[1.03]" />
            <div className="absolute inset-0 bg-gradient-to-t from-[#080a12] via-[#080a12]/55 to-transparent" />
            <div className="absolute inset-x-0 bottom-0 p-8">
              <UserSearch className="size-8 text-primary" />
              <h3 className="mt-4 text-3xl font-semibold tracking-[-0.03em]">Insider-threat view</h3>
              <p className="mt-2 max-w-md text-lg leading-relaxed text-white/75">See who opened footage they have no reason to view.</p>
            </div>
          </Card>

          <Card className="p-8 lg:col-span-3">
            <div className="flex items-start justify-between gap-6">
              <div>
                <Vault className="size-8 text-success" />
                <h3 className="mt-5 text-3xl font-semibold tracking-[-0.03em]">Sealed evidence</h3>
                <p className="mt-3 max-w-sm text-lg leading-relaxed text-muted-foreground">Every clip is hashed with SHA-256 when saved, and every access is logged.</p>
              </div>
              <div className="hidden w-52 shrink-0 rounded-xl border border-white/10 bg-black/30 p-4 font-mono text-[0.8rem] leading-relaxed text-white/60 sm:block">
                <p className="text-success">✓ verified</p>
                <p className="mt-1 break-all">a41f9c07…e83b2d6a</p>
                <p className="mt-3 text-white/40">accessed by</p>
                <p>admin · 21:31</p>
              </div>
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}

/* ───────────────────────── numbers ───────────────────────── */

function Numbers() {
  const stats = [
    { n: <Count to={4} />, l: "signals matched into one case" },
    { n: <Count to={12} suffix=" min" />, l: "from first failed login to critical alert" },
    { n: <Count to={3} />, l: "sources joined: cameras, badges, network" },
  ];
  return (
    <section className="border-y border-white/10 bg-[#0a0d18] px-6 py-24 lg:px-10">
      <div className="mx-auto grid max-w-[1280px] gap-12 md:grid-cols-3">
        {stats.map((s, i) => (
          <Reveal key={i} delay={i * 100}>
            <p className="text-[clamp(4rem,8vw,7rem)] font-semibold leading-none tracking-[-0.05em]">{s.n}</p>
            <p className="mt-4 max-w-[17rem] text-xl leading-snug text-muted-foreground">{s.l}</p>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

/* ───────────────────────── story ───────────────────────── */

const story = [
  { t: "21:02", icon: Fingerprint, text: "Five failed logins for usr_carol from an unknown IP.", kind: "Cyber" },
  { t: "21:09", icon: DoorOpen, text: "Her badge opens the server room door after hours.", kind: "Physical" },
  { t: "21:11", icon: Cctv, text: "Camera 7 in that corridor goes offline.", kind: "Cyber" },
  { t: "21:14", icon: ScanFace, text: "The AI engine detects a person inside the server room.", kind: "Physical" },
];

function Story() {
  const { status } = useAuth();
  return (
    <section id="story" className="relative isolate overflow-hidden px-6 py-32 lg:px-10">
      <img src="/img/server-racks.jpg" alt="" aria-hidden loading="lazy" className="absolute inset-0 -z-20 size-full object-cover" />
      <div className="absolute inset-0 -z-10 bg-[#080a12]/80" />
      <div className="mx-auto grid max-w-[1280px] gap-16 lg:grid-cols-[1fr_1.1fr]">
        <Reveal>
          <h2 className="text-balance text-5xl font-semibold leading-[1] tracking-[-0.04em] sm:text-6xl">Four alerts. One attack.</h2>
          <p className="mt-6 max-w-lg text-xl leading-relaxed text-white/75 sm:text-2xl sm:leading-relaxed">Each one looks minor alone. Secure VMS ties them to the same person and the same door, then scores the chain as critical.</p>
          <Link to={status === "authed" ? "/correlation" : "/login"} className={cn(btnGhost, "mt-9")}>Open the correlation view <ArrowRight className="size-5" /></Link>
        </Reveal>
        <ol className="relative space-y-4 before:absolute before:bottom-6 before:left-[2.05rem] before:top-6 before:w-px before:bg-white/15">
          {story.map((s, i) => (
            <Reveal key={s.t} delay={i * 90}>
              <li className="relative flex items-center gap-5 rounded-2xl border border-white/12 bg-[#0b0e19]/85 p-5 backdrop-blur-md">
                <span className={cn("z-10 flex size-[3.4rem] shrink-0 items-center justify-center rounded-xl", s.kind === "Cyber" ? "bg-cyan/15 text-cyan" : "bg-primary/20 text-primary")}><s.icon className="size-6" /></span>
                <div>
                  <p className="text-xl leading-snug">{s.text}</p>
                  <p className="mt-1 font-mono text-sm text-white/50">{s.t} · {s.kind} signal</p>
                </div>
              </li>
            </Reveal>
          ))}
        </ol>
      </div>
    </section>
  );
}

/* ───────────────────────── closing ───────────────────────── */

function Close() {
  const { status } = useAuth();
  return (
    <footer className="relative isolate overflow-hidden border-t border-white/10 bg-[#080a12]">
      <FxGround id="grid-pulse" seed={5} params={{ calm: 0.6, calmX: 0.5, calmY: 0.3 }} className="absolute inset-0 -z-10 opacity-80" />
      <div className="mx-auto max-w-[1280px] px-6 pb-10 pt-28 lg:px-10">
        <div className="flex flex-wrap items-end justify-between gap-10">
          <h2 className="max-w-3xl text-balance text-5xl font-semibold leading-[1] tracking-[-0.04em] sm:text-7xl">Try it on your own cameras</h2>
          <div>
            <Link to={status === "authed" ? "/overview" : "/login"} className={btnPrimary}>{status === "authed" ? "Open dashboard" : "Start free"} <ArrowRight className="size-5 transition-transform group-hover:translate-x-1" /></Link>
            <p className="mt-4 text-base text-white/55">The first account becomes the administrator.</p>
          </div>
        </div>
        <p aria-hidden className="mt-24 select-none whitespace-nowrap text-center text-[clamp(3.5rem,15vw,15rem)] font-semibold leading-[0.8] tracking-[-0.06em] text-white/[0.07]">Secure VMS</p>
        <div className="mt-10 flex flex-wrap items-center justify-between gap-4 border-t border-white/10 pt-7 text-sm text-white/55">
          <Logo />
          <p className="max-w-2xl">© {new Date().getFullYear()} Secure VMS. Dashboard figures are demo data. Photographs: Punit Rajpal (CC0), The National Archives UK (CC BY 3.0), NOIRLab/NSF/AURA/T. Slovinský (CC BY 4.0), via Wikimedia Commons.</p>
        </div>
      </div>
    </footer>
  );
}

function Landing() {
  return (
    <div className="min-h-screen bg-background">
      <Nav />
      <main>
        <Hero />
        <Marquee />
        <Statement />
        <Product />
        <Platform />
        <Numbers />
        <Story />
      </main>
      <Close />
    </div>
  );
}
