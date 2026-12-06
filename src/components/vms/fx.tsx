import { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

/* Shared visual helpers for the signed-in app: the shader grounds from /fx, a counting number,
   and the photograph shown on each camera feed. */

const FX_PALETTE = { bg: "#0b0d17", surface: "#111528", ink: "#f4f6fb", muted: "#9aa8d0", accent: "#4f86ff", accentInk: "#ffffff" };

type FxHandle = { destroy?: () => void };
type FxApi = { mount: (el: HTMLElement, id: string, o: object) => Promise<FxHandle> };

let fxPromise: Promise<FxApi> | null = null;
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

export function FxGround({ id, seed = 7, params, className }: { id: string; seed?: number; params?: Record<string, number>; className?: string }) {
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

/** Counts up to `to` once, the first time it is on screen. */
export function Count({ to, suffix = "", prefix = "" }: { to: number; suffix?: string; prefix?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [v, setV] = useState(0);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([e]) => { if (e?.isIntersecting) { setSeen(true); io.disconnect(); } }, { threshold: 0.4 });
    io.observe(el);
    return () => io.disconnect();
  }, []);
  useEffect(() => {
    if (!seen) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { setV(to); return; }
    const t0 = performance.now();
    let raf = 0;
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / 1100);
      setV(Math.round(to * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [seen, to]);
  return <span ref={ref} className="tabular-nums">{prefix}{v.toLocaleString("en-US")}{suffix}</span>;
}

const CAM_PHOTOS: Record<string, string> = {
  "Lobby Main": "/img/cam-lobby.jpg",
  "Gate 1": "/img/cam-gate.jpg",
  "Parking B": "/img/cam-parking.jpg",
  "Server Room": "/img/cam-server.jpg",
  "Loading Dock": "/img/cam-dock.jpg",
  "Corridor 4": "/img/cam-corridor.jpg",
  "Perimeter West": "/img/cam-fence.jpg",
  Reception: "/img/cam-reception.jpg",
};
const FALLBACKS = Object.values(CAM_PHOTOS);

/** A stand-in still for a camera feed, chosen by the camera's name (new cameras get one by hash). */
export function camPhoto(name: string): string {
  const hit = CAM_PHOTOS[name];
  if (hit) return hit;
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return FALLBACKS[h % FALLBACKS.length] ?? "/img/cam-lobby.jpg";
}

export const PHOTO_CREDITS =
  "Camera stills are stand-in photographs from Wikimedia Commons: Abhishek Padmanabhuni, ParkingBOXXSolutions, Joe Mabel, Mark LS, Mtaylor848, An Errant Knight, Punit Rajpal (CC0), The National Archives UK. Licences CC BY, CC BY-SA and CC0.";
