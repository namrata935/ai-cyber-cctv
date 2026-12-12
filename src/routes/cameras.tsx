import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { Plus, Eye, Trash2, ShieldAlert, Unplug } from "lucide-react";
import { toast } from "sonner";
import { PageHeader, StatusDot, VideoPlaceholder } from "@/components/vms/ui";
import { PHOTO_CREDITS } from "@/components/vms/fx";
import { cameras as demoCameras, type Camera } from "@/lib/mock-data";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { pageHead } from "@/lib/meta";
import { markCameraIsolated, restoreCamera, simAction, useSim } from "@/lib/simulation";

export const Route = createFileRoute("/cameras")({
  head: pageHead("Camera Management", "Add, view and remove webcam and RTSP surveillance cameras."),
  component: Cameras,
});

// Real recorded CCTV footage (transcoded to H.264, served from public/footage; not committed to git).
type FootageCamera = Camera & { video?: string; recorded?: string };
const footageCameras: FootageCamera[] = [
  { id: "CAM-031", name: "CSE New Block", location: "CSE Block · Recording", online: true, source: "RTSP", fps: 25, video: "/footage/cse-block.mp4", recorded: "2 Dec 2026 · 10:10 (3 min loop)" },
  { id: "CAM-032", name: "ECE Block", location: "ECE Block · Recording", online: true, source: "RTSP", fps: 25, video: "/footage/ece.mp4", recorded: "1 Dec 2026 · 12:54 (3 min loop)" },
  { id: "CAM-033", name: "Security Gate", location: "Security · Recording", online: true, source: "RTSP", fps: 25, video: "/footage/security.mp4", recorded: "4 Dec 2026 · 11:01 (3 min loop)" },
];
const seed: FootageCamera[] = [...footageCameras, ...demoCameras];

function FootagePreview({ src, label, onOpen }: { src: string; label: string; onOpen: () => void }) {
  return (
    <button type="button" onClick={onOpen} className="group relative block aspect-video w-full overflow-hidden rounded-xl border bg-black" aria-label={`Open ${label}`}>
      <video src={src} preload="auto" muted loop autoPlay playsInline className="size-full object-cover"
      />
      <span className="absolute left-2 top-2 flex items-center gap-1.5 rounded bg-black/70 px-2 py-0.5 font-mono text-xs text-white"><span className="size-1.5 rounded-full bg-critical" />{label}</span>
      <span className="absolute inset-0 flex items-center justify-center bg-black/0 text-sm font-medium text-white opacity-0 transition group-hover:bg-black/30 group-hover:opacity-100">Click to enlarge</span>
    </button>
  );
}

function Cameras() {
  const [list, setList] = useState<FootageCamera[]>(seed);
  const sim = useSim();
  // A camera taken down during the guided simulation shows as offline here until it is restored.
  const view = list.map((c) => (sim.cam[c.id] ? { ...c, online: false } : c));
  const [adding, setAdding] = useState(false);
  const [viewing, setViewing] = useState<FootageCamera | null>(null);
  const [form, setForm] = useState({ name: "", location: "", source: "RTSP" as Camera["source"], url: "" });

  const add = () => {
    if (!form.name.trim()) { toast.error("Camera name is required"); return; }
    const id = `CAM-${String(100 + list.length).padStart(3, "0")}`;
    setList((l) => [...l, { id, name: form.name, location: form.location || "Unassigned", online: true, source: form.source, fps: 25 }]);
    setAdding(false); setForm({ name: "", location: "", source: "RTSP", url: "" });
    toast.success(`${id} added`);
  };

  return (
    <>
      <PageHeader title="Camera Management" subtitle={`${view.filter((c) => c.online).length} of ${view.length} cameras online`}
        actions={<Button onClick={() => setAdding(true)}><Plus className="size-5" /> Add camera</Button>} />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {view.map((c) => {
          const t = sim.cam[c.id];
          return (
          <div key={c.id} className={cn("panel lift p-3", t?.tampered && "border-critical/60 shadow-[0_0_0_1px_var(--critical),0_20px_60px_-20px_var(--critical)]")}>
            {c.video ? <FootagePreview src={c.video} label={`${c.id} · LOOP`} onOpen={() => setViewing(c)} /> : <VideoPlaceholder label={`${c.id} · ${c.fps} FPS`} name={c.name} offline={!c.online} />}
            <div className="mt-3 flex items-start justify-between gap-3 px-1">
              <div className="min-w-0">
                <p className="truncate text-[1.05rem] font-semibold tracking-[-0.02em]">{c.name}</p>
                <p className="mt-0.5 text-[0.9rem] text-muted-foreground">{c.location}</p>
                <p className="mt-1.5 font-mono text-[0.85rem] text-cyan">{c.id} · {c.source}</p>
              </div>
              <span className={cn("flex shrink-0 items-center gap-2 rounded-full border px-2.5 py-1 text-[0.85rem] font-medium", c.online ? "border-success/35 bg-success/10 text-success" : "border-critical/35 bg-critical/10 text-critical")}><StatusDot tone={c.online ? "success" : "critical"} />{t?.tampered ? "Tampered" : c.online ? "Online" : "Offline"}</span>
            </div>
            {t?.tampered && (
              <div className="mt-3 rounded-xl border border-critical/50 bg-critical/10 p-3 text-[0.85rem]">
                <p className="flex items-center gap-2 font-semibold text-critical"><ShieldAlert className="size-4" />Camera tamper detected</p>
                <p className="mt-1 text-muted-foreground">Feed lost after a credential attack. Rule RULE_CAMERA_TAMPERING raised a critical alert{t.alertId ? ` (${t.alertId.slice(0, 8)})` : ""}.</p>
                {t.isolated ? (
                  <div className="mt-2 flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-medium text-success"><Unplug className="size-4" />Isolated from the network</span>
                    <button onClick={() => restoreCamera(c.id)} className="rounded-lg border px-2.5 py-1 text-[0.8rem] text-muted-foreground hover:text-foreground">Restore camera</button>
                  </div>
                ) : (
                  <Button data-sim="camera-isolate" variant="destructive" className="mt-2 w-full" onClick={() => { markCameraIsolated(c.id); simAction("camera-isolate", c.id); }}>
                    <Unplug className="size-4" /> Isolate camera
                  </Button>
                )}
              </div>
            )}
            <div className="mt-3 flex gap-2 px-1 pb-1">
              <Button variant="secondary" className="flex-1" onClick={() => setViewing(c)}><Eye className="size-4" /> View feed</Button>
              <Button variant="ghost" size="icon" onClick={() => { setList((l) => l.filter((x) => x.id !== c.id)); toast(`${c.id} removed`); }} aria-label={`Remove ${c.name}`}><Trash2 className="size-4 text-critical" /></Button>
            </div>
          </div>
          );
        })}
      </div>
      <p className="mt-10 max-w-4xl text-sm leading-relaxed text-muted-foreground">{PHOTO_CREDITS}</p>

      <Dialog open={adding} onOpenChange={setAdding}>
        <DialogContent>
          <DialogHeader><DialogTitle>Add camera</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2">
              {(["Webcam", "RTSP"] as const).map((s) => (
                <button key={s} onClick={() => setForm({ ...form, source: s })} className={cn("rounded-md border p-3 text-left text-sm", form.source === s ? "border-primary bg-primary/10" : "hover:bg-accent")}>
                  <p className="font-medium">{s === "Webcam" ? "Local Webcam" : "RTSP Stream"}</p>
                  <p className="text-xs text-muted-foreground">{s === "Webcam" ? "USB / built-in device" : "IP camera over network"}</p>
                </button>
              ))}
            </div>
            <div className="space-y-1.5"><Label>Name</Label><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Rooftop East" /></div>
            <div className="space-y-1.5"><Label>Location</Label><Input value={form.location} onChange={(e) => setForm({ ...form, location: e.target.value })} placeholder="Building / zone" /></div>
            {form.source === "RTSP" && <div className="space-y-1.5"><Label>RTSP URL</Label><Input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} placeholder="rtsp://user:pass@10.0.0.5:554/stream1" className="font-mono text-xs" /></div>}
          </div>
          <DialogFooter><Button variant="ghost" onClick={() => setAdding(false)}>Cancel</Button><Button onClick={add}>Add camera</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!viewing} onOpenChange={(o) => !o && setViewing(null)}>
        <DialogContent className={viewing?.video ? "sm:max-w-5xl" : "sm:max-w-2xl"}>
          {viewing && (<>
            <DialogHeader><DialogTitle>{viewing.name} <span className="font-mono text-sm text-cyan">{viewing.id}</span></DialogTitle></DialogHeader>
            {viewing.video ? (
              <video key={viewing.video} src={viewing.video} controls autoPlay loop playsInline className="aspect-video w-full rounded-lg border bg-black" />
            ) : (
              <VideoPlaceholder label={`LIVE · ${viewing.id}`} name={viewing.name} offline={!viewing.online} />
            )}
            <p className="text-sm text-muted-foreground">{viewing.location} · {viewing.source} · {viewing.fps} FPS{viewing.recorded ? ` · Recorded ${viewing.recorded}` : ""}</p>
          </>)}
        </DialogContent>
      </Dialog>
    </>
  );
}
