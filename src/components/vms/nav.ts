import {
  LayoutGrid, Siren, Activity, Video, ScanEye, ShieldAlert, GitMerge, Archive, History, type LucideIcon,
} from "lucide-react";

export interface NavItem { to: string; label: string; icon: LucideIcon; hint: string }
export interface NavSection { label: string; items: NavItem[] }

export const navSections: NavSection[] = [
  { label: "Monitor", items: [
    { to: "/overview", label: "Overview", icon: LayoutGrid, hint: "Posture, KPIs and live activity" },
    { to: "/incidents", label: "Live Incidents", icon: Siren, hint: "Triage the incident ledger" },
    { to: "/cameras", label: "Camera Management", icon: Video, hint: "Feeds, status and onboarding" },
    { to: "/analytics", label: "Analytics", icon: Activity, hint: "Trends across domains" },
  ] },
  { label: "Detect", items: [
    { to: "/ai-analysis", label: "AI Video Analysis", icon: ScanEye, hint: "YOLO, pose and violence models" },
    { to: "/cyber", label: "Cybersecurity Monitor", icon: ShieldAlert, hint: "Alerts, identity graph, camera health" },
    { to: "/correlation", label: "Threat Correlation", icon: GitMerge, hint: "Stories, risk, playbooks, insiders" },
  ] },
  { label: "Respond", items: [
    { to: "/evidence", label: "Evidence Vault", icon: Archive, hint: "Hash-verified evidence" },
    { to: "/audit", label: "Audit Logs", icon: History, hint: "Who did what, and when" },
  ] },
];

export const navFlat: (NavItem & { section: string })[] = navSections.flatMap((s) => s.items.map((i) => ({ ...i, section: s.label })));
