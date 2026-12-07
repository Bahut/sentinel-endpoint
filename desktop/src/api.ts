import { Channel, invoke } from "@tauri-apps/api/core";

export type Collector = "watching" | "coverage_gap" | "scanner_unavailable" |
  "no_watches" | "stale" | "offline" | "unknown";
export type Protection = {
  state: Collector;
  heartbeat: {
    engine: string; engine_error: string | null; watched: number; isolation_roots: number;
    removable: number; queued: number; coverage_loss: number; completed_scans: number;
    detections: number; last_scan_error: string | null;
    roots: string[]; exclusions: string[]; config_warnings: string[];
    quick_scan: string; last_quick_scan: number; quick_scan_files: number;
  } | null;
  age_seconds: number | null; error: string | null; database_version: number | null;
  database_built: number | null;
  fanotify_mode: string; fanotify_state: string | null;
};
export type EventRow = {
  timestamp: number | null; category: string; severity: "critical" | "warning" | "info";
  evidence: Record<string, unknown>;
};
export type EventFilter = { query: string; category: string; severity: string; from: number | null; until: number | null };
export type Observation = {
  kind: string; evidence: string; pid: number | null; executable: string | null;
  source: string; application_label: string | null;
  confidence: "high" | "medium" | "low"; comm: string | null;
};
export type PrivacySnapshot = { timestamp: number; graph_status: string; observations: Observation[] };
export type Point = {
  timestamp: number; cpu: number | null; ram: number | null; swap: number | null;
  disk_busy: number | null; disk_mbps: number | null; temperature: number | null;
  cpu_temperature: number | null; nvme_temperature: number | null;
  gpu_busy: number | null; gpu_mhz: number | null;
};
export type Performance = {
  points: Point[]; battery: { capacity: number | null; status: string | null; health: number | null } | null;
  ac_online: boolean | null; gpu_runtime: string | null; rss: [string, number][];
  source: string; limitation: string | null;
  smart: { drive: string; updated: number; critical_warning: string[]; power_on_hours: number; temperature_c: number; selftest: string }[];
  smart_error: string | null;
};
export type Quarantine = {
  id: string; signature: string | null; sha256: string | null; source: string | null;
  timestamp: number | null; bytes: number | null; disposition: string;
};
export type AuditFinding = {
  id: string; risk: "high" | "medium" | "low" | "info"; title: string;
  evidence: string[]; limitation: string; recommendation: string;
};
export type AuditReport = { findings: AuditFinding[]; checked: string[]; notice: string };
type Views = {
  overview: {
    protection: Protection; privacy: PrivacySnapshot; performance: Performance | null;
    quarantine_count: number | null; recent: EventRow[] | null;
  };
  antivirus: { protection: Protection; history: EventRow[]; monitor: MonitorConfig };
  privacy: { snapshot: PrivacySnapshot; trusted: string[]; history: EventRow[] };
  network: { sockets: string[] | null; socket_error: string | null; evidence: string[] };
  audit: AuditReport;
  performance: Performance;
  diagnostics: { report: string[]; incidents: EventRow[] };
  quarantine: Quarantine[];
  events: EventRow[];
  settings: { health: string[]; dependencies: string[]; trusted: string[] };
};
export type MonitorConfig = { watch: string[]; exclude: string[]; quick_hours: number | null; warnings: string[] };
export type Page = keyof Views;
export type View = { [P in Page]: { page: P; data: Views[P] } }[Page];
export type Action =
  | { kind: "restore" | "delete"; id: string }
  | { kind: "stop_privacy"; pid: number; executable: string }
  | { kind: "firewall"; ip: string; zone: string; seconds: number }
  | { kind: "trust" }
  | { kind: "untrust"; executable: string }
  | { kind: "export"; filter: EventFilter }
  | { kind: "watch_standard"; name: "Documents" | "Desktop" }
  | { kind: "watch_pick" | "exclude_pick" }
  | { kind: "watch_remove" | "exclude_remove"; path: string }
  | { kind: "quick_scan"; hours: number | null };
export type ScanSummary = {
  visited: number; clean: number; detections: number; skipped: number; errors: number; truncated: boolean;
};
export type ScanResult = { path: string; complete: boolean; summary: ScanSummary };
export type Target = "file" | "directory" | "home";

export const readView = (page: Page) => invoke<View>("read_view", { page });
export const performAction = (request: Action) => invoke<string | null>("perform_action", { request });
export function scanTarget(target: Target, onProgress: (summary: ScanSummary) => void) {
  return invoke<ScanResult | null>("scan_target", { target, progress: new Channel(onProgress) });
}
