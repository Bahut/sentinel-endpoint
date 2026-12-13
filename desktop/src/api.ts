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
    subdirs: number; subdirs_truncated: boolean;
  } | null;
  age_seconds: number | null; error: string | null; database_version: number | null;
  database_built: number | null;
  fanotify_mode: string; fanotify_state: string | null; degraded: string[];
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
export type Sev = "info" | "low" | "medium" | "high" | "critical";
export type Conf = "signal" | "circumstantial" | "corroborated" | "confirmed";
export type IncidentStatus = "new" | "investigating" | "resolved" | "false_positive" | "archived";
export type TimelineEvent = {
  id: string; ts: number | null; source: string; category: string; severity: Sev; confidence: Conf;
  summary: string; flags: string[]; why: string;
};
export type Incident = {
  id: string; created: number; updated: number; first_observed: number | null; last_observed: number | null;
  category: string; severity: Sev; confidence: Conf; status: IncidentStatus; summary: string;
  events_total: number; timeline: TimelineEvent[]; evidence_refs: string[];
  explanations: { rule: string; kind: "direct" | "circumstantial"; text: string; events: string[] }[];
  limitations: string[]; recommended: string[]; notes: { at: number; text: string }[];
  resolution: { at: number; status: IncidentStatus; text: string } | null;
  entities: { pids: number[]; executables: string[]; paths: string[] };
};
export type CaseRow = {
  id: string; created: number; updated: number; title: string; status: IncidentStatus;
  incident_ids: string[]; evidence_refs: string[]; notes: { at: number; text: string }[];
  resolution: { at: number; status: IncidentStatus; text: string } | null;
};
export type EvidenceRow = {
  id: string; created: number; source: string; subject: string; sha256: string; bytes: number;
  incident: string | null; integrity: "ok" | "modified" | "missing" | "unlisted" | "unknown";
};
export type ProcessRow = {
  pid: number; found: boolean; comm: string | null; ppid: number | null; start_epoch: number | null;
  exe: string | null; exe_deleted: boolean; exe_owner: [number, number] | null; exe_mode: string | null;
  parents: { pid: number; comm: string; exe: string | null }[]; pid_reused: boolean; limitations: string[];
};
export type Investigation = {
  generated: number; incident_total: number; incidents: Incident[];
  severity: Record<string, number>; confidence: Record<string, number>; status: Record<string, number>;
  cases: CaseRow[]; evidence: EvidenceRow[]; processes: ProcessRow[];
  network: { listeners: { key: string; proto: string; port: number; scope: string; process: string | null }[];
    exposed: number; unattributed: number; changed_since_last: string[]; unstable: string[]; limitations: string[] } | null;
  integrity: { total: number; unavailable: number; differences: {
    path: string; kind: string; changes: string[]; package: string | null; assessment: string; seen_before: number }[] } | null;
  notes: string[];
};
type Views = {
  overview: {
    protection: Protection; privacy: PrivacySnapshot; performance: Performance | null;
    quarantine_count: number | null; recent: EventRow[] | null;
  };
  antivirus: { protection: Protection; history: EventRow[]; monitor: MonitorConfig };
  privacy: { snapshot: PrivacySnapshot; trusted: string[]; history: EventRow[] };
  network: { sockets: string[] | null; socket_error: string | null; evidence: string[] };
  audit: AuditReport;
  investigation: Investigation;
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
  | { kind: "quick_scan"; hours: number | null }
  | { kind: "investigation_refresh"; audit: boolean }
  | { kind: "incident_status"; id: string; status: IncidentStatus; note: string | null }
  | { kind: "incident_note"; id: string; text: string }
  | { kind: "collect_evidence"; incident: string }
  | { kind: "case_create"; title: string }
  | { kind: "case_add_incident"; case: string; incident: string }
  | { kind: "case_note"; case: string; text: string }
  | { kind: "case_status"; case: string; status: IncidentStatus; note: string | null }
  | { kind: "export_report"; case: string; format: "json" | "html"; redact: boolean };
export type ScanSummary = {
  visited: number; clean: number; detections: number; skipped: number; errors: number; truncated: boolean;
};
export type ScanResult = { path: string; complete: boolean; summary: ScanSummary };
export type Target = "file" | "directory" | "home";

export type UpdateAsset = { name: string; url: string; size: number };
export type UpdateOutcome =
  | { state: "up_to_date"; current: string }
  | { state: "older_ignored"; current: string; latest: string }
  | { state: "offline"; reason: string }
  | { state: "available"; current: string; release: { version: string; tag: string; url: string; notes: string; assets: UpdateAsset[] } };
export const checkUpdate = () => invoke<UpdateOutcome>("check_update");
export const readView = (page: Page) => invoke<View>("read_view", { page });
export const performAction = (request: Action) => invoke<string | null>("perform_action", { request });
export function scanTarget(target: Target, onProgress: (summary: ScanSummary) => void) {
  return invoke<ScanResult | null>("scan_target", { target, progress: new Channel(onProgress) });
}
