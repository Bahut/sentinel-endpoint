import type { ReactNode } from "react";
import { AlertTriangle, ArrowUpRight, ShieldCheck, ShieldX } from "lucide-react";
import type { EventRow, Protection } from "./api";

export const unavailable = "Tidak tersedia";
const timeFormat = new Intl.DateTimeFormat("id-ID", { dateStyle: "medium", timeStyle: "medium" });
export const timestamp = (seconds: number | null) => seconds === null ? unavailable : timeFormat.format(seconds * 1000);
export const percent = (value: number | null | undefined) => value == null ? "—" : `${value.toFixed(1)}%`;

export function Section({ title, detail, right, children, id }: {
  title: string; detail?: string; right?: ReactNode; children: ReactNode; id?: string;
}) {
  return <section className="panel" aria-label={title} id={id}>
    <header className="panel-head"><div><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{right}</header>
    {children}
  </section>;
}

export function Metric({ label, value, detail, tone, icon }: {
  label: string; value: ReactNode; detail: ReactNode; tone?: string; icon: ReactNode;
}) {
  return <div className="metric panel">
    <div className="metric-label">{label}<span aria-hidden="true">{icon}</span></div>
    <strong className={tone}>{value}</strong><small>{detail}</small>
  </div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

const protectionLabels = {
  watching: "Pemantauan aktif", coverage_gap: "Cakupan terbatas",
  scanner_unavailable: "Pemindai tidak tersedia", no_watches: "Tidak ada pengawasan",
  stale: "Heartbeat usang", offline: "Kolektor terputus", unknown: "Status belum diketahui",
};

export function ProtectionBadge({ value }: { value: Protection }) {
  // "Active" is only shown when the collector is watching AND nothing else weakens protection (stale or unreadable
  // signatures, inactive on-access scanner). Otherwise the badge says so.
  const degraded = value.state === "watching" && value.degraded.length > 0;
  const good = value.state === "watching" && !degraded;
  const off = value.state === "offline" || value.state === "scanner_unavailable";
  const Icon = good ? ShieldCheck : off ? ShieldX : AlertTriangle;
  return <span className={`badge ${good ? "good" : off ? "critical" : "warning"}`}>
    <Icon size={15} aria-hidden="true" />{degraded ? "Pemantauan terdegradasi" : protectionLabels[value.state]}
  </span>;
}

export function Database({ protection }: { protection: Protection }) {
  const built = protection.database_built;
  if (built === null) return <p className="muted">{unavailable}</p>;
  const hours = Math.max(0, Math.floor((Date.now() / 1000 - built) / 3600));
  return <div className="facts">
    <div><span>Versi di disk</span><strong>{protection.database_version ?? unavailable}</strong></div>
    <div><span>Umur database</span><strong className={hours >= 72 ? "warning" : "good"}>{hours} jam · {hours >= 72 ? "perlu diperiksa" : "terkini"}</strong></div>
    <div><span>Waktu build</span><strong>{timestamp(built)}</strong></div>
  </div>;
}

const categories: Record<string, string> = {
  antivirus_signature: "Deteksi antivirus", privacy_observation: "Akses privasi",
  incident: "Insiden keamanan", performance_incident: "Insiden performa",
  previous_boot_report: "Boot sebelumnya", quarantine_restored: "Karantina dipulihkan",
  quarantine_deleted: "Karantina dihapus", firewall_block_result: "Hasil firewalld",
};
export const category = (value: string) => categories[value] ?? value.replaceAll("_", " ");

export function EventList({ rows, empty = "Tidak ada peristiwa dalam batas riwayat ini." }: {
  rows: EventRow[]; empty?: string;
}) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return <ul className="divide-y divide-edge">
    {rows.map((event, i) => <li key={`${event.timestamp}-${event.category}-${i}`}>
      <details className="event">
        <summary>
          <span className={`severity ${event.severity}`}>
            {event.severity === "critical" ? "Kritis" : event.severity === "warning" ? "Peringatan" : "Info"}
          </span>
          <strong>{category(event.category)}</strong>
          <span className="event-date">{timestamp(event.timestamp)}</span><ArrowUpRight aria-hidden="true" size={15} />
        </summary>
        <pre>{JSON.stringify(event.evidence, null, 2)}</pre>
      </details>
    </li>)}
  </ul>;
}

export function Lines({ lines, empty }: { lines: string[]; empty?: string }) {
  return lines.length ? <pre className="lines">{lines.join("\n")}</pre> : <Empty>{empty ?? "Tidak ada data."}</Empty>;
}
