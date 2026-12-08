import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { Download, Plus, RefreshCw, RotateCcw, Trash2 } from "lucide-react";
import { checkUpdate } from "./api";
import type { Action, EventFilter, EventRow, Quarantine, UpdateOutcome, View } from "./api";
import { category, Empty, EventList, Lines, Section, timestamp, unavailable } from "./components";

export type RunAction = (request: Action) => void;

export function Trusted({ entries, action, busy }: { entries: string[]; action: RunAction; busy: boolean }) {
  return <Section title="Aplikasi tepercaya" detail="Aturan berdasarkan jalur executable persis. Pengamatan akses tetap berjalan."
    right={<button disabled={busy} onClick={() => action({kind: "trust"})}><Plus size={15} />Tambah executable</button>}>
    {entries.length ? <ul className="data-list">{entries.map(executable => <li key={executable}>
      <code>{executable}</code><button disabled={busy} onClick={() => action({kind: "untrust", executable})}>Hapus aturan</button>
    </li>)}</ul> : <Empty>Daftar kepercayaan kosong.</Empty>}
  </Section>;
}

export function PrivacyPage({ data, action, busy }: {
  data: Extract<View, {page: "privacy"}>["data"]; action: RunAction; busy: boolean;
}) {
  const { snapshot, trusted, history } = data;
  return <>
    <Section title="Akses yang terlihat" detail={`${timestamp(snapshot.timestamp)} · ${snapshot.graph_status}`}>
      {!snapshot.observations.length ? <Empty>Tidak ada akses yang terlihat pada sampel ini.</Empty> :
        <ul className="data-list">{snapshot.observations.map((item, i) => {
          const { pid, executable } = item;
          const direct = item.evidence.startsWith("open device descriptor");
          return <li key={i}>
            <div><strong>{item.application_label ?? executable ?? item.source}</strong>
              <p>{item.kind} · {item.evidence}</p>
              <p className={item.confidence === "low" ? "warning" : "good"}>Keyakinan atribusi: {{ high: "tinggi", medium: "sedang", low: "rendah" }[item.confidence]}{item.comm ? ` · proses ${item.comm}` : ""}</p>
              <p className="muted">{item.source} · PID {pid ?? "tak terlihat"}{executable && trusted.includes(executable) ? " · tepercaya" : ""}</p>
            </div>
            {direct && pid !== null && executable && <button className="danger" disabled={busy}
              onClick={() => action({kind: "stop_privacy", pid, executable})}>Hentikan proses</button>}
          </li>;
        })}</ul>}
      <p className="panel-note">Descriptor yang terbuka tidak membuktikan perekaman. Screen sharing di luar grafik PipeWire yang terlihat tidak dapat dipastikan.</p>
    </Section>
    <Trusted entries={trusted} action={action} busy={busy} />
    <Section title="Riwayat akses"><EventList rows={history} /></Section>
  </>;
}

export function NetworkPage({ data, action, busy }: {
  data: Extract<View, {page: "network"}>["data"]; action: RunAction; busy: boolean;
}) {
  const listeners = data.sockets?.filter(line => line.trim().split(/\s+/, 2)[1] === "LISTEN") ?? [];
  const connections = data.sockets?.filter(line => line.trim().split(/\s+/, 2)[1] !== "LISTEN") ?? [];
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    action({ kind: "firewall", ip: String(fields.get("ip")), zone: String(fields.get("zone")), seconds: Number(fields.get("seconds")) });
  }
  return <>
    <Section title="Port listen" detail="TCP · Atribusi proses tunduk pada izin host">
      {data.socket_error ? <p className="notice warning">{data.socket_error}</p> : <Lines lines={listeners} />}
    </Section>
    <Section title="Koneksi dan socket lain" detail="Termasuk socket UDP terikat; maksimal 300 baris dalam snapshot">
      <Lines lines={connections} empty={data.socket_error ? "Snapshot koneksi tidak tersedia." : "Tidak ada koneksi terlihat."} />
    </Section>
    <Section title="Bukti insiden" detail="Baca saja"><Lines lines={data.evidence} /></Section>
    <Section title="Blokir sumber sementara" detail="Konfirmasi native dan otorisasi firewalld/polkit dihormati.">
      <form className="filters" onSubmit={submit}>
        <label>IP sumber<input name="ip" required maxLength={45} placeholder="IPv4 atau IPv6" /></label>
        <label>Zona firewalld<input name="zone" required maxLength={32} pattern="[A-Za-z0-9_\\-]+" /></label>
        <label>Durasi (detik)<input name="seconds" type="number" required min={30} max={3600} defaultValue={300} /></label>
        <button disabled={busy} className="danger" type="submit">Tinjau aturan</button>
      </form>
    </Section>
  </>;
}

export function QuarantinePage({ entries, action, busy }: { entries: Quarantine[]; action: RunAction; busy: boolean }) {
  return <Section title="Berkas dalam karantina" detail="Pemulihan membuat salinan tanpa menimpa tujuan. Penghapusan memerlukan konfirmasi native.">
    {entries.length ? <ul className="data-list">{entries.map(entry => <li key={entry.id}>
      <div><strong>{entry.signature ?? unavailable}</strong><p>{entry.source ?? unavailable}</p>
        <p className="muted">{entry.id} · {entry.disposition} · {timestamp(entry.timestamp)}{entry.bytes === null ? "" : ` · ${entry.bytes} B`}</p>
        <p><code>SHA-256 {entry.sha256 ?? "—"}</code></p>
      </div>
      <div className="actions">
        <button disabled={busy || !entry.sha256} onClick={() => action({kind: "restore", id: entry.id})}><RotateCcw size={15} />Pulihkan</button>
        <button className="danger" disabled={busy || !entry.sha256} onClick={() => action({kind: "delete", id: entry.id})}><Trash2 size={15} />Hapus</button>
      </div>
    </li>)}</ul> : <Empty>Tidak ada berkas dalam karantina.</Empty>}
  </Section>;
}

const second = (value: string) => value ? Math.floor(new Date(value).getTime() / 1000) : null;
export function EventsPage({ rows, action, busy }: { rows: EventRow[]; action: RunAction; busy: boolean }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [kind, setKind] = useState("");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const filter: EventFilter = { query: query.trim(), category: kind, severity, from: second(from), until: second(until) };
  const valid = new TextEncoder().encode(filter.query).length <= 256
    && (filter.from === null || Number.isFinite(filter.from) && filter.from >= 0)
    && (filter.until === null || Number.isFinite(filter.until) && filter.until >= 0)
    && (filter.from === null || filter.until === null || filter.from <= filter.until);
  const categories = useMemo(() => [...new Set(rows.map(row => row.category))].sort(), [rows]);
  const filtered = valid ? rows.filter(row =>
    (!kind || row.category === kind) && (!severity || row.severity === severity)
    && (filter.from === null || row.timestamp !== null && row.timestamp >= filter.from)
    && (filter.until === null || row.timestamp !== null && row.timestamp <= filter.until)
    && (!filter.query || JSON.stringify(row.evidence).toLowerCase().includes(filter.query.toLowerCase()))) : [];
  return <Section title="Log peristiwa" detail={`${filtered.length} dari ${rows.length} entri terbaca · hingga 500 entri terbaru`}
    right={<button disabled={busy || !filtered.length || !valid} onClick={() => action({kind: "export", filter})}><Download size={16} />Ekspor JSONL</button>}>
    <div className="filters">
      <label>Cari bukti<input type="search" maxLength={256} value={query} onChange={event => setQuery(event.target.value)} /></label>
      <label>Keparahan<select value={severity} onChange={event => setSeverity(event.target.value)}>
        <option value="">Semua</option><option value="critical">Kritis</option><option value="warning">Peringatan</option><option value="info">Info</option>
      </select></label>
      <label>Kategori<select value={kind} onChange={event => setKind(event.target.value)}>
        <option value="">Semua</option>{categories.map(value => <option key={value} value={value}>{category(value)}</option>)}
      </select></label>
      <label>Dari<input type="datetime-local" value={from} onChange={event => setFrom(event.target.value)} /></label>
      <label>Sampai<input type="datetime-local" value={until} onChange={event => setUntil(event.target.value)} /></label>
    </div>
    {!valid ? <p className="notice warning">Periksa kembali rentang waktu dan panjang kata pencarian.</p> :
      <EventList rows={filtered} empty="Tidak ada peristiwa yang cocok." />}
  </Section>;
}

const riskLabel = { high: "Tinggi", medium: "Sedang", low: "Rendah", info: "Info" } as const;
const riskClass = { high: "critical", medium: "warning", low: "", info: "" } as const;

export function AuditPage({ data }: { data: Extract<View, {page: "audit"}>["data"] }) {
  return <>
    <p className="notice">{data.notice}</p>
    <Section title="Temuan konfigurasi" detail={`${data.findings.length} temuan · Baca saja, tanpa perbaikan otomatis`}>
      {data.findings.length ? <ul className="data-list">{data.findings.map(finding => <li key={finding.id}>
        <div>
          <strong>{finding.title}</strong>
          <span className={`severity ${riskClass[finding.risk]}`}>{riskLabel[finding.risk]}</span>
          <Lines lines={finding.evidence} />
          <p><b>Batas deteksi:</b> {finding.limitation}</p>
          <p><b>Saran:</b> {finding.recommendation}</p>
        </div>
      </li>)}</ul> : <Empty>Tidak ada temuan pada pemeriksaan ini. Itu bukan jaminan keamanan.</Empty>}
    </Section>
    <Section title="Pemeriksaan yang dijalankan"><ul className="data-list">{data.checked.map(item => <li key={item}>{item}</li>)}</ul></Section>
  </>;
}

export function UpdateCard({ version }: { version: string }) {
  const [state, setState] = useState<{ busy: boolean; outcome: UpdateOutcome | null; error: string | null }>({ busy: false, outcome: null, error: null });
  const run = () => {
    setState({ busy: true, outcome: null, error: null });
    checkUpdate().then(outcome => setState({ busy: false, outcome, error: null }), error => setState({ busy: false, outcome: null, error: String(error) }));
  };
  const { outcome } = state;
  return <Section title="Pembaruan" detail={`Versi terpasang ${version}. Pemeriksaan hanya berjalan saat Anda menekannya, menghubungi halaman rilis GitHub resmi, dan tidak mengirim data perangkat.`}
    right={<button disabled={state.busy} onClick={run}><RefreshCw size={15} />{state.busy ? "Memeriksa…" : "Periksa pembaruan"}</button>}>
    {state.error && <p role="alert">Pemeriksaan gagal: {state.error}</p>}
    {outcome?.state === "up_to_date" && <p>SENTINEL {outcome.current} sudah terbaru.</p>}
    {outcome?.state === "older_ignored" && <p>Rilis terbaru yang dipublikasikan ({outcome.latest}) lebih lama dari versi ini; penurunan versi tidak ditawarkan.</p>}
    {outcome?.state === "offline" && <p>Server rilis tidak terjangkau. Tidak ada yang diubah; coba lagi saat daring.</p>}
    {outcome?.state === "available" && <>
      <p><strong>Tersedia {outcome.release.version}</strong> (terpasang {outcome.current}).</p>
      <pre className="lines">{outcome.release.notes || "Tidak ada catatan rilis."}</pre>
      <p>Tidak ada yang diunduh atau dipasang. Unduh dan verifikasi dari terminal: <code>sentinel update download --artifact portable --confirm</code>, lalu ikuti panduan instalasi. Checksum hanya mendeteksi file rusak; ia tidak membuktikan siapa penerbitnya.</p>
    </>}
    {!outcome && !state.error && !state.busy && <Empty>Belum diperiksa.</Empty>}
  </Section>;
}
