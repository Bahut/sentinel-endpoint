import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { Download, Plus, RefreshCw } from "lucide-react";
import type { CaseRow, Conf, Incident, IncidentStatus, Investigation, Sev } from "./api";
import { Empty, Lines, Section, timestamp } from "./components";
import type { RunAction } from "./operations";

const sevLabel: Record<Sev, string> = { info: "Info", low: "Rendah", medium: "Sedang", high: "Tinggi", critical: "Kritis" };
const confLabel: Record<Conf, string> = { signal: "Sinyal", circumstantial: "Tidak langsung", corroborated: "Dikuatkan", confirmed: "Terkonfirmasi" };
const statusLabel: Record<IncidentStatus, string> = { new: "Baru", investigating: "Diselidiki", resolved: "Selesai", false_positive: "Positif palsu", archived: "Diarsipkan" };
const sevOrder: Sev[] = ["critical", "high", "medium", "low", "info"];
const confOrder: Conf[] = ["confirmed", "corroborated", "circumstantial", "signal"];
const sevTone = (s: Sev) => (s === "high" || s === "critical" ? "critical" : s === "medium" ? "warning" : "");

function Badge({ children, tone = "" }: { children: React.ReactNode; tone?: string }) {
  return <span className={`severity ${tone}`}>{children}</span>;
}

function Distribution({ title, order, counts, label }: { title: string; order: string[]; counts: Record<string, number>; label: (k: string) => string }) {
  const total = order.reduce((n, key) => n + (counts[key] ?? 0), 0);
  return <div className="inv-dist">
    <strong>{title}</strong>
    <div className="inv-bar" role="img" aria-label={`${title}: ${order.map(k => `${label(k)} ${counts[k] ?? 0}`).join(", ")}`}>
      {order.map(k => (counts[k] ?? 0) > 0 && <span key={k} className={`seg seg-${k}`} style={{ flexGrow: counts[k] }} title={`${label(k)}: ${counts[k]}`} />)}
      {total === 0 && <span className="seg seg-empty" style={{ flexGrow: 1 }} />}
    </div>
    <small className="muted">{order.map(k => `${label(k)} ${counts[k] ?? 0}`).join(" · ")}</small>
  </div>;
}

function NoteForm({ placeholder, onSubmit, busy }: { placeholder: string; onSubmit: (text: string) => void; busy: boolean }) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const field = event.currentTarget.elements.namedItem("text") as HTMLInputElement;
    if (field.value.trim()) { onSubmit(field.value); field.value = ""; }
  }
  return <form className="filters" onSubmit={submit}>
    <label>Catatan<input name="text" maxLength={2000} placeholder={placeholder} aria-label={placeholder} /></label>
    <button disabled={busy} type="submit"><Plus size={15} />Tambah</button>
  </form>;
}

function Detail({ incident, data, action, busy }: { incident: Incident; data: Investigation; action: RunAction; busy: boolean }) {
  const processes = data.processes.filter(p => incident.entities.pids.includes(p.pid));
  const evidence = data.evidence.filter(e => incident.evidence_refs.includes(e.id));
  const closed = ["resolved", "false_positive", "archived"].includes(incident.status);
  const set = (status: IncidentStatus) => action({ kind: "incident_status", id: incident.id, status, note: null });
  return <article className="inv-detail" aria-label={`Insiden ${incident.id}`}>
    <header>
      <h3>{incident.id}</h3>
      <div className="inv-badges">
        <Badge tone={sevTone(incident.severity)}>Keparahan: {sevLabel[incident.severity]}</Badge>
        <Badge>Keyakinan: {confLabel[incident.confidence]}</Badge>
        <Badge>{statusLabel[incident.status]}</Badge>
      </div>
    </header>
    <p>{incident.summary}</p>
    <p className="panel-note">Keparahan menunjukkan potensi dampak. Keyakinan menunjukkan seberapa kuat bukti mendukung pengamatan. Keduanya dinilai terpisah, dan korelasi tidak pernah menaikkan keparahan.</p>
    <p className="muted">{timestamp(incident.first_observed)} → {timestamp(incident.last_observed)} · {incident.events_total} peristiwa ({incident.timeline.length} ditampilkan)</p>

    <h4>Mengapa peristiwa dikaitkan</h4>
    {incident.explanations.length ? <ul className="data-list">{incident.explanations.map((x, i) => <li key={`${x.rule}${i}`}>
      <span><Badge tone={x.kind === "direct" ? "" : "warning"}>{x.kind === "direct" ? "Langsung" : "Tidak langsung"}</Badge> {x.text}</span>
    </li>)}</ul> : <Empty>Pengamatan tunggal; tidak ada yang dikorelasikan.</Empty>}

    <h4>Linimasa (UTC lokal)</h4>
    <div className="table-wrap"><table className="inv-table">
      <caption className="sr-only">Linimasa peristiwa insiden {incident.id}</caption>
      <thead><tr><th scope="col">Waktu</th><th scope="col">Sumber</th><th scope="col">Pengamatan</th><th scope="col">Keparahan</th><th scope="col">Keyakinan</th></tr></thead>
      <tbody>{incident.timeline.map(e => <tr key={e.id}>
        <td>{timestamp(e.ts)}</td><td>{e.source}</td>
        <td>{e.summary}{e.why && <small className="muted"><br />Dikaitkan: {e.why}</small>}{e.flags.length > 0 && <small className="muted"><br />Catatan: {e.flags.join(", ")}</small>}</td>
        <td><Badge tone={sevTone(e.severity)}>{sevLabel[e.severity]}</Badge></td><td>{confLabel[e.confidence]}</td>
      </tr>)}</tbody>
    </table></div>

    {(incident.entities.pids.length > 0 || incident.entities.paths.length > 0) && <>
      <h4>Entitas terkait</h4>
      <Lines lines={[...incident.entities.pids.map(p => `PID ${p}`), ...incident.entities.executables.map(e => `Executable ${e}`), ...incident.entities.paths.map(p => `Berkas ${p}`)]} />
    </>}
    {processes.length > 0 && <>
      <h4>Metadata proses (baca saja)</h4>
      <ul className="data-list">{processes.map(p => <li key={p.pid}><div>
        <strong>PID {p.pid}</strong> {p.found ? `${p.comm ?? "?"} (induk ${p.ppid ?? "?"})` : "tidak berjalan"}
        {p.pid_reused && <Badge tone="warning">PID dipakai ulang</Badge>}
        <p className="muted">{p.exe ? `${p.exe}${p.exe_deleted ? " (dihapus)" : ""}` : "executable tidak terbaca"}{p.exe_mode ? ` · mode ${p.exe_mode}` : ""}{p.start_epoch ? ` · mulai ${timestamp(p.start_epoch)}` : ""}</p>
        {p.parents.length > 0 && <p className="muted">Induk: {p.parents.map(x => `${x.pid} ${x.comm}`).join(" ← ")}</p>}
        <p className="muted">{p.limitations.join(" ")}</p>
      </div></li>)}</ul>
    </>}
    {evidence.length > 0 && <>
      <h4>Bukti terkait</h4>
      <ul className="data-list">{evidence.map(e => <li key={e.id}><span><strong>{e.id}</strong> · {e.source} · <code>{e.sha256.slice(0, 16)}…</code></span><Badge tone={e.integrity === "ok" ? "" : "critical"}>{e.integrity === "ok" ? "Utuh" : e.integrity}</Badge></li>)}</ul>
    </>}

    <h4>Keterbatasan</h4><Lines lines={incident.limitations} />
    <h4>Tindakan defensif yang disarankan (tidak ada yang dijalankan otomatis)</h4><Lines lines={incident.recommended} />
    {incident.resolution && <p className="panel-note">Resolusi: {statusLabel[incident.resolution.status]} · {timestamp(incident.resolution.at)} · {incident.resolution.text || "tanpa catatan"}</p>}

    <h4>Catatan investigasi</h4>
    {incident.notes.length ? <ul className="data-list">{incident.notes.map((n, i) => <li key={i}><span>{n.text}</span><small className="muted">{timestamp(n.at)}</small></li>)}</ul> : <Empty>Belum ada catatan.</Empty>}
    <NoteForm placeholder="Tulis catatan investigasi" busy={busy} onSubmit={text => action({ kind: "incident_note", id: incident.id, text })} />

    <div className="inv-actions" role="group" aria-label="Tindakan insiden">
      {incident.status === "new" && <button disabled={busy} onClick={() => set("investigating")}>Mulai selidiki</button>}
      {!closed && <button disabled={busy} onClick={() => set("resolved")}>Tandai selesai</button>}
      {!closed && <button disabled={busy} onClick={() => set("false_positive")}>Positif palsu</button>}
      {closed && incident.status !== "archived" && <button disabled={busy} onClick={() => set("archived")}>Arsipkan</button>}
      {closed && <button disabled={busy} onClick={() => set("investigating")}>Buka kembali</button>}
      <button disabled={busy} onClick={() => action({ kind: "collect_evidence", incident: incident.id })}>Simpan bukti (metadata)</button>
    </div>
  </article>;
}

function Cases({ data, selected, action, busy }: { data: Investigation; selected: Incident | undefined; action: RunAction; busy: boolean }) {
  const [redact, setRedact] = useState(true);
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const field = event.currentTarget.elements.namedItem("title") as HTMLInputElement;
    if (field.value.trim()) { action({ kind: "case_create", title: field.value }); field.value = ""; }
  }
  return <Section title="Kasus investigasi" detail="Mengarsipkan kasus tidak menghapus insiden atau bukti.">
    <form className="filters" onSubmit={create}>
      <label>Judul kasus<input name="title" required maxLength={120} /></label>
      <button disabled={busy} type="submit"><Plus size={15} />Buat kasus</button>
    </form>
    <label className="inline-check"><input type="checkbox" checked={redact} onChange={e => setRedact(e.target.checked)} />Redaksi nama pengguna, jalur home, nama host, dan alamat IP pada laporan</label>
    {data.cases.length ? <ul className="data-list">{data.cases.map((c: CaseRow) => <li key={c.id}><div>
      <strong>{c.id}</strong> <Badge>{statusLabel[c.status]}</Badge> {c.title}
      <p className="muted">{c.incident_ids.length} insiden · {c.evidence_refs.length} bukti · diperbarui {timestamp(c.updated)}</p>
      {c.notes.slice(-2).map((n, i) => <p key={i} className="muted">Catatan: {n.text}</p>)}
      <div className="inv-actions">
        {selected && !c.incident_ids.includes(selected.id) && <button disabled={busy} onClick={() => action({ kind: "case_add_incident", case: c.id, incident: selected.id })}>Tambah {selected.id}</button>}
        {c.status !== "investigating" && c.status !== "archived" && c.status !== "resolved" && <button disabled={busy} onClick={() => action({ kind: "case_status", case: c.id, status: "investigating", note: null })}>Selidiki</button>}
        {!["resolved", "archived", "false_positive"].includes(c.status) && <button disabled={busy} onClick={() => action({ kind: "case_status", case: c.id, status: "resolved", note: null })}>Selesaikan</button>}
        {c.status !== "archived" && <button disabled={busy} onClick={() => action({ kind: "case_status", case: c.id, status: "archived", note: null })}>Arsipkan</button>}
        <button disabled={busy} onClick={() => action({ kind: "export_report", case: c.id, format: "html", redact })}><Download size={15} />Laporan HTML</button>
        <button disabled={busy} onClick={() => action({ kind: "export_report", case: c.id, format: "json", redact })}><Download size={15} />Laporan JSON</button>
      </div>
      <NoteForm placeholder={`Catatan untuk ${c.id}`} busy={busy} onSubmit={text => action({ kind: "case_note", case: c.id, text })} />
    </div></li>)}</ul> : <Empty>Belum ada kasus. Buat kasus untuk mengelompokkan insiden dan bukti, lalu ekspor laporan.</Empty>}
  </Section>;
}

export function InvestigationPage({ data, action, busy }: { data: Investigation; action: RunAction; busy: boolean }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState("all");
  const [source, setSource] = useState("all");
  const [selectedId, setSelectedId] = useState<string>();
  const [withAudit, setWithAudit] = useState(false);
  const sources = useMemo(() => [...new Set(data.incidents.flatMap(i => i.timeline.map(e => e.source)))].sort(), [data]);
  const visible = useMemo(() => data.incidents.filter(i =>
    (status === "all" || (status === "open" ? !["resolved", "false_positive", "archived"].includes(i.status) : i.status === status)) &&
    (severity === "all" || sevOrder.indexOf(i.severity) <= sevOrder.indexOf(severity as Sev)) &&
    (source === "all" || i.timeline.some(e => e.source === source)) &&
    (!query || `${i.id} ${i.summary} ${i.category}`.toLowerCase().includes(query.toLowerCase()))), [data, query, status, severity, source]);
  const selected = data.incidents.find(i => i.id === selectedId) ?? visible[0];
  const open = data.incident_total - (data.status.resolved ?? 0) - (data.status.false_positive ?? 0) - (data.status.archived ?? 0);
  return <>
    <p className="notice">Pusat Investigasi merangkum pengamatan lokal. Temuan bukan bukti malware atau penyusupan, tidak ada tindakan yang dijalankan otomatis, dan tidak ada data yang dikirim keluar perangkat. Hash bukti menunjukkan rekaman tidak berubah, bukan keaslian sumber.</p>
    <Section title="Ikhtisar" detail={`${data.incident_total} insiden · ${open} terbuka · diperbarui ${timestamp(data.generated)}`}
      right={<span className="inv-refresh">
        <label className="inline-check"><input type="checkbox" checked={withAudit} onChange={e => setWithAudit(e.target.checked)} />Sertakan audit konfigurasi (±3 detik)</label>
        <button className="primary" disabled={busy} onClick={() => action({ kind: "investigation_refresh", audit: withAudit })}><RefreshCw size={15} />Perbarui analisis</button>
      </span>}>
      <div className="inv-dists">
        <Distribution title="Keparahan" order={sevOrder} counts={data.severity} label={k => sevLabel[k as Sev]} />
        <Distribution title="Keyakinan" order={confOrder} counts={data.confidence} label={k => confLabel[k as Conf]} />
      </div>
      {data.notes.map(n => <p key={n} className="panel-note">{n}</p>)}
    </Section>
    <Section title="Insiden" detail={data.incident_total > data.incidents.length ? `Menampilkan ${data.incidents.length} dari ${data.incident_total}; gunakan CLI untuk daftar penuh.` : "Terbuka lebih dulu, lalu terbaru"}>
      <div className="filters" role="search">
        <label>Cari<input value={query} onChange={e => setQuery(e.target.value)} placeholder="ID, ringkasan, kategori" /></label>
        <label>Status<select value={status} onChange={e => setStatus(e.target.value)}>
          <option value="open">Terbuka</option><option value="all">Semua</option>
          {(Object.keys(statusLabel) as IncidentStatus[]).map(s => <option key={s} value={s}>{statusLabel[s]}</option>)}
        </select></label>
        <label>Keparahan minimum<select value={severity} onChange={e => setSeverity(e.target.value)}>
          <option value="all">Semua</option>{sevOrder.map(s => <option key={s} value={s}>{sevLabel[s]}</option>)}
        </select></label>
        <label>Sumber<select value={source} onChange={e => setSource(e.target.value)}>
          <option value="all">Semua</option>{sources.map(s => <option key={s} value={s}>{s}</option>)}
        </select></label>
      </div>
      {data.incidents.length === 0 ? <Empty>Belum ada insiden. Tekan “Perbarui analisis” untuk menurunkan insiden dari log peristiwa.</Empty> :
        visible.length === 0 ? <Empty>Tidak ada insiden yang cocok dengan filter.</Empty> :
        <div className="inv-grid">
          <ul className="inv-list" aria-label="Daftar insiden">{visible.map(i => <li key={i.id}>
            <button className={`inv-item ${selected?.id === i.id ? "active" : ""}`} aria-current={selected?.id === i.id} onClick={() => setSelectedId(i.id)}>
              <span className="inv-item-top"><strong>{i.id}</strong><Badge tone={sevTone(i.severity)}>{sevLabel[i.severity]}</Badge></span>
              <span className="inv-item-sum">{i.summary}</span>
              <small className="muted">{confLabel[i.confidence]} · {statusLabel[i.status]} · {timestamp(i.last_observed)}</small>
            </button>
          </li>)}</ul>
          {selected && <Detail incident={selected} data={data} action={action} busy={busy} />}
        </div>}
    </Section>
    <Cases data={data} selected={selected} action={action} busy={busy} />
    <Section title="Bukti" detail="Hanya metadata; isi berkas tidak pernah disalin. Verifikasi manifes lewat `sentinel evidence verify`.">
      {data.evidence.length ? <ul className="data-list">{data.evidence.map(e => <li key={e.id}>
        <span><strong>{e.id}</strong> · {e.source} · {e.subject}<br /><small className="muted">{timestamp(e.created)} · SHA-256 <code>{e.sha256.slice(0, 20)}…</code></small></span>
        <Badge tone={e.integrity === "ok" ? "" : "critical"}>{e.integrity === "ok" ? "Utuh" : e.integrity}</Badge>
      </li>)}</ul> : <Empty>Belum ada bukti yang dikumpulkan.</Empty>}
    </Section>
    <Section title="Jaringan" detail="Soket pada perangkat ini saja; tanpa pemindaian jarak jauh atau penyadapan lalu lintas.">
      {data.network ? <>
        <p className="muted">{data.network.listeners.length} listener · {data.network.exposed} di luar loopback · {data.network.unattributed} tanpa proses terlihat</p>
        <Lines lines={data.network.listeners.slice(0, 40).map(l => `${l.proto.padEnd(4)} ${String(l.port).padEnd(6)} ${l.scope.padEnd(17)} ${l.process ?? "(tidak terlihat)"}`)} />
        {data.network.changed_since_last.length > 0 && <p className="panel-note">Berubah sejak snapshot terakhir: {data.network.changed_since_last.join(", ")}</p>}
        <Lines lines={data.network.limitations} />
      </> : <Empty>Inventaris jaringan tidak tersedia.</Empty>}
    </Section>
    <Section title="Perbedaan integritas" detail="Perbandingan baseline dengan kondisi sekarang. Baseline tidak pernah diperbarui otomatis.">
      {data.integrity ? (data.integrity.differences.length ? <ul className="data-list">{data.integrity.differences.map(d => <li key={d.path}><div>
        <strong>{d.path}</strong> <Badge tone="warning">{d.kind}</Badge> <small className="muted">{d.changes.join(", ")}</small>
        <p className="muted">{d.assessment}{d.package ? ` · paket ${d.package}` : ""}{d.seen_before > 0 ? ` · tercatat ${d.seen_before}× sebelumnya` : ""}</p>
      </div></li>)}</ul> : <Empty>Tidak ada perbedaan terhadap baseline ({data.integrity.unavailable} entri tidak terbaca tanpa root).</Empty>) : <Empty>Baseline integritas tidak tersedia.</Empty>}
    </Section>
  </>;
}
