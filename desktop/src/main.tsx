import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Activity, Archive, Bug, Camera, ClipboardList, FileSearch, Gauge, LayoutDashboard,
  ListChecks, Network, RefreshCw, Settings, ShieldCheck,
} from "lucide-react";
import { performAction, readView, scanTarget } from "./api";
import type { Action, Page, ScanResult, ScanSummary, Target, View } from "./api";
import { Empty, EventList, Lines, Section } from "./components";
import { Antivirus, Overview, PerformancePage } from "./pages";
import { InvestigationPage } from "./investigation";
import { AuditPage, EventsPage, NetworkPage, PrivacyPage, QuarantinePage, Trusted, UpdateCard } from "./operations";
import emblem from "../src-tauri/icons/icon.svg";
import manifest from "../package.json";
import "./style.css";

const nav = [
  { id: "overview", text: "Ringkasan", info: "Kondisi proteksi dan bukti terbaru pada perangkat ini.", icon: LayoutDashboard, group: "Proteksi" },
  { id: "antivirus", text: "Antivirus", info: "Pemindaian lokal, tanda tangan, dan cakupan ClamAV.", icon: ShieldCheck, group: "Proteksi" },
  { id: "privacy", text: "Privasi", info: "Akses kamera, audio, dan layar yang dapat diamati.", icon: Camera, group: "Proteksi" },
  { id: "network", text: "Jaringan", info: "Socket, listener, atribusi proses, dan bukti insiden lokal.", icon: Network, group: "Proteksi" },
  { id: "audit", text: "Audit", info: "Konfigurasi keamanan: port, izin, PATH, startup, dan integritas. Baca saja.", icon: ListChecks, group: "Proteksi" },
  { id: "investigation", text: "Investigasi", info: "Insiden, linimasa, bukti, dan kasus. Baca saja; tanpa tindakan otomatis.", icon: FileSearch, group: "Proteksi" },
  { id: "performance", text: "Performa", info: "Telemetri nyata dari kolektor sesi dan sampler sistem.", icon: Gauge, group: "Sistem" },
  { id: "diagnostics", text: "Diagnostik", info: "Bukti boot sebelumnya, hipotesis, serta batas diagnosis.", icon: Activity, group: "Sistem" },
  { id: "quarantine", text: "Karantina", info: "Berkas yang disimpan beserta identitas dan tindakan pemulihan.", icon: Archive, group: "Catatan" },
  { id: "events", text: "Log peristiwa", info: "Telusuri bukti lokal dan ekspor hasil yang terpilih.", icon: ClipboardList, group: "Catatan" },
  { id: "settings", text: "Pengaturan", info: "Preferensi GUI, cakupan, dan kesehatan layanan.", icon: Settings, group: "Catatan" },
] as const;
const groups = ["Proteksi", "Sistem", "Catatan"] as const;
const interval: Partial<Record<Page, number>> = { overview: 60000, antivirus: 60000, privacy: 60000, network: 60000, performance: 60000 };
const reactsTo: Partial<Record<Page, string[]>> = {
  overview: ["telemetry.jsonl", "events.jsonl"],
  antivirus: ["events.jsonl"],
  privacy: ["trusted-apps.txt", "events.jsonl"],
  diagnostics: ["events.jsonl"],
  quarantine: ["events.jsonl"],
  performance: ["telemetry.jsonl"],
  events: ["events.jsonl"],
  investigation: ["investigation-incidents.json", "investigation-cases.json", "events.jsonl"],
};

function useView(page: Page, revision: number, auto: boolean) {
  const [view, setView] = useState<View>();
  const [error, setError] = useState<{ page: Page; message: string }>();
  useEffect(() => {
    let disposed = false;
    let running = false;
    let last = 0;
    let pending: number | undefined;
    let unlisten: (() => void) | undefined;
    async function load(force = false) {
      if (disposed || running || (!force && (document.hidden || !document.hasFocus() || Date.now() - last < 15000))) return;
      running = true;
      try {
        const response = await readView(page);
        if (!disposed) { setView(response); setError(undefined); }
      } catch (error) {
        if (!disposed) setError({ page, message: error instanceof Error ? error.message : String(error) });
      } finally {
        running = false;
        last = Date.now();
      }
    }
    function refresh() {
      if (pending !== undefined) return;
      pending = window.setTimeout(() => { pending = undefined; void load(); }, 400);
    }
    if (isTauri()) {
      void load(true);
      if (auto && reactsTo[page]) void listen<string>("sentinel-data", event => {
        if (reactsTo[page]?.includes(event.payload)) refresh();
      }).then(stop => { if (disposed) stop(); else unlisten = stop; }).catch(() => {});
    } else {
      setError({ page, message: "Buka aplikasi SENTINEL desktop untuk mengakses backend lokal." });
    }
    const ms = interval[page];
    const timer = ms && auto && isTauri() ? window.setInterval(refresh, ms) : undefined;
    if (auto && isTauri()) {
      window.addEventListener("focus", refresh);
      document.addEventListener("visibilitychange", refresh);
    }
    return () => {
      disposed = true;
      window.clearTimeout(pending);
      window.clearInterval(timer);
      unlisten?.();
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [page, revision, auto]);
  return [view?.page === page ? view : undefined, error?.page === page ? error.message : undefined] as const;
}

function preference(name: string, initial: boolean) {
  const stored = localStorage.getItem(`sentinel:${name}`);
  return stored === null ? initial : stored === "true";
}

function App() {
  const [page, setPage] = useState<Page>("overview");
  const [revision, setRevision] = useState(0);
  const [auto, setAuto] = useState(() => preference("refresh", true));
  const [notifications, setNotifications] = useState(() => preference("notifications", true));
  const [unread, setUnread] = useState(false);
  const [view, error] = useView(page, revision, auto);
  const [actionBusy, setActionBusy] = useState(false);
  const [scanBusy, setScanBusy] = useState(false);
  const [progress, setProgress] = useState<ScanSummary | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [notice, setNotice] = useState<{ text: string; error?: boolean }>();
  const heading = useRef<HTMLHeadingElement>(null);
  const active = nav.find(item => item.id === page) ?? nav[0];
  const busy = actionBusy || scanBusy;
  const refresh = () => setRevision(old => old + 1);

  useEffect(() => {
    if (!notifications || page === "events" || !isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void listen<string>("sentinel-data", event => {
      if (!disposed && event.payload === "events.jsonl") setUnread(true);
    }).then(stop => { if (disposed) stop(); else unlisten = stop; }).catch(() => {});
    return () => { disposed = true; unlisten?.(); };
  }, [notifications, page]);

  function navigate(target: Page) {
    setPage(target);
    if (target === "events") setUnread(false);
    requestAnimationFrame(() => heading.current?.focus());
  }

  async function action(request: Action) {
    if (busy) return;
    setActionBusy(true);
    setNotice(undefined);
    try {
      const text = await performAction(request);
      if (text) { setNotice({text}); refresh(); }
    } catch (error) {
      setNotice({text: String(error), error: true});
    } finally { setActionBusy(false); }
  }

  async function start(target: Target) {
    if (busy) return;
    setScanBusy(true);
    setProgress(null);
    setResult(null);
    setNotice(undefined);
    try { setResult(await scanTarget(target, setProgress)); refresh(); }
    catch (error) { setNotice({ text: String(error), error: true }); }
    finally { setScanBusy(false); setProgress(null); }
  }

  function content() {
    switch (view?.page) {
      case "overview": return <Overview data={view.data} />;
      case "antivirus": return <Antivirus data={view.data} busy={busy} progress={progress} result={result} start={start} action={action} />;
      case "privacy": return <PrivacyPage data={view.data} action={action} busy={busy} />;
      case "network": return <NetworkPage data={view.data} action={action} busy={busy} />;
      case "audit": return <AuditPage data={view.data} />;
      case "investigation": return <InvestigationPage data={view.data} action={action} busy={busy} />;
      case "performance": return <PerformancePage data={view.data} />;
      case "diagnostics": return <>
        <Section title="Laporan boot sebelumnya" detail="Hipotesis berperingkat, korelasi, dan keterbatasan dari backend Rust">
          <Lines lines={view.data.report} />
        </Section>
        <Section title="Riwayat shutdown dan insiden performa"><EventList rows={view.data.incidents} /></Section>
      </>;
      case "quarantine": return <QuarantinePage entries={view.data} action={action} busy={busy} />;
      case "events": return <EventsPage rows={view.data} action={action} busy={busy} />;
      case "settings": return <>
        <Section title="Preferensi GUI" detail="Pilihan ini hanya berlaku untuk jendela desktop. Konfigurasi layanan tetap dikelola systemd.">
          <div className="preferences">
            <label><input type="checkbox" checked={auto} onChange={event => { setAuto(event.target.checked); localStorage.setItem("sentinel:refresh", String(event.target.checked)); }} />Muat ulang otomatis saat jendela aktif</label>
            <label><input type="checkbox" checked={notifications} onChange={event => {
              setNotifications(event.target.checked); setUnread(false);
              localStorage.setItem("sentinel:notifications", String(event.target.checked));
            }} />Tandai log baru di navigasi</label>
          </div>
        </Section>
        <Trusted entries={view.data.trusted} action={action} busy={busy} />
        <UpdateCard version={manifest.version} />
        <Section title="Konfigurasi pemantauan dan status layanan"><Lines lines={view.data.health} /></Section>
        <Section title="Dependensi dan aplikasi" detail={`SENTINEL Desktop ${manifest.version} · Tauri 2`}>
          <Lines lines={view.data.dependencies} />
        </Section>
      </>;
      default: return <Section title={error ? "Data belum tersedia" : "Memuat data lokal"}>
        <Empty>{error ? "Gunakan Muat ulang untuk mencoba lagi." : "Menunggu respons backend SENTINEL…"}</Empty>
      </Section>;
    }
  }

  return <div className="shell">
    <a className="skip" href="#main">Lewati navigasi</a>
    <aside aria-label="Panel navigasi">
      <div className="brand"><img src={emblem} alt="" width={40} height={40} />
        <div><strong>SENTINEL</strong><small>Endpoint monitor</small></div></div>
      <nav aria-label="Halaman">
        {groups.map(group => <div className="nav-group" key={group}><p>{group}</p>
          {nav.filter(item => item.group === group).map(({ id, text, icon: Icon }) =>
            <button key={id} aria-current={page === id ? "page" : undefined} onClick={() => navigate(id)}>
              <Icon size={17} aria-hidden="true" />{text}{id === "events" && unread && <span className="new-log" aria-label="Log baru" />}
            </button>)}
        </div>)}
      </nav>
      <div className="side-foot"><span className="local-dot" />Data perangkat lokal <small>v{manifest.version}</small></div>
    </aside>
    <main id="main">
      <header className="topline">
        <span className="crumb"><FileSearch size={15} aria-hidden="true" />{active.group} / {active.text}</span>
        <button onClick={refresh}><RefreshCw size={15} aria-hidden="true" />Muat ulang</button>
      </header>
      <div className="main-content">
        <header className="page-title"><div><h1 tabIndex={-1} ref={heading}>{active.text}</h1><p>{active.info}</p></div></header>
        {error && <p className="notice warning" role="alert"><Bug size={17} />{error}{view && " · Menampilkan data terakhir."}</p>}
        {notice && <p role={notice.error ? "alert" : "status"} className={`notice ${notice.error ? "critical" : "good"}`}>{notice.text}</p>}
        {scanBusy && page !== "antivirus" && <p className="notice" role="status">Pemindaian manual sedang berjalan.</p>}
        {content()}
      </div>
    </main>
  </div>;
}

createRoot(document.getElementById("root")!).render(<App />);
