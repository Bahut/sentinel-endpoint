import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { EventRow, Protection, View } from "../src/api";

const signature: EventRow = {
  timestamp: 1800000000, category: "antivirus_signature", severity: "critical",
  evidence: { category: "antivirus_signature", signature: "Eicar-Test-Signature" },
};
const protection: Protection = {
  state: "offline", heartbeat: null, age_seconds: null, error: null, database_version: null, database_built: null,
  fanotify_mode: "configuration unavailable", fanotify_state: null, degraded: [],
};
const snapshot = { timestamp: 1800000000, graph_status: "PipeWire graph unavailable", observations: [{
  kind: "video device", evidence: "open device descriptor; streaming not established",
  pid: 123, executable: "/usr/bin/fixture", source: "/dev/video0", application_label: null, confidence: "high" as const, comm: "fixture",
}] };
const views = [
  { page: "overview", data: { protection, privacy: snapshot, performance: null, quarantine_count: 1, recent: [signature] } },
  { page: "antivirus", data: { protection, history: [signature], monitor: { watch: [], exclude: ["/home/f/skip"], quick_hours: 6, warnings: [] } } },
  { page: "privacy", data: { snapshot, trusted: ["/usr/bin/fixture"], history: [] } },
  { page: "network", data: {
    sockets: ["tcp LISTEN 0 16 127.0.0.1:4000 0.0.0.0:*", "tcp ESTAB 0 0 127.0.0.1:4000 127.0.0.1:4001"],
    socket_error: null, evidence: ["Fixture: tidak ada insiden."],
  } },
  { page: "audit", data: {
    notice: "Temuan adalah observasi konfigurasi, bukan bukti malware.", checked: ["port terbuka"],
    findings: [{ id: "fixture", risk: "medium" as const, title: "Fixture temuan", evidence: ["bukti fixture"], limitation: "batas fixture", recommendation: "saran fixture" }],
  } },
  { page: "investigation", data: {
    generated: 1800000000, incident_total: 2,
    severity: { high: 1, medium: 1 }, confidence: { confirmed: 1, circumstantial: 1 }, status: { new: 2 },
    incidents: [
      { id: "inc-fixture01", created: 1800000000, updated: 1800000000, first_observed: 1799999000, last_observed: 1799999900, category: "signature_detection",
        severity: "high" as const, confidence: "confirmed" as const, status: "new" as const, summary: "Signature Eicar-Test-Signature matched /home/fixture/eicar.txt (isolated)",
        events_total: 2, evidence_refs: ["evd-fixture1"],
        timeline: [
          { id: "ev-a", ts: 1799999000, source: "antivirus", category: "antivirus_signature", severity: "high" as const, confidence: "confirmed" as const, summary: "Signature matched <script>alert(1)</script>", flags: [], why: "Same quarantine ID q-fixture" },
          { id: "ev-b", ts: 1799999900, source: "quarantine", category: "quarantine_restored", severity: "low" as const, confidence: "confirmed" as const, summary: "quarantine restored q-fixture", flags: [], why: "Same quarantine ID q-fixture" },
        ],
        explanations: [{ rule: "quarantine_id", kind: "direct" as const, text: "Same quarantine ID q-fixture", events: ["ev-a", "ev-b"] }],
        limitations: ["An observation is not proof of compromise."], recommended: ["Review the quarantine list; nothing is done automatically."],
        notes: [{ at: 1800000000, text: "checked the source" }], resolution: null,
        entities: { pids: [4242], executables: ["/usr/bin/fixture"], paths: ["/home/fixture/eicar.txt"] } },
      { id: "inc-fixture02", created: 1800000000, updated: 1800000000, first_observed: 1799990000, last_observed: 1799990000, category: "suspicious_process",
        severity: "medium" as const, confidence: "circumstantial" as const, status: "new" as const, summary: "PID 77 runs a temporary executable",
        events_total: 1, evidence_refs: [], timeline: [], explanations: [], limitations: [], recommended: [], notes: [], resolution: null,
        entities: { pids: [], executables: [], paths: [] } },
    ],
    cases: [{ id: "case-fixture", created: 1800000000, updated: 1800000000, title: "Fixture case", status: "new" as const, incident_ids: [], evidence_refs: [], notes: [], resolution: null }],
    evidence: [{ id: "evd-fixture1", created: 1800000000, source: "incident", subject: "inc-fixture01", sha256: "a".repeat(64), bytes: 900, incident: "inc-fixture01", integrity: "ok" as const }],
    processes: [{ pid: 4242, found: true, comm: "fixture", ppid: 1, start_epoch: 1799999000, exe: "/usr/bin/fixture", exe_deleted: false, exe_owner: [0, 0] as [number, number], exe_mode: "755", parents: [], pid_reused: false, limitations: ["Fixture limitation."] }],
    network: { listeners: [{ key: "tcp/4000/loopback/x", proto: "tcp", port: 4000, scope: "loopback", process: "fixture (pid 1)" }], exposed: 0, unattributed: 0, changed_since_last: [], unstable: [], limitations: ["Fixture network limit."] },
    integrity: { total: 1, unavailable: 5, differences: [{ path: "/etc/fixture.conf", kind: "changed", changes: ["hash"], package: null, assessment: "unexplained", seen_before: 0 }] },
    notes: [],
  } },
  { page: "performance", data: {
    points: [1800000000, 1800000060].map((timestamp, index) => ({
      timestamp, cpu: index ? 25 : null, ram: 42, swap: null, disk_busy: null,
      disk_mbps: null, temperature: null, cpu_temperature: null, nvme_temperature: null, gpu_busy: null, gpu_mhz: null,
    })),
    battery: null, ac_online: null, gpu_runtime: null, rss: [], source: "fixture", limitation: null, smart: [], smart_error: "fixture: SMART tidak tersedia",
  } },
  { page: "diagnostics", data: { report: ["Analisis boot sebelumnya", "Keterbatasan: suhu GPU tidak tersedia."], incidents: [] } },
  { page: "quarantine", data: [{
    id: "q-fixture", signature: "Eicar-Test-Signature", sha256: "a".repeat(64), source: "/home/fixture/eicar.txt",
    timestamp: 1800000000, bytes: 68, disposition: "isolated",
  }] },
  { page: "events", data: [signature, { timestamp: 1800000060, category: "incident", severity: "warning", evidence: { category: "incident" } }] },
  { page: "settings", data: { health: ["sentinel.service inactive"], dependencies: ["ss: installed"], trusted: [] } },
] satisfies View[];

async function fixture(page: Page) {
  await page.addInitScript((records: View[]) => {
    const state = globalThis as typeof globalThis & {
      isTauri: boolean;
      __TAURI_INTERNALS__: object;
      __TAURI_EVENT_PLUGIN_INTERNALS__: object;
      testCalls: unknown[];
    };
    state.isTauri = true;
    state.testCalls = [];
    let callbackId = 0;
    state.__TAURI_INTERNALS__ = {
      transformCallback: () => ++callbackId,
      unregisterCallback: () => {},
      invoke: async (command: string, args: { page?: string; request?: { kind: string }; target?: string }) => {
        if (command.startsWith("plugin:event|")) return ++callbackId;
        if (command === "read_view") return records.find(record => record.page === args.page);
        state.testCalls.push({ command, request: args.request, target: args.target });
        if (command === "perform_action") return args.request?.kind === "delete" ? null : "Fixture: tindakan diproses";
        if (command === "check_update") return { state: "available", current: "0.8.0", release: { version: "9.9.9", tag: "v9.9.9",
          url: "https://github.com/Bahut/sentinel-endpoint/releases/tag/v9.9.9", notes: "Fixture release notes", assets: [] } };
        if (command === "scan_target") return { path: `/fixture/${args.target}`, complete: true,
          summary: { visited: 1, clean: 1, detections: 0, skipped: 0, errors: 0, truncated: false } };
        throw new Error(`Unexpected command ${command}`);
      },
    };
    state.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  }, views);
  await page.goto("/");
}

const nav = (page: Page, name: string) => page.getByRole("navigation").getByRole("button", {name, exact: true}).click();

test("all eleven views, missing metrics, and responsive navigation", async ({page}) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await fixture(page);
  await expect(page.getByText("Kolektor terputus").first()).toBeVisible();
  for (const [name, title] of [
    ["Antivirus", "Pemindaian manual"], ["Privasi", "Akses yang terlihat"], ["Jaringan", "Port listen"], ["Audit", "Temuan konfigurasi"], ["Investigasi", "Ikhtisar"],
    ["Performa", "Pemakaian sumber daya"], ["Diagnostik", "Laporan boot sebelumnya"],
    ["Karantina", "Berkas dalam karantina"], ["Log peristiwa", "Log peristiwa"], ["Pengaturan", "Preferensi GUI"],
  ] as const) {
    await nav(page, name);
    await expect(page.getByRole("heading", {name, level: 1})).toBeFocused();
    await expect(page.getByRole("heading", {name: title, level: 2})).toBeVisible();
    // Documentation only: synthetic fixture data, never a real host.
    const shots = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.SENTINEL_SHOT_DIR;
    if (shots) await page.screenshot({path: `${shots}/${name.toLowerCase().replace(/ /g, "-")}.png`});
  }
  await page.setViewportSize({width: 360, height: 720});
  await nav(page, "Performa");
  await expect(page.getByRole("img", {name: /Grafik historis/})).toBeVisible();
  await page.getByLabel("Rentang grafik").selectOption("7200");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(360);
  expect(errors).toEqual([]);
});

test("UI maps actions to typed IPC without sending path or confirmation for native selections", async ({page}) => {
  await fixture(page);
  await nav(page, "Antivirus");
  await page.getByRole("button", {name: "Pilih file"}).click();
  await expect(page.getByText("Pemindaian selesai · /fixture/file")).toBeVisible();
  await page.getByRole("button", {name: "Pilih direktori", exact: true}).click();
  await expect(page.getByText("Pemindaian selesai · /fixture/directory")).toBeVisible();
  await page.getByRole("button", {name: "Pindai penuh home"}).click();
  await expect(page.getByText("Pemindaian selesai · /fixture/home")).toBeVisible();
  await page.getByRole("button", {name: "+ Documents"}).click();
  await page.getByRole("button", {name: "Matikan pemindaian cepat"}).click();
  await nav(page, "Karantina");
  await page.getByRole("button", {name: "Pulihkan"}).click();
  await expect(page.getByRole("status")).toContainText("Fixture: tindakan diproses");
  await page.getByRole("button", {name: "Hapus", exact: true}).click();
  await expect(page.getByRole("button", {name: "Hapus", exact: true})).toBeEnabled();
  await nav(page, "Privasi");
  await page.getByRole("button", {name: "Hentikan proses"}).click();
  await page.getByRole("button", {name: "Hapus aturan"}).click();
  await page.getByRole("button", {name: "Tambah executable"}).click();
  await nav(page, "Jaringan");
  await page.getByLabel("IP sumber").fill("192.0.2.3");
  await page.getByLabel("Zona firewalld").fill("public");
  await page.getByRole("button", {name: "Tinjau aturan"}).click();
  await nav(page, "Log peristiwa");
  await page.getByLabel("Keparahan").selectOption("critical");
  await page.getByLabel("Cari bukti").fill("Eicar");
  await expect(page.getByText("1 dari 2 entri terbaca", {exact: false})).toBeVisible();
  await page.getByRole("button", {name: "Ekspor JSONL"}).click();
  const calls = await page.evaluate(() => (globalThis as typeof globalThis & {testCalls: unknown[]}).testCalls);
  expect(calls).toEqual([
    {command: "scan_target", target: "file"}, {command: "scan_target", target: "directory"}, {command: "scan_target", target: "home"},
    ...[
      {kind: "watch_standard", name: "Documents"}, {kind: "quick_scan", hours: null},
      {kind: "restore", id: "q-fixture"}, {kind: "delete", id: "q-fixture"},
      {kind: "stop_privacy", pid: 123, executable: "/usr/bin/fixture"},
      {kind: "untrust", executable: "/usr/bin/fixture"}, {kind: "trust"},
      {kind: "firewall", ip: "192.0.2.3", zone: "public", seconds: 300},
      {kind: "export", filter: {query: "Eicar", category: "", severity: "critical", from: null, until: null}},
    ].map(request => ({command: "perform_action", request})),
  ]);
});

test("Investigation Center escapes untrusted data, filters, and maps actions to typed IPC (fixture, not native Tauri)", async ({page}) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await fixture(page);
  await nav(page, "Investigasi");
  await expect(page.getByRole("heading", {name: "Ikhtisar", level: 2})).toBeVisible();
  // Untrusted event text is rendered as text, never as markup.
  await expect(page.getByText("Signature matched <script>alert(1)</script>")).toBeVisible();
  expect(await page.locator("article script").count()).toBe(0);
  await expect(page.getByText("Keparahan: Tinggi")).toBeVisible();
  await expect(page.getByText("Keyakinan: Terkonfirmasi")).toBeVisible();
  await expect(page.getByText("Langsung", {exact: true})).toBeVisible();
  await expect(page.getByText("Metadata proses (baca saja)")).toBeVisible();
  // Filtering and keyboard-accessible selection.
  const list = page.getByRole("list", {name: "Daftar insiden"});
  await page.getByLabel("Cari", {exact: true}).fill("temporary");
  await expect(list.getByRole("button", {name: /inc-fixture02/})).toBeVisible();
  await expect(list.getByRole("button", {name: /inc-fixture01/})).toHaveCount(0);
  await page.getByLabel("Cari", {exact: true}).fill("zzz-no-match");
  await expect(page.getByText("Tidak ada insiden yang cocok dengan filter.")).toBeVisible();
  await page.getByLabel("Cari", {exact: true}).fill("");
  await list.getByRole("button", {name: /inc-fixture02/}).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", {name: "inc-fixture02", level: 3})).toBeVisible();
  await list.getByRole("button", {name: /inc-fixture01/}).click();
  // Actions map to typed requests; no path or confirmation flag crosses the boundary.
  await page.getByRole("button", {name: "Mulai selidiki"}).click();
  await page.getByLabel("Tulis catatan investigasi").fill("diperiksa");
  await page.getByRole("button", {name: "Tambah"}).first().click();
  await page.getByRole("button", {name: "Simpan bukti (metadata)"}).click();
  await page.getByRole("button", {name: "Perbarui analisis"}).click();
  await page.getByLabel("Judul kasus").fill("Kasus uji");
  await page.getByRole("button", {name: "Buat kasus"}).click();
  await page.getByRole("button", {name: "Tambah inc-fixture01"}).click();
  await page.getByRole("button", {name: "Laporan HTML"}).click();
  const calls = await page.evaluate(() => (globalThis as typeof globalThis & {testCalls: {request: unknown}[]}).testCalls);
  expect(calls.map(c => c.request)).toEqual([
    {kind: "incident_status", id: "inc-fixture01", status: "investigating", note: null},
    {kind: "incident_note", id: "inc-fixture01", text: "diperiksa"},
    {kind: "collect_evidence", incident: "inc-fixture01"},
    {kind: "investigation_refresh", audit: false},
    {kind: "case_create", title: "Kasus uji"},
    {kind: "case_add_incident", case: "case-fixture", incident: "inc-fixture01"},
    {kind: "export_report", case: "case-fixture", format: "html", redact: true},
  ]);
  expect(errors).toEqual([]);
});

test("regular browser fails closed without showing invented telemetry", async ({page}) => {
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("akses backend lokal");
  await expect(page.getByText("Pemantauan aktif")).toHaveCount(0);
});

test("settings update card checks on demand, shows notes, and never downloads or installs", async ({page}) => {
  await fixture(page);
  await nav(page, "Pengaturan");
  await expect(page.getByText("Belum diperiksa.")).toBeVisible();
  expect(await page.evaluate(() => (globalThis as unknown as { testCalls: { command: string }[] }).testCalls.filter(call => call.command === "check_update").length)).toBe(0);
  await page.getByRole("button", {name: "Periksa pembaruan"}).click();
  await expect(page.getByText("Tersedia 9.9.9")).toBeVisible();
  await expect(page.getByText("Fixture release notes")).toBeVisible();
  await expect(page.getByText("Tidak ada yang diunduh atau dipasang.")).toBeVisible();
  const commands = await page.evaluate(() => (globalThis as unknown as { testCalls: { command: string }[] }).testCalls.map(call => call.command));
  expect(commands).toEqual(["check_update"]);
});

test("a watching collector is not shown as fully active when signatures or clamonacc are degraded", async ({page}) => {
  const beat = { engine: "clamd", engine_error: null, watched: 1, isolation_roots: 0, removable: 0, queued: 0, coverage_loss: 0, completed_scans: 1,
    detections: 0, last_scan_error: null, roots: [], exclusions: [], config_warnings: [], quick_scan: "idle", last_quick_scan: 0, quick_scan_files: 0, subdirs: 3, subdirs_truncated: true };
  const degraded = { ...protection, state: "watching" as const, heartbeat: beat, age_seconds: 3, database_version: 1, database_built: Math.floor(Date.now() / 1000) - 3600, fanotify_state: "active", degraded: ["Database signature berumur 200 jam (batas 72 jam); deteksi ancaman baru berkurang."] };
  const overview = (value: Protection) => ({ page: "overview" as const, data: { protection: value, privacy: snapshot, performance: null, quarantine_count: 0, recent: [] } });
  await page.addInitScript((records: View[]) => {
    const state = globalThis as typeof globalThis & { isTauri: boolean; __TAURI_INTERNALS__: object; __TAURI_EVENT_PLUGIN_INTERNALS__: object };
    state.isTauri = true;
    state.__TAURI_INTERNALS__ = { transformCallback: () => 1, unregisterCallback: () => {},
      invoke: async (command: string) => command.startsWith("plugin:event|") ? 1 : records[0] };
    state.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  }, [overview(degraded)] as View[]);
  await page.goto("/");
  await expect(page.getByText("Pemantauan terdegradasi").first()).toBeVisible();
  await expect(page.getByText("berumur 200 jam").first()).toBeVisible();
  await expect(page.getByText("Subdirektori dipantau").first()).toBeVisible();
  await expect(page.getByText("melebihi batas pemantauan").first()).toBeVisible();
  await expect(page.getByText("Pemantauan aktif")).toHaveCount(0);
});
