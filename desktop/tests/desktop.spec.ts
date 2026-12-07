import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { EventRow, Protection, View } from "../src/api";

const signature: EventRow = {
  timestamp: 1800000000, category: "antivirus_signature", severity: "critical",
  evidence: { category: "antivirus_signature", signature: "Eicar-Test-Signature" },
};
const protection: Protection = {
  state: "offline", heartbeat: null, age_seconds: null, error: null, database_version: null, database_built: null,
  fanotify_mode: "configuration unavailable", fanotify_state: null,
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

test("all ten views, missing metrics, and responsive navigation", async ({page}) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await fixture(page);
  await expect(page.getByText("Kolektor terputus").first()).toBeVisible();
  for (const [name, title] of [
    ["Antivirus", "Pemindaian manual"], ["Privasi", "Akses yang terlihat"], ["Jaringan", "Port listen"], ["Audit", "Temuan konfigurasi"],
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

test("regular browser fails closed without showing invented telemetry", async ({page}) => {
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("akses backend lokal");
  await expect(page.getByText("Pemantauan aktif")).toHaveCount(0);
});
