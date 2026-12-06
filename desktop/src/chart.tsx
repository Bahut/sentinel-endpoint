import { useEffect, useRef, useState } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import type { Point } from "./api";
import { Empty, Section, timestamp } from "./components";

const metrics = [
  { key: "cpu", name: "CPU", color: "#59dfae" },
  { key: "ram", name: "RAM", color: "#86a9f3" },
  { key: "swap", name: "Swap", color: "#f2bf78" },
  { key: "disk_busy", name: "Disk", color: "#c7a6ee" },
] as const;

export function Chart({ points, source }: { points: Point[]; source: string }) {
  const container = useRef<HTMLDivElement>(null);
  const [period, setPeriod] = useState(1800);
  const [hover, setHover] = useState<Point | undefined>();
  const last = points.at(-1)?.timestamp;
  const available = last !== undefined && points.some(point =>
    point.timestamp >= last - period && metrics.some(metric => point[metric.key] !== null));
  useEffect(() => {
    const target = container.current;
    if (!target || last === undefined || !available) return;
    const selected = points.filter(point => point.timestamp >= last - period);
    const datasets: uPlot.AlignedData = [
      selected.map(p => p.timestamp),
      ...metrics.map(metric => selected.map(p => p[metric.key])),
    ];
    const axis = { stroke: "#8fa6b7", grid: { stroke: "#253443", width: 1 }, ticks: { stroke: "#253443" } };
    const plot = new uPlot({
      width: Math.max(1, target.clientWidth), height: 240, axes: [axis, { ...axis, size: 46 }],
      scales: { y: { range: [0, 100] } }, legend: { show: false }, series: [{}, ...metrics.map(metric => ({
        label: metric.name, stroke: metric.color, width: 1.75, spanGaps: false,
      }))],
      hooks: { setCursor: [chart => {
        const index = chart.cursor.idx;
        setHover(index == null ? undefined : selected[index]);
      }] },
    }, datasets, target);
    const observer = new ResizeObserver(() => plot.setSize({ width: Math.max(1, target.clientWidth), height: 240 }));
    observer.observe(target);
    return () => { observer.disconnect(); plot.destroy(); };
  }, [last, points, period, available]);
  const current = hover && last !== undefined && hover.timestamp >= last - period ? hover : points.at(-1);
  return <Section title="Pemakaian sumber daya" detail={`Riwayat boot ini · ${source}`}
    right={<select aria-label="Rentang grafik" value={period} onChange={event => { setHover(undefined); setPeriod(Number(event.target.value)); }}>
      <option value={1800}>30 menit</option><option value={3600}>1 jam</option><option value={7200}>2 jam</option>
    </select>}>
    {available ? <div ref={container} className="chart" role="img" aria-label="Grafik historis CPU, RAM, swap, dan kesibukan disk dalam persen" /> :
      <Empty>Belum ada pengukuran dalam rentang ini.</Empty>}
    <div className="chart-labels">{metrics.map(metric => {
      const value = current?.[metric.key];
      return <span key={metric.key} className={`series-${metric.key}`}>
        {metric.name} <b>{value == null ? "—" : `${value.toFixed(1)}%`}</b>
      </span>;
    })}<small>{current ? timestamp(current.timestamp) : "Menunggu sampel"}</small></div>
  </Section>;
}
