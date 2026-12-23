import {
  AreaChart,
  Area,
  ResponsiveContainer,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import type { Snapshot } from "./transport";

export default function TrafficChart({
  series,
  packets,
}: {
  series: Snapshot["series"];
  packets: number;
}) {
  const graph =
    series.length > 1 ? series : [...series, { second: 1, packets: null }];
  const unavailable = series.every((point) => point.packets === null);
  return (
    <div
      className="chart"
      role="img"
      aria-label={
        unavailable
          ? "Packet counts unavailable"
          : "Observed packets per second, peak " +
            Math.max(...graph.map((x) => x.packets || 0))
      }
    >
      <ResponsiveContainer minWidth={0}>
        <AreaChart data={graph} margin={{ top: 12, left: 0, right: 14 }}>
          <defs>
            <linearGradient id="fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2ce1ba" stopOpacity={0.4} />
              <stop offset="100%" stopColor="#2ce1ba" stopOpacity={0.015} />
            </linearGradient>
          </defs>
          <CartesianGrid
            vertical={false}
            stroke="#253341"
            strokeDasharray="3 4"
          />
          <XAxis
            dataKey="second"
            minTickGap={28}
            tickLine={false}
            tickFormatter={(x) => x + "s"}
            axisLine={false}
          />
          <YAxis
            width={39}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip
            labelFormatter={(v) => v + "s"}
            contentStyle={{
              background: "#101d2b",
              borderColor: "#34465b",
              borderRadius: 8,
            }}
          />
          <Area
            dataKey="packets"
            isAnimationActive={false}
            stroke="#3de4be"
            fill="url(#fill)"
            strokeWidth={2.1}
            dot={series.length <= 12 ? { r: 2.5, fill: "#3de4be" } : false}
          />
        </AreaChart>
      </ResponsiveContainer>
      {(unavailable || !packets) && (
        <span className="waiting">
          {unavailable ? "Waiting for capture" : "Waiting for traffic"}
        </span>
      )}
    </div>
  );
}
