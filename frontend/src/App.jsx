import { useState, useEffect } from "react";
import axios from "axios";
import Scene3D from "./components/Scene3D";
import AlertCard from "./components/AlertCard";
import Cases from "./components/Cases";
import Intel from "./components/Intel";
import GraphView from "./components/GraphView";
import Playbooks from "./components/Playbooks";

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("all");

  useEffect(() => {
    const ctrl = new AbortController();
    axios
      .get("/api/alerts", { signal: ctrl.signal, params: { limit: 100 } })
      .then((r) => {
        setAlerts(r.data.alerts || []);
        setLoading(false);
      })
      .catch(() => setLoading(false));
    return () => ctrl.abort();
  }, []);

  const filtered =
    filter === "all"
      ? alerts
      : alerts.filter((a) => (a.severity || "").toLowerCase() === filter);

  const counts = {
    critical: alerts.filter((a) => a.severity === "critical").length,
    high: alerts.filter((a) => a.severity === "high").length,
    medium: alerts.filter((a) => a.severity === "medium").length,
    low: alerts.filter((a) => a.severity === "low").length,
  };

  const [view, setView] = useState("alerts");

  return (
    <div className="min-h-screen relative overflow-hidden">
      <div className="absolute inset-0 z-0 opacity-10 pointer-events-none">
        <Scene3D />
      </div>

      <header className="relative z-10 flex items-center justify-between px-6 py-4 border-b border-neon-blue/20 bg-neon-dark/80 backdrop-blur">
        <div className="flex items-center gap-2">
          <div className="w-3 h-3 rounded-full bg-neon-blue animate-pulse-neon" />
          <span className="text-lg font-bold tracking-widest text-neon-blue">SOC&nbsp;CORE</span>
        </div>
        <div className="flex gap-3 text-xs text-neon-blue/70">
          {["alerts", "cases", "intel", "graph", "playbooks"].map((v) => (
            <button
              key={v}
              onClick={() => setView(v)}
              className={`px-3 py-1 rounded border ${view === v ? "border-neon-blue bg-neon-blue/10" : "border-transparent"}`}
            >
              {v.toUpperCase()}
            </button>
          ))}
          {view === "alerts" && (
            <>
              <button
                onClick={() => setFilter("all")}
                className={`px-2 py-1 rounded border ${filter === "all" ? "border-neon-blue bg-neon-blue/10" : "border-transparent"}`}
              >
                ALL
              </button>
              {["critical", "high", "medium", "low"].map((s) => (
                <button
                  key={s}
                  onClick={() => setFilter(s)}
                  className={`px-2 py-1 rounded border text-[${sevColor(s)}] ${filter === s ? "bg-black/30" : ""}`}
                >
                  {s.toUpperCase()}
                </button>
              ))}
            </>
          )}
        </div>
      </header>

      <main className="relative z-10 px-6 py-6 max-w-7xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-6">
        {view === "alerts" && (
          <>
            {/* Stats */}
            <div className="lg:col-span-12 grid grid-cols-2 md:grid-cols-4 gap-4">
              {[
                { label: "TOTAL", value: alerts.length, color: "neon-blue" },
                { label: "CRITICAL", value: counts.critical, color: "red-500" },
                { label: "HIGH", value: counts.high, color: "orange-500" },
                { label: "MEDIUM", value: counts.medium, color: "amber-500" },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="rounded-lg border border-neon-blue/20 p-4 bg-neon-panel/50 backdrop-blur-sm shadow"
                >
                  <div className="text-xs uppercase tracking-widest text-neon-blue/60 mb-1">{stat.label}</div>
                  <div className="text-2xl font-bold text-neon-blue">{stat.value}</div>
                </div>
              ))}
            </div>

            {/* Alert list */}
            <div className="lg:col-span-12">
              <div className="flex items-end justify-between mb-4">
                <h2 className="text-lg font-bold text-neon-blue">Active alerts</h2>
                {loading && <span className="text-xs text-neon-blue/60 animate-pulse-neon">loading…</span>}
              </div>
              <div className="space-y-2">
                {filtered.length === 0 ? (
                  <div className="rounded-lg border border-neon-blue/20 p-6 bg-neon-panel/30 text-center text-neon-blue/50">
                    No alerts yet. Drop a Wazuh alerts.json into ./data and run `docker compose up`.
                  </div>
                ) : (
                  filtered.map((alert) => (
                    <AlertCard key={alert["@timestamp"] + Math.random()} alert={alert} />
                  ))
                )}
              </div>
            </div>
          </>
        )}
        {view === "cases" && (
          <div className="lg:col-span-12">
            <h2 className="text-lg font-bold text-neon-blue mb-4">Cases</h2>
            <Cases />
          </div>
        )}
        {view === "intel" && (
          <div className="lg:col-span-12">
            <h2 className="text-lg font-bold text-neon-blue mb-4">Threat Intel</h2>
            <Intel />
          </div>
        )}
        {view === "graph" && (
          <div className="lg:col-span-12">
            <h2 className="text-lg font-bold text-neon-blue mb-4">Graph Investigation</h2>
            <GraphView />
          </div>
        )}
        {view === "playbooks" && (
          <div className="lg:col-span-12">
            <h2 className="text-lg font-bold text-neon-blue mb-4">Playbooks</h2>
            <Playbooks />
          </div>
        )}
      </main>
    </div>
  );
}

function sevColor(s) {
  return { critical: "red-500", high: "orange-500", medium: "amber-500", low: "neon-blue" }[s] || "neon-blue";
}
