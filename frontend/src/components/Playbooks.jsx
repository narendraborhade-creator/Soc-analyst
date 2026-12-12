import { useState, useEffect } from "react";
import axios from "axios";

export default function Playbooks() {
  const [playbooks, setPlaybooks] = useState([]);
  const [runs, setRuns] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      axios.get("/api/playbooks").then((r) => setPlaybooks(r.data || [])),
      axios.get("/api/playbook-runs").then((r) => setRuns(r.data || [])),
    ]).finally(() => setLoading(false));
  }, []);

  const run = async (pb) => {
    const alertId = prompt("Alert ID to run against (or leave blank):");
    const r = await axios.post(
      `/api/playbooks/${pb.id}/run`,
      { alert_id: alertId ? Number(alertId) : null, description: pb.name },
      { params: { auto_approve: false } }
    );
    setRuns([
      { id: "new", playbook_id: pb.id, created_at: new Date().toISOString(), results: r.data.results },
      ...runs,
    ]);
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        <input
          className="flex-1 px-3 py-2 rounded border border-neon-blue/30 bg-black/40 text-neon-blue outline-none focus:border-neon-blue"
          placeholder="Filter playbooks…"
        />
      </div>
      {loading ? (
        <span className="text-xs text-neon-blue/60 animate-pulse-neon">loading…</span>
      ) : (
        <div className="space-y-2">
          {playbooks.length === 0 ? (
            <div className="text-xs text-neon-blue/50">No playbooks defined.</div>
          ) : (
            playbooks.map((pb) => (
              <div
                key={pb.id}
                className="rounded-lg border border-neon-blue/20 p-3 bg-neon-panel/50 flex items-center justify-between"
              >
                <div>
                  <div className="text-sm font-bold text-neon-blue">{pb.name}</div>
                  <div className="text-xs text-neon-cyan/60">{pb.description}</div>
                  {pb.requires_approval && (
                    <span className="text-[10px] px-2 py-0.5 rounded border border-red-500/30 text-red-500 ml-2">
                      approval required
                    </span>
                  )}
                </div>
                <button
                  onClick={() => run(pb)}
                  className="px-4 py-2 rounded border border-neon-blue bg-neon-blue/10 text-neon-blue hover:bg-neon-blue/20"
                >
                  Run
                </button>
              </div>
            ))
          )}
        </div>
      )}
      <div className="border-t border-neon-blue/20 pt-4">
        <h3 className="text-xs uppercase tracking-widest text-neon-blue/60 mb-2">Run history</h3>
        <div className="space-y-2">
          {runs.length === 0 ? (
            <div className="text-xs text-neon-blue/50">No runs yet.</div>
          ) : (
            runs.map((run) => (
              <div key={run.id} className="rounded border border-neon-blue/20 p-3 bg-black/30 text-xs">
                <div className="text-neon-blue font-bold">{run.playbook_id}</div>
                <div className="text-neon-cyan/60">{new Date(run.created_at).toLocaleString()}</div>
                <div className="mt-1 space-y-1">
                  {run.results.map((s, i) => (
                    <div key={i} className="flex justify-between text-[10px]">
                      <span className="text-neon-blue/60">{s.step} ({s.action})</span>
                      <span
                        className={`text-[10px] ${s.status === "ok" ? "text-green-400" : s.status === "pending_approval" ? "text-amber-400" : "text-red-400"}`}
                      >
                        {s.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
