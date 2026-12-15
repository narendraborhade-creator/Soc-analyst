import { useState, useEffect } from "react";
import axios from "axios";

export default function Cases() {
  const [cases, setCases] = useState([]);
  const [newTitle, setNewTitle] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    axios
      .get("/api/cases")
      .then((r) => setCases(r.data || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const createCase = async () => {
    if (!newTitle.trim()) return;
    const r = await axios.post("/api/cases", null, { params: { title: newTitle } });
    setCases([r.data, ...cases]);
    setNewTitle("");
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        <input
          className="flex-1 px-3 py-2 rounded border border-neon-blue/30 bg-black/40 text-neon-blue outline-none focus:border-neon-blue"
          placeholder="New case title"
          value={newTitle}
          onChange={(e) => setNewTitle(e.target.value)}
        />
        <button
          onClick={createCase}
          className="px-4 py-2 rounded border border-neon-blue bg-neon-blue/10 text-neon-blue hover:bg-neon-blue/20"
        >
          Create
        </button>
      </div>
      {loading ? (
        <span className="text-xs text-neon-blue/60 animate-pulse-neon">loading…</span>
      ) : (
        <div className="space-y-2">
          {cases.length === 0 ? (
            <div className="text-xs text-neon-blue/50">No cases yet.</div>
          ) : (
            cases.map((c) => (
              <div
                key={c.id}
                className="rounded-lg border border-neon-blue/20 p-3 bg-neon-panel/50 flex items-center justify-between"
              >
                <div>
                  <div className="text-sm font-bold text-neon-blue">{c.title}</div>
                  <div className="text-xs text-neon-cyan/60">case #{c.id} · {c.status}</div>
                </div>
                <span className="text-xs text-neon-blue/60">{new Date(c.created_at).toLocaleString()}</span>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
