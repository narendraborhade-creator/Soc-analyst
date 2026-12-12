import { useState } from "react";
import axios from "axios";

export default function Intel() {
  const [ip, setIp] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const check = async () => {
    if (!ip.trim()) return;
    setLoading(true);
    try {
      const r = await axios.get(`/api/intel/ip/${encodeURIComponent(ip)}`);
      setResult(r.data);
    } catch (e) {
      setResult({ error: "Lookup failed. Set OTX/AbuseIPDB/VirusTotal keys in backend/.env" });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        <input
          className="flex-1 px-3 py-2 rounded border border-neon-blue/30 bg-black/40 text-neon-blue outline-none focus:border-neon-blue"
          placeholder="IP address"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
        />
        <button
          onClick={check}
          className="px-4 py-2 rounded border border-neon-blue bg-neon-blue/10 text-neon-blue hover:bg-neon-blue/20"
        >
          Enrich
        </button>
      </div>
      {loading && <span className="text-xs text-neon-blue/60 animate-pulse-neon">enriching…</span>}
      {result && (
        <div className="rounded-lg border border-neon-blue/20 p-4 bg-neon-panel/50">
          <div className="text-xs uppercase tracking-widest text-neon-blue/60 mb-2">
            Intel for {result.indicator}
          </div>
          <div className="text-xs text-neon-blue">Score: {result.score}/100</div>
          {result.error && <div className="text-xs text-red-500">{result.error}</div>}
          {result.sources && Object.keys(result.sources).length > 0 && (
            <div className="mt-2 text-[10px] text-neon-cyan/70 break-all">
              {JSON.stringify(result.sources, null, 2)}
            </div>
          )}
        </div>
      )}
      <div className="text-[10px] text-neon-blue/40">
        Free sources: AlienVault OTX · AbuseIPDB · VirusTotal. Add API keys to backend/.env.
      </div>
    </div>
  );
}
