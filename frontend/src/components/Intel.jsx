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
      const r = await axios.get(`/api/intel/ip/${encodeURIComponent(ip.trim())}`);
      setResult(r.data);
    } catch (e) {
      setResult({ error: "Lookup failed. Check backend logs or API keys in backend/.env." });
    } finally {
      setLoading(false);
    }
  };

  const internal = result?.internal || {};
  const asset = internal.asset;
  const alerts = internal.alerts || [];
  const graphEntities = internal.graph_entities || [];

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        <input
          className="flex-1 px-3 py-2 rounded border border-neon-blue/30 bg-black/40 text-neon-blue outline-none focus:border-neon-blue"
          placeholder="IP address (public or private, e.g. 192.168.56.1, 10.0.0.10, 8.8.8.8)"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && check()}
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
        <div className="rounded-lg border border-neon-blue/20 p-4 bg-neon-panel/50 space-y-3">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <div className="text-xs uppercase tracking-widest text-neon-blue/80 font-bold">
              Intel for {result.indicator}
            </div>
            {result.classification && (
              <span
                className={`text-[10px] px-2 py-0.5 rounded border uppercase tracking-wider ${
                  result.is_private
                    ? "border-amber-400/40 text-amber-300 bg-amber-400/10"
                    : "border-neon-blue/40 text-neon-blue bg-neon-blue/10"
                }`}
              >
                {result.classification}
              </span>
            )}
          </div>

          <div className="text-xs text-neon-blue">Risk Score: {result.score ?? 0}/100</div>
          {result.note && <div className="text-xs text-neon-cyan/80">{result.note}</div>}
          {result.error && <div className="text-xs text-red-500">{result.error}</div>}

          {asset && (
            <div className="rounded border border-neon-blue/20 p-3 bg-black/30 space-y-1">
              <div className="text-[10px] uppercase tracking-widest text-neon-blue/60">
                Local Asset / Subnet Match ({asset.cidr})
              </div>
              <div className="text-xs font-bold text-neon-blue">
                {asset.name} — <span className="font-normal text-neon-cyan/80">{asset.role}</span>
              </div>
              <div className="text-[11px] text-neon-cyan/70 flex gap-4 flex-wrap">
                <span>zone: {asset.zone}</span>
                <span>owner: {asset.owner}</span>
                <span>criticality: {asset.criticality}</span>
              </div>
            </div>
          )}

          {result.internal && (
            <div className="rounded border border-neon-blue/20 p-3 bg-black/30 space-y-2">
              <div className="text-[10px] uppercase tracking-widest text-neon-blue/60">
                Internal Alerts ({alerts.length})
              </div>
              {alerts.length === 0 ? (
                <div className="text-xs text-neon-blue/50">No internal alerts reference this IP.</div>
              ) : (
                <div className="space-y-2">
                  {alerts.map((a, idx) => (
                    <div key={idx} className="rounded border border-neon-blue/15 p-2 bg-neon-dark/60 text-xs">
                      <div className="flex justify-between text-[10px] text-neon-cyan/70">
                        <span className="uppercase font-bold text-neon-blue">{a.severity}</span>
                        <span>{a.timestamp ? new Date(a.timestamp).toLocaleString() : ""}</span>
                      </div>
                      <div className="font-bold text-neon-blue">{a.description}</div>
                      <div className="text-[11px] text-neon-cyan/70">
                        agent: {a.agent} · {a.srcip || "?"} → {a.dstip || "?"}
                      </div>
                      {a.full_log && <div className="text-[10px] text-neon-blue/50 mt-1">{a.full_log}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {graphEntities.length > 0 && (
            <div className="rounded border border-neon-blue/20 p-3 bg-black/30 space-y-2">
              <div className="text-[10px] uppercase tracking-widest text-neon-blue/60">
                Connected Graph Entities ({graphEntities.length})
              </div>
              <div className="flex flex-wrap gap-2">
                {graphEntities.map((n, i) => (
                  <span
                    key={i}
                    className="text-[11px] px-2 py-0.5 rounded border border-neon-blue/30 bg-neon-blue/10 text-neon-blue"
                  >
                    {n.type}: {n.value}
                  </span>
                ))}
              </div>
            </div>
          )}

          {result.sources && Object.keys(result.sources).length > 0 && (
            <div className="rounded border border-neon-blue/20 p-3 bg-black/30">
              <div className="text-[10px] uppercase tracking-widest text-neon-blue/60 mb-1">
                External Threat Feeds
              </div>
              <pre className="text-[11px] text-neon-cyan/80 whitespace-pre-wrap break-all overflow-x-auto max-h-96">
                {JSON.stringify(result.sources, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
      <div className="text-[10px] text-neon-blue/40">
        Public IPs: AlienVault OTX · AbuseIPDB · VirusTotal + internal alerts. Private IPs: local asset map (backend/assets.json), OpenSearch alerts & Neo4j graph.
      </div>
    </div>
  );
}
