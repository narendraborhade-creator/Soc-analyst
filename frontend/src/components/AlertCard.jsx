const SEVERITY_STYLE = {
  critical: "text-red-500 border-red-500/30 animate-pulse-neon",
  high: "text-orange-500 border-orange-500/30",
  medium: "text-amber-500 border-amber-500/30",
  low: "text-neon-blue border-neon-blue/30",
};

export default function AlertCard({ alert }) {
  const sev = (alert.severity || "low").toLowerCase();
  const style = SEVERITY_STYLE[sev] || SEVERITY_STYLE.low;
  const rule = alert.rule || {};
  const agent = alert.agent || {};

  return (
    <article className={`rounded-lg border p-4 mb-3 shadow ${style} bg-neon-panel/50 backdrop-blur-sm`}>
      <div className="flex items-start justify-between gap-2 mb-1">
        <span className="text-xs font-bold uppercase tracking-widest">{sev}</span>
        <span className="text-xs opacity-60">{new Date(alert["@timestamp"] || Date.now()).toLocaleString()}</span>
      </div>
      <h3 className="text-sm font-bold text-neon-blue mb-1">{rule.description || alert.title || "Untitled alert"}</h3>
      <div className="text-xs text-neon-cyan/70 mb-2">
        <span className="mr-3">source: {alert.source}</span>
        <span className="mr-3">agent: {agent.name || "n/a"}</span>
        <span>rule: {rule.id || "n/a"}</span>
        <span className="ml-2">ML: {Math.round((alert.ml_triage_score || alert.triage_score || 0) * 10) / 10}/100</span>
      </div>
      {alert.detection && alert.detection.length > 0 && (
        <div className="flex gap-1 mb-2">
          {alert.detection.map((d, i) => (
            <span
              key={i}
              className="text-[10px] px-2 py-0.5 rounded border border-neon-blue/40 text-neon-blue/80 bg-neon-blue/10"
            >
              {d}
            </span>
          ))}
        </div>
      )}
      {alert.full_log && (
        <pre className="text-[10px] text-neon-blue/60 break-all">{alert.full_log}</pre>
      )}
    </article>
  );
}
