import { useState, useEffect, useRef } from "react";
import axios from "axios";
import * as THREE from "three";

const NODE_COLORS = {
  ip: "#ff00ff",
  domain: "#00ffff",
  user: "#ffff00",
  host: "#00ff00",
  file: "#ffaa00",
  email: "#aa00ff",
  default: "#00f3ff",
};

export default function GraphView() {
  const [root, setRoot] = useState("");
  const [graph, setGraph] = useState(null);
  const [loading, setLoading] = useState(false);
  const canvasRef = useRef(null);

  useEffect(() => {
    if (!canvasRef.current || !graph) return;
    const width = canvasRef.current.clientWidth || 600;
    const height = canvasRef.current.clientHeight || 384;
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x050a14, 0.02);
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100);
    camera.position.set(0, 0, 12);
    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({ canvas: canvasRef.current, antialias: true });
    } catch {
      return;
    }
    renderer.setSize(width, height);
    renderer.setPixelRatio(window.devicePixelRatio);

    const nodes = graph.nodes || [];
    const links = graph.relationships || [];
    const meshById = new Map();
    const group = new THREE.Group();
    scene.add(group);

    const geometry = new THREE.SphereGeometry(0.25, 16, 16);
    const lineMat = new THREE.LineBasicMaterial({ color: 0x00f3ff, transparent: true, opacity: 0.35 });

    nodes.forEach((n, i) => {
      const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2;
      const radius = 4;
      const mesh = new THREE.Mesh(
        geometry,
        new THREE.MeshBasicMaterial({ color: new THREE.Color(NODE_COLORS[n.type] || NODE_COLORS.default) })
      );
      mesh.position.set(Math.cos(angle) * radius, Math.sin(angle) * radius, 0);
      mesh.userId = n.value;
      group.add(mesh);
      meshById.set(n.value, mesh);
    });

    links.forEach((l) => {
      const a = meshById.get(l.source);
      const b = meshById.get(l.target);
      if (!a || !b) return;
      const pts = [a.position.clone(), b.position.clone()];
      const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), lineMat);
      group.add(line);
    });

    let animId;
    const animate = () => {
      group.rotation.y += 0.005;
      renderer.render(scene, camera);
      animId = requestAnimationFrame(animate);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      renderer.dispose();
    };
  }, [canvasRef, graph]);

  const lookup = async () => {
    if (!root.trim()) return;
    setLoading(true);
    try {
      const r = await axios.get(`/api/graph/neighborhood/${encodeURIComponent(root)}?hops=2`);
      setGraph(r.data);
    } catch (e) {
      setGraph({ error: "Graph lookup failed — is Neo4j running?" });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        <input
          className="flex-1 px-3 py-2 rounded border border-neon-blue/30 bg-black/40 text-neon-blue outline-none focus:border-neon-blue"
          placeholder="Entity value (IP, domain, user…)"
          value={root}
          onChange={(e) => setRoot(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && lookup()}
        />
        <button
          onClick={lookup}
          className="px-4 py-2 rounded border border-neon-blue bg-neon-blue/10 text-neon-blue hover:bg-neon-blue/20"
        >
          Pivot
        </button>
      </div>
      {loading && <span className="text-xs text-neon-blue/60 animate-pulse-neon">loading graph…</span>}
      {graph && graph.error && <div className="text-xs text-red-500">{graph.error}</div>}
      <div className="rounded-lg border border-neon-blue/20 bg-neon-panel/50 h-96 relative">
        {graph && !graph.error && graph.nodes && graph.nodes.length > 0 ? (
          <>
            <canvas ref={canvasRef} className="w-full h-full" />
            <div className="absolute top-2 left-2 text-xs text-neon-blue">
              {graph.nodes.length} entities · {graph.relationships.length} links
            </div>
          </>
        ) : graph && !graph.error ? (
          <div className="flex h-full items-center justify-center text-xs text-neon-blue/50">
            No graph entities found for &ldquo;{graph.root}&rdquo;.
          </div>
        ) : (
          <div className="flex h-full items-center justify-center text-xs text-neon-blue/50">
            Enter an entity and press Pivot to explore the graph
          </div>
        )}
      </div>
      <div className="text-[10px] text-neon-blue/40">
        Colors: ip=magenta domain=cyan user=yellow host=green file=orange email=purple
      </div>
    </div>
  );
}
