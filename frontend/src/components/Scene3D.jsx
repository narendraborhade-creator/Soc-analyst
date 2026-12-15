import React, { Suspense, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Stars, OrbitControls } from "@react-three/drei";

function RotatingCore() {
  const meshRef = useRef();

  useFrame((_, delta) => {
    if (meshRef.current) {
      meshRef.current.rotation.y += delta * 0.25;
      meshRef.current.rotation.x = Math.sin(Date.now() * 0.001) * 0.2;
    }
  });

  return (
    <mesh ref={meshRef}>
      <boxGeometry args={[2, 2, 2]} />
      <meshStandardMaterial
        color="#00f3ff"
        emissive="#00334d"
        emissiveIntensity={0.5}
        wireframe
        transparent
        opacity={0.85}
      />
    </mesh>
  );
}

class SceneErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) return null;
    return this.props.children;
  }
}

export default function Scene3D() {
  return (
    <SceneErrorBoundary>
      <Canvas camera={{ position: [0, 0, 6] }} dpr={[1, 2]}>
        <ambientLight intensity={0.4} />
        <pointLight position={[5, 5, 5]} color="#00f3ff" intensity={1} />
        <pointLight position={[-5, -5, 5]} color="#00bcd4" intensity={0.6} />
        <Suspense fallback={null}>
          <Stars radius={100} depth={50} count={400} factor={4} saturation={0} fade speed={1} />
          <OrbitControls makeDefault enableZoom={false} />
          <RotatingCore />
        </Suspense>
      </Canvas>
    </SceneErrorBoundary>
  );
}
