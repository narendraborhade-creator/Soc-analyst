import { useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Stars, OrbitControls, Text } from "@react-three/drei";
import * as THREE from "three";

export default function Scene3D() {
  const meshRef = useRef();
  const [time] = useState(Date.now());

  useFrame((state, delta) => {
    if (meshRef.current) {
      meshRef.current.rotation.y += 0.002;
      meshRef.current.rotation.x = Math.sin(Date.now() * 0.001) * 0.2;
    }
  });

  return (
    <Canvas camera={{ position: [0, 0, 6] }} shadows>
      <ambientLight intensity={0.4} />
      <pointLight position={[5, 5, 5]} color="#00f3ff" intensity={1} />
      <pointLight position={[-5, -5, 5]} color="#00bcd4" intensity={0.6} />
      <Stars radius={100} depth={50} count={400} factor={4} saturation={0} fadeSpeed={0} speed={1} />
      <OrbitControls makeDefault />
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
      <Text
        fontSize={0.9}
        color="#00f3ff"
        anchor-x="center"
        position={[0, 3, 0]}
        opacity={0.7}
      >
        SOC CORE
      </Text>
    </Canvas>
  );
}
