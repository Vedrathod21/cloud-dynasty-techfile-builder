import React, { useEffect, useState } from "react";

interface CloudDynastyEmblemProps {
  className?: string;
  size?: number;
  animated?: boolean;
}

/**
 * Original geometric Cloud Dynasty emblem:
 * A sovereign octagonal prism centered above a celestial horizon arc,
 * framed by an ultra-thin rotating meridian ring.
 */
export function CloudDynastyEmblem({
  className = "",
  size = 24,
  animated = true,
}: CloudDynastyEmblemProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      {/* Outer celestial meridian ring */}
      <g className={animated ? "cd-emblem-orbit" : undefined}>
        <circle
          cx="20"
          cy="20"
          r="17.5"
          stroke="currentColor"
          strokeOpacity="0.28"
          strokeWidth="0.9"
          strokeDasharray="18 6 4 6"
        />
      </g>

      {/* Sovereign horizon arc */}
      <path
        d="M7.5 24.5C11.2 21.6 15.4 20.2 20 20.2C24.6 20.2 28.8 21.6 32.5 24.5"
        stroke="currentColor"
        strokeOpacity="0.7"
        strokeWidth="1.15"
        strokeLinecap="round"
      />
      <path
        d="M11 28.2C13.8 26.7 16.8 26 20 26C23.2 26 26.2 26.7 29 28.2"
        stroke="#C8A96B"
        strokeOpacity="0.85"
        strokeWidth="0.95"
        strokeLinecap="round"
      />

      {/* Sovereign crown-prism diamond */}
      <path
        d="M20 6.5L26.8 14.2L20 22L13.2 14.2L20 6.5Z"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />

      {/* Inner zenith axis */}
      <path
        d="M20 6.5V22"
        stroke="#C8A96B"
        strokeOpacity="0.9"
        strokeWidth="0.9"
      />
      <circle cx="20" cy="14.2" r="1.4" fill="#C8A96B" />
    </svg>
  );
}

/**
 * Refined celestial scroll progress indicator pinned along the top viewport edge.
 */
export function CelestialScrollProgress() {
  const [progress, setProgress] = useState(0);

  useEffect(() => {
    const update = () => {
      const doc = document.documentElement;
      const scrollable = doc.scrollHeight - doc.clientHeight;
      if (scrollable <= 0) {
        setProgress(0);
        return;
      }
      setProgress(Math.min(1, Math.max(0, window.scrollY / scrollable)));
    };
    update();
    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update, { passive: true });
    return () => {
      window.removeEventListener("scroll", update);
      window.removeEventListener("resize", update);
    };
  }, []);

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed top-0 left-0 z-50 h-[2px] w-full bg-transparent"
    >
      <div
        className="h-full origin-left"
        style={{
          transform: `scaleX(${progress})`,
          background:
            "linear-gradient(90deg, #315D91 0%, #AAB7C8 48%, #C8A96B 100%)",
        }}
      />
    </div>
  );
}
