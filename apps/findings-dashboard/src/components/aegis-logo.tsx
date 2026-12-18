import { useId } from "react";

interface AegisLogoProps {
  size?: number;
  className?: string;
}

/**
 * Aegis mark: a faceted shield whose inner "A" reads as two data routes
 * meeting at one node, with a dashed scan line across it.
 */
export function AegisLogo({ size = 32, className }: AegisLogoProps) {
  const uid = useId().replace(/:/g, "");
  const shield = `aegis-shield-${uid}`;
  const facet = `aegis-facet-${uid}`;
  const glow = `aegis-glow-${uid}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      role="img"
      aria-label="Aegis"
    >
      <defs>
        <linearGradient id={shield} x1="10" y1="4" x2="54" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#60A5FA" />
          <stop offset="0.55" stopColor="#4F46E5" />
          <stop offset="1" stopColor="#7C3AED" />
        </linearGradient>
        <linearGradient id={facet} x1="32" y1="4" x2="32" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#FFFFFF" stopOpacity="0.35" />
          <stop offset="1" stopColor="#FFFFFF" stopOpacity="0" />
        </linearGradient>
        <radialGradient id={glow} cx="0" cy="0" r="1" gradientUnits="userSpaceOnUse" gradientTransform="translate(32 44) scale(7)">
          <stop offset="0" stopColor="#22D3EE" />
          <stop offset="1" stopColor="#22D3EE" stopOpacity="0" />
        </radialGradient>
      </defs>
      {/* shield body */}
      <path
        d="M32 4 L54 12.5 V30 C54 44.5 44.6 54.6 32 60 C19.4 54.6 10 44.5 10 30 V12.5 Z"
        fill={`url(#${shield})`}
      />
      {/* left facet highlight */}
      <path d="M32 4 L10 12.5 V30 C10 44.5 19.4 54.6 32 60 Z" fill={`url(#${facet})`} />
      {/* inner rim */}
      <path
        d="M32 9 L49.5 15.8 V30 C49.5 41.8 42.1 50.4 32 55 C21.9 50.4 14.5 41.8 14.5 30 V15.8 Z"
        stroke="#FFFFFF"
        strokeOpacity="0.28"
        strokeWidth="1.2"
      />
      {/* "A" = two routes converging on a sink */}
      <path d="M21.5 42 L32 17 L42.5 42" stroke="#FFFFFF" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M25.6 34 H38.4" stroke="#FFFFFF" strokeOpacity="0.9" strokeWidth="2.6" strokeLinecap="round" />
      {/* scan line */}
      <path d="M13 29 H51" stroke="#A5F3FC" strokeOpacity="0.55" strokeWidth="1" strokeDasharray="2 2.2" />
      {/* nodes */}
      <circle cx="21.5" cy="42" r="2.6" fill="#FFFFFF" />
      <circle cx="42.5" cy="42" r="2.6" fill="#FFFFFF" />
      <circle cx="32" cy="17" r="3.4" fill="#22D3EE" stroke="#FFFFFF" strokeWidth="1.4" />
      <circle cx="32" cy="44" r="7" fill={`url(#${glow})`} opacity="0.55" />
    </svg>
  );
}
