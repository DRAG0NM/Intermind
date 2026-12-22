import { cn } from '@/shared';

export interface IntermindLogoProps {
  size?: number;
  className?: string;
}

/**
 * Official Intermind v1 Brand Mark — "Guarded Topology".
 * Octagonal zero-trust perimeter enclosing a 3-node directed causal graph
 * with a single engineering-blue (#2563EB) root-cause origin vertex.
 */
export function IntermindLogo({ size = 28, className }: IntermindLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="Intermind brand mark"
      className={cn('shrink-0 text-[var(--text-primary)]', className)}
    >
      <path
        d="M22 7H42L57 22V42L42 57H22L7 42V22L22 7Z"
        stroke="currentColor"
        strokeWidth="4.4"
        strokeLinejoin="round"
      />
      <path
        d="M22 39L32 23L43 37"
        stroke="currentColor"
        strokeWidth="3.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M22 39H43"
        stroke="var(--text-secondary)"
        strokeOpacity="0.6"
        strokeWidth="2.4"
        strokeDasharray="3 3"
      />
      <circle cx="22" cy="39" r="4.6" fill="currentColor" />
      <circle cx="43" cy="37" r="4.6" fill="currentColor" />
      <circle cx="32" cy="22" r="5.8" fill="#2563EB" />
    </svg>
  );
}
