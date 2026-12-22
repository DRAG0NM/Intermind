import { cn } from '@/shared';

export interface IntermindLogoProps {
  size?: number;
  className?: string;
}

/**
 * Official Intermind v1 Brand Mark ("Causal Nexus IM Monogram").
 * Single source of truth across AppShell, PWA icon, docs, and README.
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
      className={cn('shrink-0', className)}
    >
      <defs>
        <linearGradient id="im-mark-bg" x1="6" y1="6" x2="58" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#18181B" />
          <stop offset="100%" stopColor="#09090B" />
        </linearGradient>
        <linearGradient id="im-mark-beam" x1="18" y1="32" x2="37" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2563EB" />
          <stop offset="60%" stopColor="#60A5FA" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="15" fill="url(#im-mark-bg)" stroke="#3F3F46" strokeWidth="2" />
      <path d="M18 19V45" stroke="#F4F4F5" strokeWidth="4.6" strokeLinecap="round" />
      <path d="M27 45V21L37 33L47 21V45" stroke="#F4F4F5" strokeWidth="4.2" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M18 32H37" stroke="url(#im-mark-beam)" strokeWidth="3.2" strokeLinecap="round" />
      <circle cx="18" cy="19" r="3.4" fill="#3B82F6" />
      <circle cx="37" cy="32" r="3.6" fill="#60A5FA" />
      <circle cx="47" cy="45" r="3.4" fill="#10B981" />
    </svg>
  );
}
