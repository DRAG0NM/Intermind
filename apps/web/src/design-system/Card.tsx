import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '@/shared';

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
  elevated?: boolean;
}

export function Card({ children, className, elevated = false, ...props }: CardProps) {
  return (
    <div
      className={cn(
        'rounded-lg border border-[var(--border-subtle)]',
        elevated ? 'bg-[var(--bg-elevated)]' : 'bg-[var(--bg-surface)]',
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}
