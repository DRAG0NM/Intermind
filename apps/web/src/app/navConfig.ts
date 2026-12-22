import {
  BarChart3,
  Brain,
  Inbox,
  Puzzle,
  Search,
  Server,
  Shield,
  Terminal,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import type { NavRouteId } from '@/shared';

export interface NavItemConfig {
  id: NavRouteId;
  labelKey: string;
  icon: LucideIcon;
}

export const AI_NAV_ITEMS: NavItemConfig[] = [
  { id: 'inbox', labelKey: 'nav.inbox', icon: Inbox },
  { id: 'investigate', labelKey: 'nav.investigate', icon: Search },
  { id: 'workflows', labelKey: 'nav.workflows', icon: Zap },
  { id: 'memory', labelKey: 'nav.memory', icon: Brain },
  { id: 'evals', labelKey: 'nav.evals', icon: BarChart3 },
];

export const INFRA_NAV_ITEMS: NavItemConfig[] = [
  { id: 'assets', labelKey: 'nav.assets', icon: Server },
  { id: 'capabilities', labelKey: 'nav.capabilities', icon: Puzzle },
  { id: 'consoles', labelKey: 'nav.consoles', icon: Terminal },
  { id: 'audit', labelKey: 'nav.audit', icon: Shield },
];

export const ALL_NAV_ITEMS: NavItemConfig[] = [...AI_NAV_ITEMS, ...INFRA_NAV_ITEMS];
