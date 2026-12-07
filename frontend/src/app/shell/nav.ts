import { IconName } from '../shared/ui-icon';
import { UserRole } from '../core/auth.service';

/** One destination of the primary navigation. */
export interface NavItem {
  label: string;
  path: string;
  /** Active only on this exact path, not on paths below it. */
  exact: boolean;
  icon: IconName;
  /** The lowest role that may open it. */
  role: UserRole;
  /** Listed in the phone's bottom bar; the rest are under More. */
  bottomBar: boolean;
}

/**
 * The primary navigation, shared by the desktop rail, the phone's bottom bar
 * and its More dialog.
 */
export const NAV: readonly NavItem[] = [
  { label: 'Overview', path: '/', exact: true, icon: 'overview', role: 'viewer', bottomBar: true },
  {
    label: 'Changes',
    path: '/changes',
    exact: false,
    icon: 'changes',
    role: 'viewer',
    bottomBar: true,
  },
  {
    label: 'Impact',
    path: '/impact',
    exact: false,
    icon: 'impact',
    role: 'viewer',
    bottomBar: true,
  },
  {
    label: 'Configuration',
    path: '/configuration',
    exact: false,
    icon: 'configuration',
    role: 'viewer',
    bottomBar: true,
  },
  {
    label: 'Checks',
    path: '/checks',
    exact: false,
    icon: 'checks',
    role: 'viewer',
    bottomBar: false,
  },
  {
    label: 'Restores',
    path: '/restores',
    exact: false,
    icon: 'restores',
    role: 'operator',
    bottomBar: false,
  },
  {
    label: 'Settings',
    path: '/settings',
    exact: false,
    icon: 'settings',
    role: 'viewer',
    bottomBar: false,
  },
];
