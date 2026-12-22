import { Activity, Bot, FileClock, Inbox, KeyRound, Plug, ScrollText, Settings, type LucideIcon } from 'lucide-react'

export interface NavItem {
  to: '/' | '/approvals' | '/agents' | '/services' | '/secrets' | '/policy' | '/audit' | '/settings'
  label: string
  icon: LucideIcon
  title: string
  hint: string
  command?: string
}

// The 8 screens from SPEC §10. S18 replaces the placeholder bodies.
export const NAV: NavItem[] = [
  { to: '/', label: 'Pulse', icon: Activity, title: 'Nothing has crossed the broker yet', hint: 'Requests from your agents stream in here, with pending approvals pinned on top.', command: 'tailvault enroll' },
  { to: '/approvals', label: 'Approvals', icon: Inbox, title: 'No approvals waiting on you', hint: 'When an agent asks for something a rule says needs a human, it shows up here. Press A to approve, D to deny.' },
  { to: '/agents', label: 'Agents', icon: Bot, title: 'No agents enrolled', hint: 'Enroll an agent from its tailnet node. It will wait in the queue here until you approve it.', command: 'tailvault enroll' },
  { to: '/services', label: 'Services', icon: Plug, title: 'No services yet', hint: 'Create an upstream such as GitHub or Anthropic under Policy → Services, then bind a secret to it and grant it to a profile.' },
  { to: '/secrets', label: 'Secrets', icon: KeyRound, title: 'The vault is empty', hint: 'Store a first secret under a path like github/token. Agents never see the value; the broker injects it.' },
  { to: '/policy', label: 'Policy', icon: ScrollText, title: 'No policy applied', hint: 'Define who can call what with simple forms, check the impact, then apply. YAML is still there under Advanced.' },
  { to: '/audit', label: 'Audit', icon: FileClock, title: 'The audit log is empty', hint: 'Every decision is chained and signed. Entries appear here as soon as the first request lands.' },
  { to: '/settings', label: 'Settings', icon: Settings, title: 'Passkeys, operators and keyd', hint: 'Manage passkeys, check keyd status, regenerate the recovery kit and view Tailscale node info.' },
]
