import type { FunctionComponent } from 'react'
import type { NavItem } from '@/nav'
import { PulseScreen } from './pulse'
import { ApprovalsScreen } from './approvals'
import { AgentsScreen } from './agents'
import { ServicesScreen } from './services'
import { SecretsScreen } from './secrets'
import { PolicyScreen } from './policy'
import { AuditScreen } from './audit'
import { SettingsScreen } from './settings'

export const SCREENS: Record<NavItem['to'], FunctionComponent> = {
  '/': PulseScreen,
  '/approvals': ApprovalsScreen,
  '/agents': AgentsScreen,
  '/services': ServicesScreen,
  '/secrets': SecretsScreen,
  '/policy': PolicyScreen,
  '/audit': AuditScreen,
  '/settings': SettingsScreen,
}
