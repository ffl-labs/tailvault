import type { ServiceInput } from './api'

export interface Preset {
  id: string
  label: string
  name: string
  service: Omit<ServiceInput, 'secret'>
  secretHint: string
}

export const PRESETS: Preset[] = [
  { id: 'github', label: 'GitHub', name: 'github', secretHint: 'github/pat', service: { upstream: 'https://api.github.com', hosts: ['api.github.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' } } },
  { id: 'anthropic', label: 'Anthropic', name: 'anthropic', secretHint: 'llm/anthropic', service: { upstream: 'https://api.anthropic.com', hosts: ['api.anthropic.com'], inject: { header: 'x-api-key', format: '{{secret}}' } } },
  { id: 'openai', label: 'OpenAI', name: 'openai', secretHint: 'llm/openai', service: { upstream: 'https://api.openai.com', hosts: ['api.openai.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' } } },
  { id: 'slack', label: 'Slack', name: 'slack', secretHint: 'slack/bot-token', service: { upstream: 'https://slack.com/api', hosts: ['slack.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' } } },
  { id: 'cloudflare', label: 'Cloudflare', name: 'cloudflare', secretHint: 'cloudflare/api-token', service: { upstream: 'https://api.cloudflare.com/client/v4', hosts: ['api.cloudflare.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' } } },
  { id: 'stripe', label: 'Stripe', name: 'stripe', secretHint: 'stripe/secret-key', service: { upstream: 'https://api.stripe.com', hosts: ['api.stripe.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' } } },
  { id: 'proxmox', label: 'Proxmox API', name: 'proxmox', secretHint: 'proxmox/api-token', service: { upstream: 'https://pve.example.internal:8006/api2/json', hosts: ['pve.example.internal'], inject: { header: 'Authorization', format: 'PVEAPIToken={{secret}}' } } },
]
