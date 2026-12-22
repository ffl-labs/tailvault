import type { PolicyLinkTargets, PolicyProfile } from './api'

export const FULL_PROFILE: PolicyProfile = {
  id: 'prf_1',
  name: 'builder',
  tailnet: { tags: ['tag:agent-claude'] },
  enrollment: 'auto',
  key_ttl: '24h0m0s',
  allow_reveal: true,
  services: { github: { allow: [{ methods: ['GET', 'POST'], paths: ['/repos/acme/**'] }], approve: [{ methods: ['DELETE'], paths: ['/**'] }], rate: '600/h' } },
  leases: {
    pg: { mode: 'dynamic', secret: 'db/admin', role: 'app_ro', ttl: '5m0s', max_ttl: '30m0s' },
    ssh: { mode: 'ssh_cert', secret: 'db/admin', principals: ['deploy'], ttl: '5m0s' },
    st: { mode: 'static', secret: 'github/pat', ttl: '1h0m0s', approve: true },
  },
  secrets: {
    create: { paths: ['agents/**'], activate: 'approve' },
    rotate: { paths: ['agents/**'], activate: 'auto' },
    use: { paths: ['agents/**'], operator_paths: ['shared/prod/*'], approve_operator_paths: ['shared/prod/root-key', 'shared/t0/*'], from_profiles: ['other-team'], sets: ['dns-ops'] },
    kinds: ['api_key', 'ssh_ca'],
    rate: '30/m',
    max_secrets: 50,
  },
  links: [],
  dependents: [],
}

export const FULL_BODY = {
  name: 'builder',
  tailnet: { tags: ['tag:agent-claude'] },
  enrollment: 'auto',
  key_ttl: '24h',
  allow_reveal: true,
  services: { github: { allow: [{ methods: ['GET', 'POST'], paths: ['/repos/acme/**'] }], approve: [{ methods: ['DELETE'], paths: ['/**'] }], rate: '600/h' } },
  leases: {
    pg: { mode: 'dynamic', secret: 'db/admin', role: 'app_ro', ttl: '5m', max_ttl: '30m' },
    ssh: { mode: 'ssh_cert', secret: 'db/admin', principals: ['deploy'], ttl: '5m' },
    st: { mode: 'static', secret: 'github/pat', ttl: '1h', approve: true },
  },
  secrets: {
    create: { paths: ['agents/**'], activate: 'approve' },
    rotate: { paths: ['agents/**'], activate: 'auto' },
    use: { paths: ['agents/**'], operator_paths: ['shared/prod/*'], approve_operator_paths: ['shared/prod/root-key', 'shared/t0/*'], from_profiles: ['other-team'], sets: ['dns-ops'] },
    kinds: ['api_key', 'ssh_ca'],
    rate: '30/m',
    max_secrets: 50,
  },
}

export const TARGETS: PolicyLinkTargets = {
  profiles: [],
  services: [
    { id: 'github', name: 'github', upstream: 'https://api.github.com', label: 'github' },
    { id: 'stripe', name: 'stripe', upstream: 'https://api.stripe.com', label: 'stripe' },
  ],
  secrets: [
    { id: 's1', path: 'github/pat', kind: 'api_key', active: true, label: 'github/pat' },
    { id: 's2', path: 'db/admin', kind: 'db_admin', active: true, label: 'db/admin' },
  ],
  tags: [{ tag: 'tag:agent-claude', source: 'policy' }, { tag: 'tag:ci', source: 'agent' }],
  enums: { methods: ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT'], enrollment: ['approve', 'auto'], lease_modes: ['dynamic', 'ssh_cert', 'static'], activate: ['auto', 'approve'], secret_kinds: ['api_key', 'password', 'db_admin', 'ssh_ca', 'generic'] },
}
