// The Tailscale half of a policy profile: the tailnet-policy grant that lets a node reach it. The node → profile
// link is made in the tailnet policy (cap/agent grant) AND by the node carrying one of the profile's tags; this
// renders the grant so it can be pasted instead of typed. Format mirrors deploy/tailnet-policy.hujson.
import { useState } from 'react'
import { Button } from '@/components/ui/button'

// Defaults; the console passes the effective values from GET /v1/policy/link-targets (`network`), which follow
// the server's --cap-prefix / --tag-server / --listen / --broker-http (docs/configuration.md).
export const CAP_AGENT = 'tailvault.local/cap/agent'
export const VAULT_TAG = 'tag:tailvault'
export interface NetworkNames { vault_tag: string; cap_agent: string; port: number; broker_port: number }
export const DEFAULT_NETWORK: NetworkNames = { vault_tag: VAULT_TAG, cap_agent: CAP_AGENT, port: 8443, broker_port: 8080 }

export function grantSnippet(name: string, tags: string[], net: NetworkNames = DEFAULT_NETWORK): string {
  const ports = [net.port, net.broker_port].filter((p) => p > 0).map((p) => `tcp:${p}`)
  const list = (xs: string[]) => xs.map((x) => JSON.stringify(x)).join(', ')
  return [
    `// Add to "grants" in your tailnet policy (Admin console -> Access controls).`,
    `// Nodes tagged ${tags.length ? tags.join(' or ') : '(add a tag to this profile)'} may use profile ${name || '(unnamed)'}.`,
    `{`,
    `\t"src": [${list(tags)}],`,
    `\t"dst": [${JSON.stringify(net.vault_tag)}],`,
    `\t"ip":  [${list(ports)}],`,
    `\t"app": {`,
    `\t\t${JSON.stringify(net.cap_agent)}: [{"profiles": [${JSON.stringify(name)}]}]`,
    `\t}`,
    `}`,
  ].join('\n')
}

export function GrantPanel({ name, tags, open, network }: { name: string; tags: string[]; open?: boolean; network?: NetworkNames }) {
  const [copied, setCopied] = useState<'' | 'ok' | 'fail'>('')
  const ready = name.trim() !== '' && tags.length > 0
  const text = grantSnippet(name.trim(), tags, network ?? DEFAULT_NETWORK)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied('ok')
    } catch {
      setCopied('fail')
    }
  }
  return (
    <details open={open} data-testid="tailscale-grant" className="rounded-md border border-border bg-surface-2/40 px-3 py-2 text-sm">
      <summary className="cursor-pointer text-xs font-medium max-shell:-my-2 max-shell:py-3.5">Tailscale grant{name ? ` for ${name}` : ''}</summary>
      <div className="mt-2 space-y-2">
        <p className="text-xs text-muted">
          An agent reaches this profile only if your tailnet policy has this grant <em>and</em> the node carries one of the profile&apos;s tags. A missing grant shows up as <code>not_granted</code> when the agent enrols.
        </p>
        {!ready && <p className="text-xs text-warn">Give the profile a name and at least one tag to get a grant.</p>}
        <pre aria-label="Tailscale grant snippet" className="overflow-x-auto rounded-md border border-border bg-bg p-2 font-mono text-xs">{text}</pre>
        <div className="flex items-center gap-2">
          <Button type="button" size="sm" variant="secondary" disabled={!ready} onClick={() => void copy()}>Copy grant</Button>
          <span role="status" aria-live="polite" className="text-xs text-muted">{copied === 'ok' ? 'Copied.' : copied === 'fail' ? 'Copy failed; select the text instead.' : ''}</span>
        </div>
      </div>
    </details>
  )
}
