import { QueryClient } from '@tanstack/react-query'
import { createRootRouteWithContext, createRoute, createRouter, Outlet, redirect } from '@tanstack/react-router'
import { ApiError, whoami, type WhoAmI } from '@/lib/api'
import { AppLayout } from '@/components/app-layout'
import { LoginScreen, RecoverScreen, RegisterScreen } from '@/screens/auth'
import { SCREENS } from '@/routes'
import { TrashScreen } from '@/routes/secret-trash'
import { NAV } from '@/nav'

export interface RouterContext {
  queryClient: QueryClient
}

export const whoamiQuery = {
  queryKey: ['whoami'],
  queryFn: whoami,
  retry: false,
  staleTime: 30_000,
}

export async function currentSession(qc: QueryClient): Promise<WhoAmI | null> {
  try {
    const w = await qc.fetchQuery(whoamiQuery)
    // Operator-only console: an agent identity counts as signed out.
    return w.kind === 'operator' ? w : null
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.code === 'not_agent_node')) return null
    throw e
  }
}

const root = createRootRouteWithContext<RouterContext>()({ component: Outlet })

const login = createRoute({
  getParentRoute: () => root,
  path: '/login',
  beforeLoad: async ({ context }) => {
    if (await currentSession(context.queryClient)) throw redirect({ to: '/' })
  },
  component: LoginScreen,
})
const register = createRoute({ getParentRoute: () => root, path: '/register', component: RegisterScreen })
const recover = createRoute({ getParentRoute: () => root, path: '/recover', component: RecoverScreen })

const app = createRoute({
  getParentRoute: () => root,
  id: 'app',
  beforeLoad: async ({ context }) => {
    const s = await currentSession(context.queryClient)
    if (!s) {
      context.queryClient.removeQueries({ queryKey: ['whoami'] })
      throw redirect({ to: '/login' })
    }
    return { session: s }
  },
  component: function AppRoute() {
    const { session } = app.useRouteContext()
    return <AppLayout operator={session.operator} />
  },
})

const screens = NAV.map((n) =>
  createRoute({ getParentRoute: () => app, path: n.to, component: SCREENS[n.to] }),
)
// The Trash is a sub-screen of Secrets (linked from there), not a sidebar entry.
const trash = createRoute({ getParentRoute: () => app, path: '/secrets/trash', component: TrashScreen })

const routeTree = root.addChildren([login, register, recover, app.addChildren([...screens, trash])])

export const router = createRouter({
  routeTree,
  basepath: '/ui',
  context: { queryClient: undefined! },
  defaultPreload: 'intent',
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
