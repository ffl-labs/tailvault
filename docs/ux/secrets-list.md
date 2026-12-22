# Secrets list UX spec: grouped, collapsible tree

Status: design. Implements the replacement for the left-hand `Tree` in `ui/src/routes/secrets.tsx`.
Scope: UI only, with no API or schema change. All inputs come from `Secret` in `ui/src/routes/api.ts`.

## 1. Problem

Today `buildTree` + `Tree` render every path segment as a nested `<ul>` that is always open. The `role=treeitem` rows
hard-code `aria-expanded={true}` for any node with children. With ~300 secrets the 18rem sidebar becomes a long, unsearchable
scroll with no keyboard model.

## 2. Grouping model

**Decision: hierarchical folders derived from the `/`-separated `path`.** Paths such as `github/token` and
`prod/db/admin` already use this convention (see the empty-state hint), the existing tree already assumes it, and `Secret`
has no environment/project/tag field. `metadata` is an untyped bag and is not used.

- Segments: `path.split('/')`, with empty segments dropped (so `a//b` and a trailing `/` are tolerated).
- A **folder** node has children. A **leaf** node is a secret. A path can be both (a secret `aws` and a secret `aws/key`):
  that node renders as a folder row whose first child is a synthetic leaf for the secret itself (see 4.3). Never drop either.
- **Ungrouped bucket:** secrets whose path has one segment (no `/`) go into a synthetic top-level group labelled
  **"Ungrouped"**. It is always sorted last, regardless of sort mode, and is not a real path, so it cannot collide with a
  real folder: its internal key is `\u0000ungrouped`, it uses an `Inbox` icon instead of a folder icon, its label is italic,
  and its accessible name is `"Ungrouped secrets, N secrets"`. A real folder named `Ungrouped` renders as a normal folder
  (folder icon, upright label, accessible name `"Ungrouped, N secrets"`), so the two are distinguishable visually and by screen reader.
  If there are no single-segment secrets the bucket is not rendered.
- **Depth:** unlimited in the data, but indentation stops growing after depth 5 (14px per level, capped at 70px). Depth
  beyond that is shown by the breadcrumb in the row tooltip (`title` = full path).
- **Single-child folder chains** (`prod` > `db` > `admin` where each has one child folder and no secret) are **not
  compressed** in v1. Keep the model predictable.
- **Configurability (v1):** one user setting, **Group by: Folders (default) | None (flat)**, stored in localStorage. No
  per-tenant configuration until the data model carries a tag/env field. "None" renders a flat sorted list under the same
  search and sort controls, so a user can opt out of grouping.

## 3. Layout (wireframe)

Left column stays `18rem` (md+); on small screens it stacks above the detail card.

```
┌ Secrets ─────────────────────────────────────────────  [+ New secret] ┐
│ ┌──────────────────────────────┐ ┌────────────────────────────────────┐│
│ │ [🔍 Search secrets…        ✕] │ │ Secret prod/db/admin               ││
│ │ Sort: [Name A–Z ▾]  [⊟][⊞]    │ │ ...detail card (unchanged)...      ││
│ │ 312 secrets                   │ │                                    ││
│ │ ▸ 📁 aws                 (41) │ │                                    ││
│ │ ▾ 📁 github              (12) │ │                                    ││
│ │     🔑 deploy-key             │ │                                    ││
│ │     🔑 token        pending   │ │                                    ││
│ │     … (10 more)               │ │                                    ││
│ │ ▾ 📁 prod                (98) │ │                                    ││
│ │   ▸ 📁 db                (23) │ │                                    ││
│ │   ▾ 📁 web               (75) │ │                                    ││
│ │       🔑 session-key          │ │                                    ││
│ │       … (74 more)             │ │                                    ││
│ │ ▸ 📥 Ungrouped (italic)   (7) │ │                                    ││
│ └──────────────────────────────┘ └────────────────────────────────────┘│
└────────────────────────────────────────────────────────────────────────┘
 Toolbar buttons: [⊟] = Collapse all, [⊞] = Expand all (icon + aria-label + tooltip).
```

Search active, query `db`. Fixture: `prod/db/{admin,backup,migrate,readonly,replica-db}`, `staging/db-url`,
`staging/cache/db-pass`, and 305 other secrets none of whose paths contain `db`. Total 312, matches 7:

```
│ [🔍 db                        ✕] │
│ 7 of 312 match                   │
│ ▾ 📁 prod                    (5) │
│   ▾ 📁 [db]                  (5) │
│       🔑 admin                   │
│       🔑 backup                  │
│       🔑 migrate                 │
│       🔑 readonly                │
│       🔑 replica-[db]            │
│ ▾ 📁 staging                 (2) │
│   ▾ 📁 cache                 (1) │
│       🔑 [db]-pass               │
│   🔑 [db]-url                    │
```

`[...]` = highlighted match (`<mark>`). Every `prod/db/*` secret matches because its full path contains `db`, so all 5 are
shown even though only `replica-db` has `db` in its own name. Folder rows are highlighted when the match overlaps their
segment (the `db` row). Folders are listed before leaves (4.7). Top-level badges sum to the header: 5 + 2 = 7.

Search active, query `prod`: the folder name matches, so **every** secret under `prod` matches. The tree shows all 98 prod
secrets (`prod (98)`) with ancestors force-expanded, and the header reads `98 of 312 match` (plus any other secret whose path contains `prod`).

## 4. Behaviour

### 4.1 Group row
- Contents, left to right: chevron (`ChevronRight` rotated 90 degrees when open), folder icon, name (Mono, truncated, `title`
  = full folder path), **count badge** right-aligned.
- Count = number of **secrets in the whole subtree** (including the folder's own secret, 4.3) (not direct children). During search, the count is **matching** secrets
  in the subtree. Pending-activation secrets count as secrets.
- Clicking anywhere on the row (not only the chevron) toggles it.
- Row height 32px (`py-1.5`), min touch target 32px.

### 4.2 Default collapsed state
Computed when there is no stored state for a folder:
- Total secrets <= 30: everything expanded.
- Total secrets > 30: all folders collapsed (top-level and nested), except the **ancestor chain of the currently selected
  secret**, which is expanded.
- **Selection from outside the tree.** There is **no** `?secret=` deep link in v1 (selection stays local component state and the
  route gets no search param). Instead, when a secret is created, `NewSecret.onDone` is called with the created `Secret`
  (`onDone: (created?: Secret) => void`; `created` is `undefined` on Cancel). This signature widening is explicitly allowed
  and is backwards compatible with the other `NewSecret` callers. `SecretsScreen` then selects `created.id`, expands every
  ancestor of its path and **persists them as user-expanded** (4.6) so it stays visible after reload. If a search query is active
  when a secret is created, the query is cleared first so the new row is visible.
- If the selected secret is deleted, nothing is auto-expanded.

### 4.3 Folder that is also a secret
A path that is both a secret and a folder (`aws` and `aws/key`) renders as **one folder row plus a synthetic leaf child**:
- The folder row is an ordinary folder (4.1): Enter/Space/click toggles it. It carries no secret action and **no nested
  interactive control**.
- The first child of the folder is a leaf treeitem for the secret itself, labelled with the folder's own name and a muted
  `(secret)` suffix, e.g. `🔑 aws (secret)`. It is always sorted first among the folder's children, in every sort mode.
  Selecting it opens the secret's detail card; `aria-selected` applies to this leaf, never to the folder row.
- The leaf counts toward the folder's count (`aws` has 1 secret itself plus N below) and is a normal search match target
  (query `aws` matches both the leaf and every `aws/*` secret).
- Keyboard: it is reached the normal tree way (ArrowRight on the open folder focuses its first child, which is this leaf; Enter selects).
  The keyboard path to every secret is therefore identical.

### 4.4 Expand all / Collapse all
- Two icon buttons in the toolbar. Expand all opens every folder; Collapse all closes every folder (including the one that
  holds the selection; the selected leaf is simply hidden, the detail card stays).
- Outside search they set the persisted **`base`** state (4.6) and clear both exception lists, so they work for any number of
  folders (no 1000-entry cap applies). Folders that appear later (new secrets) follow `base`; individual toggles afterwards are
  recorded as exceptions.
- Both disabled when grouping is "None" or no folders exist.
- **During an active search** they act on the *visible (filtered)*
  folders only and write to the **search overlay** (4.5), never to localStorage. They do not clear the query.
  Collapse all while searching therefore visibly collapses every filtered folder to its row, and the user can re-open them.

### 4.5 Search and filter
- Single text input at the top of the list, `type="search"`, `aria-label="Search secrets"`, placeholder "Search secrets…",
  with a clear (✕) button. Case-insensitive **substring** match against the **full path** (so `prod db` is not special;
  a space is a literal; no regex or glob).
- Debounce: 150ms (instant for clear). Filtering is client-side over the already-loaded list.
- Results: only matching secrets and their ancestor folders are shown. Groups with zero matches are **hidden**, including
  "Ungrouped". Matching is on the **full path**, so a folder whose name matches the query makes **every** secret below it a
  match (query `prod` shows all `prod/*` secrets). There is no separate folder-name matching rule.
- **Expansion model during search (single model).** While the query is non-empty, a folder in the filtered tree is
  `open = overlay[path] ?? true`. Folders start **open** (force-expanded; the persisted state is ignored) and the user **can**
  collapse or re-open any of them. The overlay is an in-memory map `path -> boolean`, written by (a) toggling a folder by
  click/keyboard and (b) Expand all / Collapse all (which set every visible folder). The overlay is **reset to empty whenever the
  query changes** (after debounce) so a new query always starts fully expanded, and it is discarded when the query is cleared.
  Nothing from a search is ever written to localStorage, and clearing the query restores the persisted state exactly as it was
  before the search began.
- Highlight: compute the case-insensitive match ranges in the **full path string**, then render each row's own text with the
  part of each range that overlaps it wrapped in `<mark>` (the `/` separators are not rendered, so never highlighted).
  Folder rows highlight within the folder's own segment; leaf rows within the leaf name. A match that spans a separator is split:
  query `db/ad` on `prod/db/admin` highlights `db` in the `db` folder row and `ad` in the `admin` leaf. A match in an ancestor
  segment highlights that folder row only, and leaves whose own name has no overlap show no `<mark>`. Use `<mark>` styled
  `bg-accent/20 text-fg rounded-sm`, contrast >= 4.5:1 in **both** themes (verified by the Playwright contrast check, AC18).
- A summary line (`aria-live="polite"`, `role="status"`): `N of M match` (M = total secrets; `1 of M match` for a single result). Zero results: replace the tree with an empty state
  "No secrets match "<query>"" and a "Clear search" button. The detail card is unaffected.
- `Esc` inside the input clears it (when non-empty); `ArrowDown` moves focus to the first visible tree row.
- `/` pressed anywhere outside an input/textarea/contenteditable focuses the search box.

### 4.6 Persistence
- localStorage key `tailvault.secrets.tree.v1`, JSON:
  `{ "base": "expanded", "expanded": ["prod", "prod/web"], "collapsed": ["aws"], "sort": "name", "group": "folders" }`.
  `base` is optional (`"expanded"` | `"collapsed"`; missing or any other value is ignored on load).
- Store an **explicit** state per folder path only for folders the user toggled (both lists), so folders the user never
  touched keep following the default rule (4.2) even as the vault grows. Expand all / Collapse all set `base` to
  `"expanded"` / `"collapsed"` and clear both lists. Open-state precedence: explicit lists, then `base`, then the default
  rule (4.2, plus sticky selection ancestors). Pruning keeps `base`.
- Restore on mount synchronously (before the first paint of the list) to avoid flash. Drop stored paths that no longer
  exist when the list loads, and cap each list at 1000 entries.
- Wrap all storage access in try/catch (private mode, quota, corrupt JSON): fall back to defaults silently. Never store
  secret values, ids or search text. Paths are stored, which are not secret material in this product (they already appear in
  the URL/audit UI). The search query is **not** persisted.
- Selected secret id is not persisted here.

### 4.7 Sort
- Control: `<select aria-label="Sort secrets">` with: **Name A–Z** (default), **Name Z–A**, **Recently rotated**, **Recently created**.
- Applies **within each group** among siblings. Folders always come before leaf secrets in a group in all modes. For date
  sorts, a folder's sort key is the max date of its subtree (during search: of its **filtered** subtree, i.e. matching secrets only), and ties/missing dates fall back to name A–Z. The synthetic own-secret leaf (4.3) is always first regardless.
  "Recently rotated" uses `rotated_at ?? created_at`, descending.
- Name compare: `localeCompare(b, undefined, { numeric: true, sensitivity: 'base' })` so `key2` < `key10`.
- "Ungrouped" always last. In "None" grouping mode the sort applies to the flat list.
- Persisted (4.6).
- Row right side: for date sorts show a muted relative time (`timeAgo`) instead of nothing; `pending` badge stays and takes
  priority when status is `pending_activation`.

### 4.8 Selection
- Selecting a leaf shows the detail card as today. Selected row: `aria-selected="true"`, `bg-surface-2 text-fg`.
- If the selected secret disappears (deleted or filtered out), keep the detail card while it exists in the data; if deleted,
  show the "Select a secret" placeholder (current behaviour). Filtering out never clears selection.

### 4.9 States
| State | Rendering |
|---|---|
| Loading | 8 skeleton rows (existing skeleton style), `aria-busy="true"` on the tree container |
| Error | existing `ErrorNote`; keep the last-loaded tree if there is one |
| Vault empty | existing `Empty` "The vault is empty"; no toolbar |
| No search match | empty state in 4.5 |
| All secrets are single-segment | only "Ungrouped" exists: render its rows directly, **without** a group header, and disable expand/collapse |

## 5. Accessibility

Use the ARIA **tree** pattern (WAI-ARIA APG "Tree View"), with a roving tabindex. (The disclosure-button pattern was considered, but
the tree already ships and the data is genuinely hierarchical.)

- Container `<ul role="tree" aria-label="Secrets">`; nested `<ul role="group">`; every node `<li role="treeitem">`.
  **The `li` itself is the one and only interactive/focusable element** (it has `tabindex`, key handlers and the click handler).
  There is **no child `<button>`** inside a treeitem (avoids nested-interactive and a second tab stop). A click on the row =
  toggle (folder) or select (leaf). The nested `<ul role="group">` of a folder must not be inside the click target (put the click
  handler on the row content `div`, with the group as its sibling).
- Folders: `aria-expanded="true|false"` (**real state**, never hard-coded), `aria-level`, `aria-setsize`, `aria-posinset`.
  Leaves: no `aria-expanded`. Selected leaf: `aria-selected="true"`; others `aria-selected="false"`.
- Count badge is inside the accessible name: folder name is `"prod, 98 secrets"` (singular `"prod, 1 secret"`; via `aria-label` on the row or
  visually-hidden text; the numeric badge is `aria-hidden`).
- Roving tabindex: exactly one visible row has `tabindex=0` (selected row, else first); others `-1`. Tab enters and leaves the
  tree as a single stop.
- Keys (focus on a treeitem):
  | Key | Action |
  |---|---|
  | ArrowDown / ArrowUp | next / previous **visible** row |
  | ArrowRight | closed folder: expand. Open folder: focus first child. Leaf: nothing |
  | ArrowLeft | open folder: collapse. Closed folder or leaf: focus parent folder |
  | Home / End | first / last visible row |
  | Enter | folder: toggle. Leaf (including the synthetic own-secret leaf of 4.3): select |
  | Space | same as Enter (preventDefault to stop page scroll) |
  | `*` | expand all siblings at the current level |
  | Type a character | type-ahead focus to the next visible row whose name starts with the typed text (500ms buffer) |
- When a focused row is hidden (collapse of an ancestor, or filtering), focus moves to the nearest visible ancestor.
  Never lose focus to `<body>`.
- Toolbar buttons have `aria-label` ("Expand all folders", "Collapse all folders"). Do not rely on icon only.
- Focus ring: the existing visible focus style, >= 3:1 against the background. Collapsed/expanded is not conveyed by colour alone
  (chevron shape + `aria-expanded`).
- Respect `prefers-reduced-motion`: no chevron rotation transition and no height animation. (v1: no height animation at all.)
- The match summary and "No secrets match" are announced via the live region.

## 6. Performance

**No virtualization in v1.** Reasoning: 300 rows (about 350 DOM nodes with folders) render in well under a frame budget; virtualization
adds real a11y cost (broken `aria-setsize`/`posinset`, find-in-page, focus-on-offscreen). Collapsed groups also *do not render
their children* (don't mount hidden DOM), so the typical initial view is <= ~40 rows.

- Build the tree once with `useMemo` keyed on the `secrets` array identity; the filter and sort are a second memo on
  `[tree, query, sort]`. Do not rebuild on expand/toggle, only recompute the flattened visible-row list.
- Flatten to a single `visibleRows[]` and render a single level list (with `aria-level`) or nested groups, whichever is simpler,
  but compute keyboard navigation from `visibleRows`.
- Wrap rows in `React.memo`; toggling a group must re-render only the affected subtree.
- **Revisit trigger:** if the dev-fixture of 2,000 secrets takes > 50ms for the filter+render of a keystroke (measured in the
  unit test below, with jsdom as a proxy only), add windowing (e.g. over `visibleRows`) in a follow-up. Do not pre-build it.

## 7. Implementation notes (non-binding)

- New files: `ui/src/routes/secret-tree.ts` (pure: `buildTree`, `filterTree`, `sortTree`, `flatten`, `defaultExpanded`,
  storage load/save), `ui/src/routes/secret-tree.test.ts`, and the component in `secrets.tsx` (or `secret-tree.tsx`).
  Keep the pure logic free of React so it is unit-testable.
- Keep `Detail`, `Reveal` untouched. `NewSecret` changes only in the `onDone(created?: Secret)` signature (4.2); it passes the
  `Secret` returned by `api.createSecret`.
- **Existing Playwright locators.** `ui/e2e/screens.spec.ts` (~lines 115, 134) and `ui/e2e/agent-secrets.spec.ts` (~10, 34, 40) use
  `getByRole('treeitem', {name}).getByRole('button').click()`. With the `li` as the interactive element (section 5) the builder
  **must update exactly those locators** to `getByRole('treeitem', {name}).click()`. `screens.spec.ts:30` (visible on load) needs no
  change. No assertion may be weakened. These tests rely on the default mock seed being **<= 30 secrets** (everything expanded), so keep it that way.
- No new runtime or dev dependency (`puppeteer-core` is NOT added; Lighthouse stays in navigation mode). Icons: lucide `Folder`, `FolderOpen`, `ChevronRight`, `KeyRound`, `Search`, `ChevronsDownUp`,
  `ChevronsUpDown` (already in the lucide set used by the UI).
- **Large fixture is opt-in.** Do **not** enlarge the default mock seed. Add `POST /__seed/large-secrets` to `ui/mock/` (deterministic,
  ~300 secrets in 3 levels, including one folder-that-is-also-a-secret and >= 5 Ungrouped), cleared by the existing reset
  (`resetMock`), plus a helper `seedLargeSecrets(page)` in `ui/e2e/helpers.ts`. Only the new large-list e2e/a11y tests call it.

## 8. Acceptance criteria

Unit (pure logic, `secret-tree.test.ts`):
1. `buildTree` groups `a/b/c`, `a/b/d`, `a/e` into folder `a` (count 3) > folder `b` (count 2), leaf `e`.
2. A path that is both secret and folder (`aws`, `aws/key`) yields one folder node whose first child is a synthetic own-secret leaf, followed by `key`; the folder count is 2; the synthetic leaf sorts first in every sort mode.
3. Single-segment paths go to "Ungrouped"; it is last in every sort mode; absent when empty; a real folder named `Ungrouped` does not merge with it.
4. Empty segments (`a//b`, `a/`) don't create empty-named nodes.
5. `filterTree("db")` keeps matching secrets + ancestors, removes zero-match folders, and counts are recomputed to matching counts. Matching is case-insensitive substring on full path. Empty query returns the full tree. `filterTree("prod")` keeps every secret under `prod/`. The section 3 fixture yields exactly 7 matches with counts prod 5, staging 2.
5a. Highlight ranges: `db/ad` on `prod/db/admin` yields a range in the `db` segment and one in the `admin` segment and none for `prod`; separators are never marked.
6. Sorting (folder date key over the filtered subtree while a query is active): name uses numeric collation (`key2` before `key10`); folders precede leaves; date modes use `rotated_at ?? created_at` desc with name tiebreak; folder date key = subtree max.
7. `defaultExpanded`: 30 secrets => all open; 31 => all closed except the selection's ancestors.
8. Storage: round-trips; corrupt JSON, throwing `localStorage` and unknown paths fall back/are pruned without throwing; lists capped at 1000.

Component (`secrets` screen tests, jsdom + Testing Library):
9. With a 300-secret fixture, initially only top-level group rows (plus selection ancestors) are in the DOM, each with a count badge equal to its subtree size.
10. Clicking a group row (or Enter/Space on it) toggles it and flips `aria-expanded`; the attribute always reflects the real state. A folder-that-is-also-a-secret has no control inside its row, and its synthetic leaf is selectable by keyboard (ArrowRight, Enter).
11. "Expand all" opens every folder; "Collapse all" closes all; both have accessible names; disabled in "None" mode.
12. After toggling and re-mounting (reload simulation) the same folders are open; untouched folders still follow the default rule. A vault of 31 is collapsed, with the user-opened folder restored open.
13. Typing in search (after the debounce) shows only matching secrets and ancestors, force-expands them, hides zero-match groups, highlights the match in a `<mark>`, and announces `N of M match` in a `role=status` region. While searching, the user can collapse a force-expanded folder, Collapse all collapses all visible folders and Expand all re-opens them, and none of this touches localStorage. Changing the query resets the overlay to fully expanded. Clearing the query restores the exact pre-search persisted state. The query is not in localStorage.
14. No matches: shows the empty state with "Clear search"; detail card unaffected.
15. Sort select reorders siblings per 4.7 and persists across re-mount.
16. Keyboard: the tree has one tab stop (roving tabindex); ArrowDown/Up/Left/Right, Home/End, Enter and Space behave per the section 5 table; `/` focuses search; Esc clears it; focus never lands on `<body>` after a collapse or filter that hides the focused row.
17. Selecting a secret opens the Detail card. Creating a secret calls `onDone(created)`, which clears any active query, selects it, and expands and persists its ancestors; Cancel calls `onDone()` with no argument. Existing vitest files (`reveal.test.tsx`, `agent-secrets.test.tsx`, `missing-secret.test.tsx`) pass unchanged. The Playwright specs `screens.spec.ts` and `agent-secrets.spec.ts` pass with only the locator change from section 7, against the unchanged (<= 30 secrets) default mock seed.
18. A11y gate (no new dependency; Lighthouse stays in navigation mode, which reloads the page, so search state cannot be audited by Lighthouse):
    (a) Add `/ui/secrets` to `ui/e2e/a11y.spec.ts` in **both** themes, scoring >= 95 in Lighthouse. Before navigation, call `POST /__seed/large-secrets` and seed `localStorage['tailvault.secrets.tree.v1']` through a Playwright `addInitScript` so at least `prod` and `prod/web` are expanded; the run then audits rows, folders, badges and the toolbar. Seeding is by localStorage only, never a URL param.
    (b) Add a separate Playwright test (both themes) that loads the secrets screen, types `db` into search, and asserts the computed contrast of every `<mark>` is >= 4.5:1: its `color` against its effective background, with the translucent `bg-accent/20` composited over the nearest opaque ancestor background, computed in-page from `getComputedStyle` with the WCAG relative-luminance formula.
    (c) Component tests also assert the DOM structure: `role=tree`/`group`/`treeitem`, `aria-level`, `aria-setsize`, `aria-posinset`, no `button` descendant inside any `treeitem`, and exactly one element with `tabindex=0` in the tree.

Perf:
19. A 2,000-secret fixture: build + filter + flatten completes in < 250ms in the unit test (a loose regression guard with CI-host margin, not a benchmark; the 50 ms in section 6 is the dev-machine target); 300-secret initial render does not mount collapsed children (assert DOM node count).

Done: `go build ./... && go vet ./... && go test -race ./...`, `make ui-test`, `make ui` with the dist committed.
