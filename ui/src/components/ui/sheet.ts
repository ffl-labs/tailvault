/**
 * Class string for a modal dialog panel: a bottom sheet below `sm` (scrolls internally, respects the
 * safe areas), a centred panel from `sm` up. Pass the width utility for the centred panel, written as a
 * full literal so Tailwind can see it, e.g. `sm:w-[min(720px,94vw)]`.
 */
export const sheet = (width: string) =>
  `fixed inset-x-0 bottom-0 z-50 flex max-h-[92dvh] flex-col overflow-y-auto overscroll-contain rounded-t-2xl border border-border bg-surface p-4 pb-[max(1rem,env(safe-area-inset-bottom))] shadow-2xl focus:outline-none sm:inset-x-auto sm:bottom-auto sm:left-1/2 sm:top-[8dvh] sm:max-h-[88dvh] sm:-translate-x-1/2 sm:rounded-xl sm:p-5 ${width}`
