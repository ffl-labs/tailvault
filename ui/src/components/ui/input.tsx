import * as React from 'react'
import { cn } from '@/lib/utils'

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => (
  <input
    ref={ref}
    className={cn('h-9 max-shell:h-11 w-full rounded-md border border-border bg-surface px-3 text-sm text-fg placeholder:text-muted', className)}
    {...p}
  />
))
Input.displayName = 'Input'
