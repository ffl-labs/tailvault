import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const variants = cva(
  'inline-flex items-center justify-center gap-2 rounded-md text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 cursor-pointer',
  {
    variants: {
      variant: {
        primary: 'bg-accent text-accent-fg hover:brightness-110',
        secondary: 'bg-surface-2 text-fg border border-border hover:border-muted',
        ghost: 'text-muted hover:text-fg hover:bg-surface-2',
      },
      size: { md: 'h-9 px-4 max-shell:h-auto max-shell:min-h-[44px] max-shell:py-1', sm: 'h-8 px-3 max-shell:h-auto max-shell:min-h-[44px] max-shell:py-1', icon: 'h-9 w-9 max-shell:size-[44px]' },
    },
    defaultVariants: { variant: 'primary', size: 'md' },
  },
)

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof variants> {
  asChild?: boolean
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, asChild, ...p }, ref) => {
  const C = asChild ? Slot : 'button'
  return <C ref={ref} className={cn(variants({ variant, size }), className)} {...p} />
})
Button.displayName = 'Button'
