import { cva, type VariantProps } from "class-variance-authority";
import type * as React from "react";
import { cn } from "@/lib/utils";

// Status as quiet text with a dot: no colored pills.
const badgeVariants = cva("inline-flex shrink-0 items-center gap-2 whitespace-nowrap text-xs leading-4", {
  variants: {
    variant: {
      default: "text-subtle",
      ok: "text-subtle [&>.dot]:bg-ok",
      warn: "text-warn [&>.dot]:bg-warn",
      bad: "text-bad [&>.dot]:bg-bad",
      outline: "text-muted-foreground [&>.dot]:bg-muted-foreground/60",
    },
  },
  defaultVariants: { variant: "default" },
});

export function Badge({ className, variant, ...props }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
