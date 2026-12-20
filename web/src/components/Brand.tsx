// Mark: a ruled sheet in ink, flat (the notebook where measurements get written down). No gradients, no shine.
export function BrandMark({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" aria-hidden="true" className="shrink-0 text-ink">
      <rect x="2.75" y="1.75" width="12.5" height="14.5" rx="2.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path d="M5.75 6h6.5M5.75 9h6.5M5.75 12h3.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function Brand() {
  return (
    <span className="flex items-center gap-2">
      <BrandMark />
      <span className="text-[15px] font-medium leading-5">Diego OS</span>
    </span>
  );
}
