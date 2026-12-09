/** The reader asked for less motion (the system setting): a scroll jumps instead of gliding. */
export const prefersReducedMotion = () => typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

/** Puts `text` on the clipboard: true once it is there, false when the browser has no clipboard or refused (an
 * insecure page, no permission); the caller says so or offers the text selected instead. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}
