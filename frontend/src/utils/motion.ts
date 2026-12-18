import { useEffect, useRef, useState } from 'react';

/**
 * Returns true when the user prefers reduced motion or the device signals low-power mode.
 * Safe in environments without matchMedia or navigator telemetry.
 */
export function prefersReducedOrLowPower(): boolean {
  try {
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        return true;
      }
    }
    if (typeof navigator !== 'undefined') {
      if (typeof navigator.hardwareConcurrency === 'number' && navigator.hardwareConcurrency <= 2) {
        return true;
      }
      const navExt = navigator as Navigator & {
        deviceMemory?: number;
        connection?: { saveData?: boolean };
      };
      if (typeof navExt.deviceMemory === 'number' && navExt.deviceMemory <= 2) {
        return true;
      }
      if (navExt.connection?.saveData) {
        return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Counts a numeric value from 0 to target once on initial mount (400ms),
 * then snaps directly to subsequent live updates without re-animating.
 */
export function useCountUpOnce(target: number, durationMs = 400): number {
  const hasAnimatedRef = useRef(false);
  const [display, setDisplay] = useState<number>(() =>
    prefersReducedOrLowPower() ? target : 0,
  );

  useEffect(() => {
    if (hasAnimatedRef.current || prefersReducedOrLowPower() || target <= 0) {
      hasAnimatedRef.current = true;
      setDisplay(target);
      return;
    }

    let rafId = 0;
    const start = performance.now();

    function step(now: number) {
      const elapsed = now - start;
      const progress = Math.min(1, elapsed / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(Math.round(target * eased));
      if (progress < 1) {
        rafId = window.requestAnimationFrame(step);
      } else {
        hasAnimatedRef.current = true;
        setDisplay(target);
      }
    }

    rafId = window.requestAnimationFrame(step);
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      hasAnimatedRef.current = true;
    };
  }, [target, durationMs]);

  return display;
}
