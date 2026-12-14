import { useEffect, useState } from 'react';

export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.isContentEditable) return true;
  return false;
}

export function useListNavigation(
  itemCount: number,
  onActivate: (index: number) => void,
  enabled = true,
) {
  const [activeIndex, setActiveIndex] = useState<number>(-1);

  useEffect(() => {
    if (itemCount <= 0) {
      setActiveIndex(-1);
    } else if (activeIndex >= itemCount) {
      setActiveIndex(itemCount - 1);
    }
  }, [itemCount, activeIndex]);

  useEffect(() => {
    if (!enabled || itemCount <= 0) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target)) return;
      if (e.key === 'j') {
        e.preventDefault();
        setActiveIndex((prev) => (prev < itemCount - 1 ? prev + 1 : 0));
      } else if (e.key === 'k') {
        e.preventDefault();
        setActiveIndex((prev) => (prev > 0 ? prev - 1 : itemCount - 1));
      } else if (e.key === 'Enter' && activeIndex >= 0 && activeIndex < itemCount) {
        if (e.target instanceof HTMLElement && e.target.tagName === 'BUTTON') return;
        e.preventDefault();
        onActivate(activeIndex);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [enabled, itemCount, activeIndex, onActivate]);

  return { activeIndex, setActiveIndex };
}
