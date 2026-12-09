import { useEffect, useRef } from 'react';

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Shared accessibility hook for modals: captures prior focus, moves focus into the dialog,
 * traps Tab navigation inside focusable controls, handles Escape safely, and restores focus.
 */
export function useModalFocusTrap({ active, containerRef, onClose, closeDisabled = false }) {
  const previousFocusRef = useRef(null);

  useEffect(() => {
    if (!active) {
      return undefined;
    }

    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const container = containerRef.current;

    if (container) {
      const focusables = container.querySelectorAll(FOCUSABLE_SELECTOR);
      const initialTarget = focusables[0] || container;
      if (typeof initialTarget.focus === 'function') {
        initialTarget.focus();
      }
    }

    const handleKeyDown = (event) => {
      if (event.key === 'Escape' && !closeDisabled) {
        onClose?.();
        return;
      }

      if (event.key !== 'Tab' || !container) {
        return;
      }

      const focusables = Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR));
      if (focusables.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];

      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      if (previousFocusRef.current && typeof previousFocusRef.current.focus === 'function') {
        previousFocusRef.current.focus();
      }
    };
  }, [active, containerRef, onClose, closeDisabled]);
}
