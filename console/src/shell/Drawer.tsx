import { useEffect, useRef } from "react";
import { useCase } from "./CaseContext";

/** Right-hand detail panel. Open state lives in the case context, so live updates never close it. */
export function Drawer() {
  const { drawer, closeDrawer } = useCase();
  const closeRef = useRef<HTMLButtonElement>(null);
  const open = drawer !== null;

  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) {
        e.preventDefault();
        closeDrawer();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      if (previous?.isConnected) previous.focus();
    };
  }, [open, closeDrawer]);

  if (!drawer) return null;
  return (
    <aside className="drawer on" aria-label="Details">
      <div className="drawer-head">
        <div>
          <span className="pill q">{drawer.kind}</span>
          <h2>{drawer.title}</h2>
        </div>
        <button ref={closeRef} type="button" className="close" aria-label="Close details" onClick={closeDrawer}>
          ✕ close
        </button>
      </div>
      <div className="drawer-body">{drawer.body}</div>
    </aside>
  );
}
