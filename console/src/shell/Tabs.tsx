import type { KeyboardEvent } from "react";
import { useCase } from "./CaseContext";
import { isClosable, tabTitle } from "./model";

export const tabDomId = (id: string) => `tab-${id.replace(/[^a-z0-9]/gi, "-")}`;
export const panelDomId = (id: string) => `panel-${id.replace(/[^a-z0-9]/gi, "-")}`;

export function Tabs() {
  const { tabs, activeTab, openTab, closeTab } = useCase();

  const onKey = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    openTab(next);
    document.getElementById(tabDomId(next))?.focus();
  };

  return (
    <div className="tabs" role="tablist" aria-label="Open views">
      {tabs.map((id, i) => {
        const on = id === activeTab;
        return (
          <div key={id} className={`tab${on ? " on" : ""}`}>
            <button
              type="button"
              role="tab"
              id={tabDomId(id)}
              aria-selected={on}
              aria-controls={panelDomId(id)}
              tabIndex={on ? 0 : -1}
              className="tab-label"
              onClick={() => openTab(id)}
              onKeyDown={(e) => onKey(e, i)}
            >
              {tabTitle(id)}
            </button>
            {isClosable(id) && (
              <button
                type="button"
                className="x"
                aria-label={`Close ${tabTitle(id)}`}
                onClick={() => closeTab(id)}
              >
                ×
              </button>
            )}
          </div>
        );
      })}
    </div>
  );
}
