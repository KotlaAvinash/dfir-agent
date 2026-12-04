import { useCallback, useEffect, useState } from "react";
import { isClosable, isTabId, OVERVIEW_TAB, type TabId } from "./model";

interface TabState {
  open: TabId[];
  active: TabId;
}

const storageKey = (caseId: string) => `dfir.tabs.${caseId}`;

const INITIAL: TabState = { open: [OVERVIEW_TAB], active: OVERVIEW_TAB };

/** Read the remembered tabs; anything unreadable or unknown falls back to the overview. */
export function loadTabs(caseId: string): TabState {
  try {
    const raw = localStorage.getItem(storageKey(caseId));
    if (!raw) return INITIAL;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return INITIAL;
    const { open, active } = parsed as { open?: unknown; active?: unknown };
    const known = Array.isArray(open) ? open.filter(isTabId) : [];
    const tabs = [OVERVIEW_TAB, ...known.filter((t, i) => t !== OVERVIEW_TAB && known.indexOf(t) === i)];
    return { open: tabs, active: isTabId(active) && tabs.includes(active) ? active : OVERVIEW_TAB };
  } catch {
    return INITIAL;
  }
}

function saveTabs(caseId: string, state: TabState) {
  try {
    localStorage.setItem(storageKey(caseId), JSON.stringify(state));
  } catch {
    // storage full or blocked: tabs just are not remembered
  }
}

export interface TabsApi {
  tabs: TabId[];
  activeTab: TabId;
  /** Open the tab, or focus it when it is already open. */
  openTab: (id: TabId) => void;
  closeTab: (id: TabId) => void;
}

export function useTabs(caseId: string): TabsApi {
  const [state, setState] = useState<TabState>(() => loadTabs(caseId));

  useEffect(() => saveTabs(caseId, state), [caseId, state]);

  const openTab = useCallback((id: TabId) => {
    if (!isTabId(id)) return;
    setState((s) => ({ open: s.open.includes(id) ? s.open : [...s.open, id], active: id }));
  }, []);

  const closeTab = useCallback((id: TabId) => {
    if (!isClosable(id)) return;
    setState((s) => {
      const i = s.open.indexOf(id);
      if (i < 0) return s;
      const open = s.open.filter((t) => t !== id);
      const active = s.active === id ? open[Math.max(0, i - 1)] : s.active;
      return { open, active };
    });
  }, []);

  return { tabs: state.open, activeTab: state.active, openTab, closeTab };
}
