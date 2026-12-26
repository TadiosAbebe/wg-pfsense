import { useSyncExternalStore } from "react";

export type Theme = "system" | "light" | "dark";
const dark = matchMedia("(prefers-color-scheme: dark)");
const device = () => (dark.matches ? "dark" : "light"), listeners = new Set<() => void>();
export const theme = (): Theme => (localStorage.getItem("theme") as Theme | null) ?? "system";
export function applyTheme(t: Theme = theme()) {
  localStorage.setItem("theme", t);
  document.documentElement.dataset.theme = t === "system" ? device() : t;
  listeners.forEach((f) => f());
}
dark.addEventListener("change", () => applyTheme());

export const useShownTheme = () => useSyncExternalStore((f) => { listeners.add(f); return () => { listeners.delete(f); }; }, () => document.documentElement.dataset.theme as "light" | "dark");
/** Picking the theme the device already uses goes back to following the device. */
export const pickTheme = (t: "light" | "dark") => applyTheme(t === device() ? "system" : t);
