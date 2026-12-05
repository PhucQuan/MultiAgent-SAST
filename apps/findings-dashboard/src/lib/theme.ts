"use client";

import { useEffect, useSyncExternalStore } from "react";

export type Theme = "light" | "dark";

function getTheme(): Theme {
  const saved = localStorage.getItem("aegis_theme");
  if (saved === "dark" || saved === "light") return saved;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.classList.toggle("dark", theme === "dark");
}

function subscribe(notify: () => void) {
  window.addEventListener("aegis-theme", notify);
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  media.addEventListener("change", notify);
  return () => {
    window.removeEventListener("aegis-theme", notify);
    media.removeEventListener("change", notify);
  };
}

export function useTheme() {
  const theme = useSyncExternalStore(
    subscribe,
    getTheme,
    () => "light" as Theme,
  );
  const setTheme = (next: Theme) => {
    localStorage.setItem("aegis_theme", next);
    applyTheme(next);
    window.dispatchEvent(new Event("aegis-theme"));
  };
  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme(theme === "dark" ? "light" : "dark");
  };

  return { theme, toggleTheme, setTheme };
}
