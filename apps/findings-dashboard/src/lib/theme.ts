"use client";

import { useEffect, useSyncExternalStore } from "react";

export type Theme = "light" | "dark";

export function useTheme() {
  const theme = useSyncExternalStore(
    (notify) => {
      window.addEventListener("aegis-theme", notify);
      return () => window.removeEventListener("aegis-theme", notify);
    },
    () => (localStorage.getItem("aegis_theme") === "dark" ? "dark" : "light"),
    () => "light" as Theme,
  );
  const setTheme = (next: Theme) => {
    localStorage.setItem("aegis_theme", next);
    document.documentElement.classList.toggle("dark", next === "dark");
    window.dispatchEvent(new Event("aegis-theme"));
  };
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  const toggleTheme = () => {
    setTheme(theme === "dark" ? "light" : "dark");
  };

  return { theme, toggleTheme, setTheme };
}
