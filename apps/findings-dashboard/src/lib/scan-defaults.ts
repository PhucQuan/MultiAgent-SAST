export const SETTINGS_STORAGE_KEY = "aegis_scanner_settings";
export const DEFAULT_ANALYSIS_DEPTH = 4;

export const SCAN_LANGUAGE_OPTIONS = [
  { value: "auto", label: "All Languages (Auto-detect)" },
  { value: "python", label: "Python" },
  { value: "java", label: "Java / Kotlin" },
  { value: "typescript", label: "TypeScript / React" },
  { value: "javascript", label: "JavaScript / Node.js" },
  { value: "go", label: "Go" },
  { value: "php", label: "PHP" },
  { value: "c", label: "C" },
  { value: "cpp", label: "C++" },
  { value: "csharp", label: "C# / .NET" },
  { value: "ruby", label: "Ruby" },
  { value: "rust", label: "Rust" },
  { value: "iac", label: "IaC (Dockerfile / K8s / Terraform)" },
] as const;

export type ScanLanguage = (typeof SCAN_LANGUAGE_OPTIONS)[number]["value"] | "all";

const VALID_LANGUAGES = new Set<string>([...SCAN_LANGUAGE_OPTIONS.map((o) => o.value), "all"]);

export function isScanLanguage(value: unknown): value is ScanLanguage {
  return typeof value === "string" && VALID_LANGUAGES.has(value);
}

export interface ScanDefaults {
  enableAi: boolean;
  language: ScanLanguage;
}

// AI triage is on unless the user turned it off in Settings: an unfiltered scan floods the queue with false positives.
const FALLBACK: ScanDefaults = { enableAi: true, language: "auto" };

/** Read user default scan settings from localStorage (SSR-safe). */
export function readScanDefaults(): ScanDefaults {
  if (typeof window === "undefined") return FALLBACK;
  try {
    const raw = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) ?? "{}") as Partial<ScanDefaults>;
    const language: ScanLanguage =
      isScanLanguage(raw.language) ? raw.language : "auto";
    return { enableAi: raw.enableAi !== false, language };
  } catch {
    return FALLBACK;
  }
}

export function writeScanDefaults(next: ScanDefaults): void {
  window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(next));
}
