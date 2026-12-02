export const SETTINGS_STORAGE_KEY = "aegis_scanner_settings";

export type ScanLanguage = "auto" | "python" | "java";

export interface ScanDefaults {
  enableAi: boolean;
  language: ScanLanguage;
}

const FALLBACK: ScanDefaults = { enableAi: false, language: "auto" };

/** Đọc cài đặt quét mặc định của người dùng (lưu trong trình duyệt). An toàn khi chạy phía máy chủ. */
export function readScanDefaults(): ScanDefaults {
  if (typeof window === "undefined") return FALLBACK;
  try {
    const raw = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) ?? "{}") as Partial<ScanDefaults>;
    const language = raw.language === "python" || raw.language === "java" ? raw.language : "auto";
    return { enableAi: raw.enableAi === true, language };
  } catch {
    return FALLBACK;
  }
}

export function writeScanDefaults(next: ScanDefaults): void {
  window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(next));
}
