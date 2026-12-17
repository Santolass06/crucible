import { createContext, useContext, type ReactNode } from "react";
import type { MessageKey } from "./en";

export type Language = "en" | "pt-PT";

export type TranslationParams = Record<string, string | number>;
export type Translate = (key: MessageKey, params?: TranslationParams) => string;

export const LANGUAGES: { id: Language; labelKey: MessageKey }[] = [
  { id: "en", labelKey: "language.en" },
  { id: "pt-PT", labelKey: "language.ptPT" },
];

const CATALOGS: Partial<Record<Language, Record<MessageKey, string>>> = {};
const LOADING: Partial<Record<Language, Promise<void>>> = {};

const BOOT_FALLBACK: Partial<Record<MessageKey, string>> = {
  "app.boot.reading": "Reading local settings and toolchain state…",
  "app.boot.failedTitle": "Crucible could not start",
  "app.boot.failedBody": "app_info or get_settings returned no data.",
  "app.boot.retry": "Try again",
  "app.boot.hint":
    "Run the desktop build with npm run tauri dev. The browser build uses demo data when no Tauri runtime is present.",
};

export function ensureCatalog(language: Language): Promise<void> {
  const existing = LOADING[language];
  if (existing) return existing;
  const loading =
    language === "pt-PT"
      ? import("./pt-PT").then((module) => {
          CATALOGS[language] = module.ptPT;
        })
      : import("./en").then((module) => {
          CATALOGS[language] = module.en;
        });
  LOADING[language] = loading;
  return loading;
}

export function translate(language: Language, key: MessageKey, params?: TranslationParams): string {
  const template = CATALOGS[language]?.[key] ?? BOOT_FALLBACK[key] ?? key;
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}

export function makeTranslator(language: Language): Translate {
  return (key, params) => translate(language, key, params);
}

type I18nValue = {
  language: Language;
  t: Translate;
};

const I18nContext = createContext<I18nValue>({ language: "en", t: makeTranslator("en") });

export function I18nProvider({ language, children }: { language: Language; children: ReactNode }) {
  return (
    <I18nContext.Provider value={{ language, t: makeTranslator(language) }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
