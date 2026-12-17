import { createContext, useContext, type ReactNode } from "react";
import { en, type MessageKey } from "./en";
import { ptPT } from "./pt-PT";

export type Language = "en" | "pt-PT";

export type TranslationParams = Record<string, string | number>;
export type Translate = (key: MessageKey, params?: TranslationParams) => string;

export const LANGUAGES: { id: Language; labelKey: MessageKey }[] = [
  { id: "en", labelKey: "language.en" },
  { id: "pt-PT", labelKey: "language.ptPT" },
];

const CATALOGS: Record<Language, Record<MessageKey, string>> = {
  en,
  "pt-PT": ptPT,
};

export function translate(language: Language, key: MessageKey, params?: TranslationParams): string {
  const template = CATALOGS[language][key];
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}

export function makeTranslator(language: Language): Translate {
  return (key, params) => translate(language, key, params);
}

const english = makeTranslator("en");

type I18nValue = {
  language: Language;
  t: Translate;
};

const I18nContext = createContext<I18nValue>({ language: "en", t: english });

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
