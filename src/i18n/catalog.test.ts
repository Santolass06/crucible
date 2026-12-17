import { beforeAll, describe, expect, it } from "vitest";
import { en, type MessageKey } from "./en";
import { ptPT } from "./pt-PT";
import { LANGUAGES, ensureCatalog, makeTranslator, translate } from "./index";

beforeAll(async () => {
  await Promise.all([ensureCatalog("en"), ensureCatalog("pt-PT")]);
});

function placeholders(template: string): string[] {
  return [...template.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((match) => match[1]).sort();
}

describe("i18n catalogs", () => {
  it("keeps en and pt-PT key sets and interpolation placeholders identical", () => {
    const enKeys = Object.keys(en).sort();
    const ptKeys = Object.keys(ptPT).sort();
    expect(ptKeys).toEqual(enKeys);
    for (const key of enKeys as MessageKey[]) {
      expect(en[key].trim().length).toBeGreaterThan(0);
      expect(ptPT[key].trim().length).toBeGreaterThan(0);
      expect(placeholders(ptPT[key]), `placeholders for ${key}`).toEqual(placeholders(en[key]));
    }
  });

  it("translates shell, safety, first-run and settings strings to pt-PT", () => {
    expect(translate("en", "nav.settings.label")).toBe("Settings");
    expect(translate("pt-PT", "nav.settings.label")).toBe("Definições");
    expect(translate("pt-PT", "nav.home.label")).toBe("Início");
    expect(translate("pt-PT", "safety.scope")).toContain("Modo de segurança");
    expect(translate("pt-PT", "terms.accept")).toBe("Aceitar e continuar");
    expect(translate("pt-PT", "settings.ble.neverKey")).toMatch(/nunca são guardadas/i);
    expect(translate("pt-PT", "safety.badgeAria", { mode: "Seguro" })).toContain("Seguro");
    expect(translate("en", "safety.badgeAria", { mode: "Safe" })).toContain("Safe");
    expect(translate("pt-PT", "language.ptPT")).toBe("Português (Portugal)");
  });

  it("interpolates known parameters and leaves unknown placeholders intact", () => {
    const t = makeTranslator("en");
    expect(t("palette.searchEverythingFor", { query: "nmap" })).toBe(
      "Search everything for “nmap”",
    );
    expect(t("app.status.tools", { installed: 8, total: 13 })).toBe("8/13 tools");
    expect(translate("pt-PT", "app.status.adapters", { count: 2 })).toBe("2 adaptadores");
    expect(t("app.status.tools", { installed: 1 })).toBe("1/{total} tools");
  });

  it("lists exactly English and pt-PT as interface languages", () => {
    expect(LANGUAGES.map((entry) => entry.id)).toEqual(["en", "pt-PT"]);
    expect(LANGUAGES.map((entry) => translate("pt-PT", entry.labelKey))).toEqual([
      "English",
      "Português (Portugal)",
    ]);
  });
});
