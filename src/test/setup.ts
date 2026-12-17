import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeAll } from "vitest";
import { ensureCatalog } from "../i18n";

beforeAll(async () => {
  await Promise.all([ensureCatalog("en"), ensureCatalog("pt-PT")]);
});

afterEach(cleanup);
