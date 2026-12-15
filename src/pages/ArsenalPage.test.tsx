import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ArsenalTemplatesController } from "../features/arsenal/useArsenalTemplates";
import type { ArsenalPlan, ArsenalTemplate } from "../platform/api";
import { ArsenalPage } from "./ArsenalPage";

const safeTemplate: ArsenalTemplate = {
  schema: "crucible.arsenal/v1",
  id: "tcp-port-check",
  name: "TCP port check",
  description: "Read-only TCP connect check against one port on the target.",
  mode: "safe",
  command: "nmap",
  args: ["-sT", "-Pn", "-n", "-p", "{PORT}", "{IP}"],
  variables: ["IP", "PORT"],
  requires: ["nmap"],
  risk: "read-only",
  timeoutMs: 60000,
  warning: null,
  references: ["https://nmap.org/book/man-briefoptions.html"],
};

const intrusiveTemplate: ArsenalTemplate = {
  ...safeTemplate,
  id: "credential-check",
  name: "Credential check",
  mode: "intrusive",
  command: "hydra",
  risk: "credential",
};

const plan: ArsenalPlan = {
  templateId: "tcp-port-check",
  name: "TCP port check",
  description: safeTemplate.description,
  mode: "safe",
  risk: "read-only",
  tool: "nmap",
  args: ["-sT", "-Pn", "-n", "-p", "443", "127.0.0.1"],
  timeoutMs: 60000,
  warning: null,
  references: safeTemplate.references,
};

function controller(overrides: Partial<ArsenalTemplatesController> = {}): ArsenalTemplatesController {
  return {
    templates: [safeTemplate, intrusiveTemplate],
    runs: [],
    loading: false,
    busy: false,
    error: "",
    notice: "",
    open: vi.fn(async () => undefined),
    plan: vi.fn(async () => plan),
    run: vi.fn(async () => ({
      id: "arsenal-1",
      projectId: "scratch",
      templateId: "tcp-port-check",
      name: "TCP port check",
      mode: "safe" as const,
      tool: "nmap",
      args: plan.args,
      jobId: "job-1",
      startedAt: 100,
    })),
    clearMessages: vi.fn(),
    ...overrides,
  };
}

function renderPage(templates: ArsenalTemplatesController, safetyMode: "safe" | "intrusive" = "safe") {
  return render(
    <ArsenalPage
      results={[]}
      entries={[]}
      searching={false}
      error=""
      notice=""
      safetyMode={safetyMode}
      projectId="scratch"
      templates={templates}
      onSearch={vi.fn()}
      onImport={vi.fn()}
      onBack={vi.fn()}
    />,
  );
}

describe("ArsenalPage templates", () => {
  it("hides templates above the current Safety Mode and requires preview plus confirmation", async () => {
    const templates = controller();
    renderPage(templates);
    expect(screen.getAllByText("TCP port check").length).toBeGreaterThan(0);
    expect(screen.queryByText("Credential check")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("{IP}"), { target: { value: "127.0.0.1" } });
    fireEvent.change(screen.getByLabelText("{PORT}"), { target: { value: "443" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview plan/i }));

    await waitFor(() =>
      expect(templates.plan).toHaveBeenCalledWith("tcp-port-check", {
        IP: "127.0.0.1",
        PORT: "443",
      }),
    );
    const runButton = await screen.findByRole("button", { name: /Confirm and run/i });
    expect(runButton).toBeDisabled();
    expect(await screen.findByText(/nmap -sT -Pn -n -p 443 127.0.0.1/)).toBeInTheDocument();
    expect(screen.getByText(/No command has run yet/i)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/I reviewed the resolved command/i));
    expect(runButton).toBeEnabled();
    fireEvent.click(runButton);
    await waitFor(() =>
      expect(templates.run).toHaveBeenCalledWith(
        "tcp-port-check",
        { IP: "127.0.0.1", PORT: "443" },
        true,
        "scratch",
      ),
    );
  });

  it("shows intrusive templates in intrusive mode and validates inputs before planning", () => {
    const templates = controller();
    renderPage(templates, "intrusive");
    expect(screen.getByText("Credential check")).toBeInTheDocument();

    const cards = screen.getAllByRole("article");
    expect(cards.length).toBe(2);
    const card = within(screen.getByRole("article", { name: "TCP port check template" }));
    fireEvent.change(card.getByLabelText("{IP}"), { target: { value: "127.0.0.1" } });
    fireEvent.change(card.getByLabelText("{PORT}"), { target: { value: "70000" } });
    fireEvent.click(card.getByRole("button", { name: /Preview plan/i }));
    expect(card.getByText("Enter a port from 1 to 65535.")).toBeInTheDocument();
    expect(templates.plan).not.toHaveBeenCalled();
  });

  it("shows template errors and empty state", () => {
    renderPage(controller({ templates: [], error: "templates failed" }));
    expect(screen.getByText("templates failed")).toBeInTheDocument();
    expect(screen.getByText("No templates in this Safety Mode")).toBeInTheDocument();
    expect(screen.getByText(/hidden, not shown with a lock/i)).toBeInTheDocument();
  });
});
