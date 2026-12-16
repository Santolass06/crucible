import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { GeomacController } from "../features/geomac/useGeomac";
import type { GeomacPinView } from "../platform/geomac-api";
import { GeomacPage } from "./GeomacPage";

const pins: GeomacPinView[] = [
  {
    id: "pin-1",
    projectId: "scratch",
    label: "Office AP",
    bssidMasked: "AA:BB:CC:**:**:**",
    latitude: 38.7223,
    longitude: -9.1393,
    source: "lookup",
    category: "lookup",
    accuracyM: 35,
    notes: "fixture office",
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
  },
  {
    id: "pin-2",
    projectId: "scratch",
    label: "Cracked Cafe",
    bssidMasked: "10:20:30:**:**:**",
    latitude: 41.1496,
    longitude: -8.6109,
    source: "cracked_handshake",
    category: "cracked_handshake",
    accuracyM: null,
    notes: "lab capture",
    createdAt: 1_700_000_100_000,
    updatedAt: 1_700_000_100_000,
  },
];

function controller(overrides: Partial<GeomacController> = {}): GeomacController {
  return {
    pins,
    loading: false,
    busy: false,
    error: "",
    notice: "",
    exportResult: null,
    importResult: null,
    wlocResult: null,
    open: vi.fn(async () => undefined),
    refresh: vi.fn(async () => undefined),
    addPin: vi.fn(async () => true),
    deletePin: vi.fn(async () => undefined),
    importJson: vi.fn(async () => undefined),
    exportPins: vi.fn(async () => undefined),
    wlocLookup: vi.fn(async () => undefined),
    clearExport: vi.fn(),
    clearMessages: vi.fn(),
    ...overrides,
  };
}

function renderPage(ctrl: GeomacController) {
  return render(
    <GeomacPage controller={ctrl} projectId="scratch" projectName="Scratch" onBack={() => undefined} />,
  );
}

describe("GeomacPage map, pins and filters", () => {
  it("renders pins on the offline map and in the accessible table with masked addresses", () => {
    const ctrl = controller();
    renderPage(ctrl);
    const map = screen.getByRole("img", { name: /World map with GeoMac pins/i });
    expect(map.querySelectorAll(".geomac-pin")).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Map pin: Office AP" })).toBeInTheDocument();
    expect(screen.getByText("AA:BB:CC:**:**:**")).toBeInTheDocument();
    expect(screen.queryByText("AA:BB:CC:DD:EE:FF")).not.toBeInTheDocument();
    expect(screen.getByText(/2 of 2 pin\(s\) shown/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Map pin: Office AP" }));
    expect(screen.getByRole("heading", { name: "Office AP" })).toBeInTheDocument();
    expect(screen.getAllByText("38.7223° N, 9.1393° W").length).toBeGreaterThan(0);
    expect(screen.getByText("35 m")).toBeInTheDocument();
    expect(screen.getByText("fixture office")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Clear$/i }));
    expect(screen.getByText(/Select a pin on the map or in the table/i)).toBeInTheDocument();
  });

  it("filters by search, category and cracked-only", () => {
    const ctrl = controller();
    renderPage(ctrl);
    fireEvent.change(screen.getByLabelText("Search pins"), { target: { value: "office" } });
    expect(screen.getByRole("button", { name: "Map pin: Office AP" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Map pin: Cracked Cafe" })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search pins"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Filter category"), { target: { value: "cracked_handshake" } });
    expect(screen.getByRole("button", { name: "Map pin: Cracked Cafe" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Map pin: Office AP" })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter category"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /Cracked handshakes and Pixie results only/i }));
    expect(screen.getByRole("button", { name: "Map pin: Cracked Cafe" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Map pin: Office AP" })).not.toBeInTheDocument();
  });

  it("adds, validates and deletes pins", async () => {
    const ctrl = controller();
    renderPage(ctrl);
    fireEvent.click(screen.getByRole("button", { name: /^Add pin$/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Label is required/i);
    expect(ctrl.addPin).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "New AP" } });
    fireEvent.change(screen.getByLabelText("Latitude"), { target: { value: "95" } });
    fireEvent.change(screen.getByLabelText("Longitude"), { target: { value: "-9.1" } });
    fireEvent.click(screen.getByRole("button", { name: /^Add pin$/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Latitude must be/i);
    expect(ctrl.addPin).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Latitude"), { target: { value: "38.7" } });
    fireEvent.change(screen.getByLabelText("Longitude"), { target: { value: "-9.1" } });
    fireEvent.change(screen.getByLabelText("BSSID (optional)"), { target: { value: "aa:bb:cc:dd:ee:ff" } });
    fireEvent.change(screen.getByLabelText("Accuracy in metres (optional)"), { target: { value: "20" } });
    fireEvent.change(screen.getByLabelText("Notes (optional)"), { target: { value: "field note" } });
    fireEvent.click(screen.getByRole("button", { name: /^Add pin$/i }));
    await waitFor(() =>
      expect(ctrl.addPin).toHaveBeenCalledWith("scratch", {
        label: "New AP",
        bssid: "AA:BB:CC:DD:EE:FF",
        latitude: 38.7,
        longitude: -9.1,
        category: "manual",
        accuracyM: 20,
        notes: "field note",
      }),
    );
    expect(screen.getByLabelText("Label")).toHaveValue("");

    fireEvent.click(screen.getByRole("button", { name: /Delete Office AP/i }));
    await waitFor(() => expect(ctrl.deletePin).toHaveBeenCalledWith("scratch", "pin-1"));
  });
});

describe("GeomacPage WLoc, import and export", () => {
  it("warns about the external WLoc request and validates the BSSID before calling", async () => {
    const ctrl = controller();
    renderPage(ctrl);
    expect(screen.getByText(/sends this BSSID to/i)).toBeInTheDocument();
    expect(screen.getByText("gs-loc.apple.com")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("BSSID"), { target: { value: "abc" } });
    fireEvent.click(screen.getByRole("button", { name: /Look up BSSID/i }));
    expect(screen.getByText(/must contain exactly 12 hex digits/i)).toBeInTheDocument();
    expect(ctrl.wlocLookup).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("BSSID"), { target: { value: "aa:bb:cc:dd:ee:ff" } });
    fireEvent.change(screen.getByLabelText("Pin label (optional)"), { target: { value: "Office AP" } });
    fireEvent.click(screen.getByRole("button", { name: /Look up BSSID/i }));
    await waitFor(() => expect(ctrl.wlocLookup).toHaveBeenCalledWith("scratch", "aa:bb:cc:dd:ee:ff", "Office AP"));
  });

  it("shows WLoc and import results", () => {
    const ctrl = controller({
      wlocResult: {
        found: true,
        provider: "apple-wloc",
        message: "Apple WLoc returned coordinates; pin stored locally with a masked address.",
        pin: pins[0],
      },
      importResult: { imported: 3, skippedDuplicates: 1, total: 3 },
    });
    renderPage(ctrl);
    expect(screen.getByText("Location found")).toBeInTheDocument();
    expect(screen.getByText(/Apple WLoc returned coordinates/i)).toBeInTheDocument();
    expect(screen.getByText("Imported 3")).toBeInTheDocument();
    expect(screen.getByText(/Skipped 1 duplicate/i)).toBeInTheDocument();
  });

  it("imports pasted JSON and previews masked KML/CSV exports with opt-in addresses", async () => {
    const ctrl = controller({
      exportResult: {
        format: "kml",
        path: "/home/user/.local/share/crucible/reports/geomac/geomac-1.kml",
        redacted: true,
        pinCount: 2,
        sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        bytes: 512,
        preview: "<?xml version=\"1.0\"?><kml><Placemark><name>Office AP</name></Placemark></kml>",
      },
    });
    renderPage(ctrl);
    fireEvent.change(screen.getByLabelText("GeoMac JSON"), { target: { value: "[{\"label\":\"A\",\"lat\":1,\"lon\":2}]" } });
    fireEvent.click(screen.getByRole("button", { name: /Import JSON/i }));
    await waitFor(() =>
      expect(ctrl.importJson).toHaveBeenCalledWith("scratch", "[{\"label\":\"A\",\"lat\":1,\"lon\":2}]"),
    );

    const includeAddresses = screen.getByRole("checkbox", { name: /Include full BSSIDs in the export/i });
    expect(includeAddresses).not.toBeChecked();
    expect(screen.getByText("Addresses masked")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Export KML/i }));
    await waitFor(() => expect(ctrl.exportPins).toHaveBeenCalledWith("scratch", "kml", false));
    expect(screen.getByText(/geomac-1.kml/)).toBeInTheDocument();
    expect(screen.getByText(/abcdef0123456789…/)).toBeInTheDocument();
    expect(screen.getByLabelText("Export preview")).toHaveTextContent("Office AP");

    fireEvent.click(includeAddresses);
    fireEvent.change(screen.getByLabelText("Format"), { target: { value: "csv" } });
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/i }));
    await waitFor(() => expect(ctrl.exportPins).toHaveBeenCalledWith("scratch", "csv", true));
  });
});
