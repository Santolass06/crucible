import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LabPage } from "./LabPage";

describe("LabPage", () => {
  it("keeps the lab separate from Safety Mode and opens the Metasploit lab profile", () => {
    const onOpen = vi.fn();
    render(<LabPage safetyMode="safe" onOpenMsfLab={onOpen} />);
    expect(screen.getByText(/Safety Mode never hides, stops, or gates the lab or msfconsole/i)).toBeInTheDocument();
    expect(screen.getByText(/separate surface from Safety Mode/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Open MSF lab profile/i }));
    expect(onOpen).toHaveBeenCalledTimes(1);
  });
});
