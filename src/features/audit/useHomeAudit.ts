import { useRef, useState } from "react";
import {
  auditDelete,
  auditGet,
  auditList,
  auditReport,
  auditScan,
  auditScope,
  auditStart,
  type AuditLevel,
  type AuditRecord,
  type AuditReport,
  type AuditScopeView,
  type AuditSummary,
} from "../../platform/api";
import { defaultSelectedDevices } from "./model";

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type HomeAuditController = {
  scopeView: AuditScopeView | null;
  scopeLoading: boolean;
  audits: AuditSummary[];
  activeAudit: AuditRecord | null;
  selectedSubnet: string;
  level: AuditLevel;
  attestation: boolean;
  selectedDevices: Set<string>;
  starting: boolean;
  scanning: boolean;
  reporting: boolean;
  error: string;
  notice: string;
  report: AuditReport | null;
  open: (projectId?: string) => Promise<void>;
  selectSubnet: (subnet: string) => void;
  selectLevel: (level: AuditLevel) => void;
  setAttestation: (value: boolean) => void;
  toggleDevice: (deviceId: string) => void;
  selectAllDevices: () => void;
  selectKnownDevices: () => void;
  start: (projectId?: string) => Promise<void>;
  scan: () => Promise<void>;
  selectAudit: (auditId: string) => Promise<void>;
  deleteAudit: (auditId: string) => Promise<void>;
  generateReport: (format: "markdown" | "json", redacted: boolean) => Promise<void>;
  clearReport: () => void;
  reset: () => void;
};

export function useHomeAudit(): HomeAuditController {
  const [scopeView, setScopeView] = useState<AuditScopeView | null>(null);
  const [scopeLoading, setScopeLoading] = useState(false);
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [activeAudit, setActiveAudit] = useState<AuditRecord | null>(null);
  const [selectedSubnet, setSelectedSubnet] = useState("");
  const [level, setLevel] = useState<AuditLevel>("safe");
  const [attestation, setAttestation] = useState(false);
  const [selectedDevices, setSelectedDevices] = useState<Set<string>>(new Set());
  const [starting, setStarting] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [reporting, setReporting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [report, setReport] = useState<AuditReport | null>(null);
  const openSequence = useRef(0);

  async function open(projectId?: string) {
    const sequence = openSequence.current + 1;
    openSequence.current = sequence;
    setScopeLoading(true);
    setError("");
    const [scopeResult, auditsResult] = await Promise.allSettled([
      auditScope(),
      auditList(projectId, 20),
    ]);
    if (sequence !== openSequence.current) return;
    if (scopeResult.status === "fulfilled") {
      const value = scopeResult.value;
      setScopeView(value);
      const valid = value.candidates.filter((candidate) => candidate.valid);
      setSelectedSubnet((current) => {
        if (valid.some((candidate) => candidate.subnet === current)) return current;
        const preferred = valid.find((candidate) => candidate.isDefault) ?? valid[0];
        return preferred?.subnet ?? "";
      });
    } else {
      setScopeView(null);
      setError(`Scope discovery failed. ${describeError(scopeResult.reason)}`);
    }
    if (auditsResult.status === "fulfilled") {
      setAudits(auditsResult.value);
    } else if (scopeResult.status === "fulfilled") {
      setError(`Audit history failed. ${describeError(auditsResult.reason)}`);
    }
    setScopeLoading(false);
  }

  function selectSubnet(subnet: string) {
    setSelectedSubnet(subnet);
  }

  function selectLevel(next: AuditLevel) {
    setLevel(next);
  }

  function toggleDevice(deviceId: string) {
    setSelectedDevices((current) => {
      const next = new Set(current);
      if (next.has(deviceId)) {
        next.delete(deviceId);
      } else {
        next.add(deviceId);
      }
      return next;
    });
  }

  function selectAllDevices() {
    if (!activeAudit) return;
    setSelectedDevices(
      new Set(activeAudit.devices.filter((device) => !device.isSelf).map((device) => device.id)),
    );
  }

  function selectKnownDevices() {
    if (!activeAudit) return;
    setSelectedDevices(defaultSelectedDevices(activeAudit.devices));
  }

  async function refreshAudits(projectId?: string) {
    try {
      setAudits(await auditList(projectId, 20));
    } catch {
      setAudits((current) => current);
    }
  }

  async function start(projectId?: string) {
    if (!selectedSubnet) {
      setError("Choose a valid private subnet before starting the audit.");
      return;
    }
    if (!attestation) {
      setError("Confirm the ownership attestation before starting the audit.");
      return;
    }
    setStarting(true);
    setError("");
    setNotice("");
    setReport(null);
    try {
      const audit = await auditStart(projectId ?? null, selectedSubnet, level, attestation);
      setActiveAudit(audit);
      setSelectedDevices(defaultSelectedDevices(audit.devices));
      setNotice(
        audit.status === "aborted-link-lost"
          ? "Discovery stopped because the link or gateway changed; partial evidence was kept."
          : `${audit.devices.length} devices discovered. Review the inventory and select the devices to check.`,
      );
      await refreshAudits(projectId);
    } catch (caught) {
      setError(`The audit was not started. ${describeError(caught)}`);
    } finally {
      setStarting(false);
    }
  }

  async function scan() {
    if (!activeAudit) return;
    if (selectedDevices.size === 0) {
      setError("Select at least one device to check.");
      return;
    }
    setScanning(true);
    setError("");
    setNotice("");
    setReport(null);
    try {
      const audit = await auditScan(activeAudit.id, [...selectedDevices]);
      setActiveAudit(audit);
      setSelectedDevices(new Set(audit.devices.filter((device) => device.included).map((device) => device.id)));
      setNotice(
        audit.status === "aborted-link-lost"
          ? "The link or gateway changed during the scan. Probing stopped and partial evidence was kept."
          : `Scan complete: ${audit.checks.length} ${audit.checks.length === 1 ? "check" : "checks"} and ${audit.findings.length} ${audit.findings.length === 1 ? "finding" : "findings"}.`,
      );
      await refreshAudits(audit.projectId);
    } catch (caught) {
      setError(`The scan did not finish. ${describeError(caught)}`);
      try {
        setActiveAudit(await auditGet(activeAudit.id));
      } catch {
        setNotice("The scan stopped before the audit record could be reloaded.");
      }
    } finally {
      setScanning(false);
    }
  }

  async function selectAudit(auditId: string) {
    setError("");
    setNotice("");
    setReport(null);
    try {
      const audit = await auditGet(auditId);
      setActiveAudit(audit);
      setSelectedDevices(new Set(audit.devices.filter((device) => device.included).map((device) => device.id)));
    } catch (caught) {
      setError(`The audit could not be opened. ${describeError(caught)}`);
    }
  }

  async function removeAudit(auditId: string) {
    setError("");
    try {
      await auditDelete(auditId);
      if (activeAudit?.id === auditId) {
        setActiveAudit(null);
        setSelectedDevices(new Set());
        setReport(null);
      }
      setNotice("Audit deleted.");
      await refreshAudits(activeAudit?.projectId);
    } catch (caught) {
      setError(`The audit was not deleted. ${describeError(caught)}`);
    }
  }

  async function generateReport(format: "markdown" | "json", redacted: boolean) {
    if (!activeAudit) return;
    setReporting(true);
    setError("");
    try {
      const result = await auditReport(activeAudit.id, format, redacted);
      setReport(result);
      setNotice(`Report written to ${result.path}.`);
    } catch (caught) {
      setError(`The report was not generated. ${describeError(caught)}`);
    } finally {
      setReporting(false);
    }
  }

  function clearReport() {
    setReport(null);
  }

  function reset() {
    setActiveAudit(null);
    setSelectedDevices(new Set());
    setAttestation(false);
    setReport(null);
    setError("");
    setNotice("");
    setLevel("safe");
  }

  return {
    scopeView,
    scopeLoading,
    audits,
    activeAudit,
    selectedSubnet,
    level,
    attestation,
    selectedDevices,
    starting,
    scanning,
    reporting,
    error,
    notice,
    report,
    open,
    selectSubnet,
    selectLevel,
    setAttestation,
    toggleDevice,
    selectAllDevices,
    selectKnownDevices,
    start,
    scan,
    selectAudit,
    deleteAudit: removeAudit,
    generateReport,
    clearReport,
    reset,
  };
}
