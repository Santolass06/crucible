import { useRef, useState } from "react";
import {
  auditDelete,
  auditGet,
  auditList,
  auditReport,
  auditRetest,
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

function includedDevices(audit: AuditRecord): Set<string> {
  return new Set(audit.devices.filter((device) => device.included).map((device) => device.id));
}

function intrusiveDevicesFrom(audit: AuditRecord): Set<string> {
  return new Set(
    audit.devices
      .filter((device) => device.included && device.intrusive)
      .map((device) => device.id),
  );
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
  intrusiveDevices: Set<string>;
  starting: boolean;
  scanning: boolean;
  retesting: boolean;
  reporting: boolean;
  error: string;
  notice: string;
  report: AuditReport | null;
  open: (projectId?: string) => Promise<void>;
  selectSubnet: (subnet: string) => void;
  selectLevel: (level: AuditLevel) => void;
  setAttestation: (value: boolean) => void;
  toggleDevice: (deviceId: string) => void;
  toggleIntrusive: (deviceId: string) => void;
  selectAllDevices: () => void;
  selectKnownDevices: () => void;
  start: (projectId?: string) => Promise<void>;
  scan: () => Promise<void>;
  retest: (auditId: string, attestation: boolean) => Promise<void>;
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
  const [intrusiveDevices, setIntrusiveDevices] = useState<Set<string>>(new Set());
  const [starting, setStarting] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [retesting, setRetesting] = useState(false);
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
    const removing = selectedDevices.has(deviceId);
    setSelectedDevices((current) => {
      const next = new Set(current);
      if (next.has(deviceId)) {
        next.delete(deviceId);
      } else {
        next.add(deviceId);
      }
      return next;
    });
    if (removing) {
      setIntrusiveDevices((current) => {
        if (!current.has(deviceId)) return current;
        const next = new Set(current);
        next.delete(deviceId);
        return next;
      });
    }
  }

  function toggleIntrusive(deviceId: string) {
    if (!activeAudit || activeAudit.level !== "intrusive") return;
    if (!selectedDevices.has(deviceId)) return;
    if (activeAudit.devices.some((device) => device.id === deviceId && device.isSelf)) return;
    setIntrusiveDevices((current) => {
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
    const next = new Set(
      activeAudit.devices.filter((device) => !device.isSelf).map((device) => device.id),
    );
    setSelectedDevices(next);
    setIntrusiveDevices((current) => new Set([...current].filter((id) => next.has(id))));
  }

  function selectKnownDevices() {
    if (!activeAudit) return;
    const next = defaultSelectedDevices(activeAudit.devices);
    setSelectedDevices(next);
    setIntrusiveDevices((current) => new Set([...current].filter((id) => next.has(id))));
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
      setIntrusiveDevices(intrusiveDevicesFrom(audit));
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
      const intrusiveIds =
        activeAudit.level === "intrusive"
          ? [...intrusiveDevices].filter((id) => selectedDevices.has(id))
          : [];
      const audit = await auditScan(activeAudit.id, [...selectedDevices], intrusiveIds);
      setActiveAudit(audit);
      setSelectedDevices(includedDevices(audit));
      setIntrusiveDevices(intrusiveDevicesFrom(audit));
      setNotice(
        audit.status === "aborted-link-lost"
          ? "The link or gateway changed during the scan. Probing stopped and partial evidence was kept."
          : `Scan complete: ${audit.checks.length} ${audit.checks.length === 1 ? "check" : "checks"} and ${audit.findings.length} ${audit.findings.length === 1 ? "finding" : "findings"}.`,
      );
      await refreshAudits(audit.projectId);
    } catch (caught) {
      setError(`The scan did not finish. ${describeError(caught)}`);
      try {
        const reloaded = await auditGet(activeAudit.id);
        setActiveAudit(reloaded);
        setSelectedDevices(includedDevices(reloaded));
        setIntrusiveDevices(intrusiveDevicesFrom(reloaded));
      } catch {
        setNotice("The scan stopped before the audit record could be reloaded.");
      }
    } finally {
      setScanning(false);
    }
  }

  async function retest(auditId: string, attestation: boolean) {
    setRetesting(true);
    setError("");
    setNotice("");
    setReport(null);
    try {
      const audit = await auditRetest(auditId, attestation);
      setActiveAudit(audit);
      setSelectedDevices(includedDevices(audit));
      setIntrusiveDevices(intrusiveDevicesFrom(audit));
      setNotice("Retest created as a new audit. Review the inventory and run checks.");
      await refreshAudits(activeAudit?.projectId ?? audit.projectId);
    } catch (caught) {
      setError(`The retest was not created. ${describeError(caught)}`);
    } finally {
      setRetesting(false);
    }
  }

  async function selectAudit(auditId: string) {
    setError("");
    setNotice("");
    setReport(null);
    try {
      const audit = await auditGet(auditId);
      setActiveAudit(audit);
      setSelectedDevices(includedDevices(audit));
      setIntrusiveDevices(intrusiveDevicesFrom(audit));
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
        setIntrusiveDevices(new Set());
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
    setIntrusiveDevices(new Set());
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
    intrusiveDevices,
    starting,
    scanning,
    retesting,
    reporting,
    error,
    notice,
    report,
    open,
    selectSubnet,
    selectLevel,
    setAttestation,
    toggleDevice,
    toggleIntrusive,
    selectAllDevices,
    selectKnownDevices,
    start,
    scan,
    retest,
    selectAudit,
    deleteAudit: removeAudit,
    generateReport,
    clearReport,
    reset,
  };
}
