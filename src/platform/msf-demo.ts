import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  MsfLabExercise,
  MsfLabSession,
  MsfModuleInstallResult,
  MsfModuleRecord,
  MsfModulesView,
  MsfPayloadRecord,
  MsfPreset,
  MsfSession,
  MsfvenomOptions,
  MsfvenomPlan,
  MsfvenomRequest,
} from "./api";

const DEMO_MSF_PRESETS: MsfPreset[] = [
  {
    id: "service-recon",
    name: "Service recon",
    category: "Scanner",
    description: "Search scanner modules and inspect options before running a check.",
    commands: ["search auxiliary/scanner", "use auxiliary/scanner/http/http_version", "show options"],
    references: ["https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html"],
  },
  {
    id: "session-review",
    name: "Review sessions",
    category: "Sessions",
    description: "List live sessions and interact with one through the raw console.",
    commands: ["sessions -l", "sessions -i <id>"],
    references: ["https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html"],
  },
];

const DEMO_MSF_OPTIONS: MsfvenomOptions = {
  payloads: [
    { id: "linux/x64/meterpreter/reverse_tcp", label: "Linux x64 Meterpreter reverse TCP", needsHost: true },
    { id: "linux/x64/meterpreter/bind_tcp", label: "Linux x64 Meterpreter bind TCP", needsHost: false },
  ],
  formats: [
    { id: "elf", extension: "elf" },
    { id: "raw", extension: "bin" },
  ],
};

const DEMO_MSF_EXERCISES: MsfLabExercise[] = [
  {
    id: "http-version-scan",
    title: "HTTP version scan against the disposable target",
    difficulty: "T0",
    objective: "Use the module browser to find the HTTP version scanner and run it explicitly against the managed loopback target.",
    targetLabel: "Disposable loopback HTTP fixture",
    steps: [
      {
        title: "Inspect the module",
        instruction: "Open the raw lab console and search for the HTTP version scanner before using it.",
        commands: ["search http_version", "use auxiliary/scanner/http/http_version"],
        expected: "The module loads and show options lists RHOSTS and RPORT.",
      },
    ],
    resetNote: "Reset clears the disposable target request state; the session transcript and these steps are kept.",
    references: ["https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html"],
  },
];

const DEMO_MSF_WARNING =
  "User modules run with the same Metasploit privileges as msfconsole. Crucible does not filter, sandbox, preview, or control installed modules, and installing never runs them.";

const demoMsf = {
  modules: [] as MsfModuleRecord[],
  payloads: [] as MsfPayloadRecord[],
  sessions: [] as MsfLabSession[],
  sequence: 1,
};

export async function msfPresets(): Promise<MsfPreset[]> {
  if (!isTauri()) {
    return DEMO_MSF_PRESETS.map((preset) => ({ ...preset, commands: [...preset.commands], references: [...preset.references] }));
  }
  return invoke<MsfPreset[]>("msf_presets");
}

export async function msfModules(category: "exploits" | "auxiliary"): Promise<MsfModulesView> {
  if (!isTauri()) {
    return {
      category,
      modules: [
        {
          path: `${category === "exploits" ? "exploit" : "auxiliary"}/scanner/http/http_version`,
          disclosure: category === "exploits" ? "2020-01-01" : "",
          rank: "normal",
          name: "Demo module entry",
        },
      ],
    };
  }
  return invoke<MsfModulesView>("msf_modules", { category });
}

export async function msfSessions(): Promise<MsfSession[]> {
  if (!isTauri()) {
    return [{ id: 1, name: "demo", kind: "shell x64/linux", information: "user @ lab", connection: "127.0.0.1:4444 -> 127.0.0.1:50000" }];
  }
  return invoke<MsfSession[]>("msf_sessions");
}

export async function msfModuleInstall(
  sourcePath: string,
  kind?: string | null,
): Promise<MsfModuleInstallResult> {
  if (!isTauri()) {
    if (!sourcePath.trim() || !sourcePath.startsWith("/")) {
      throw new Error("module source path must be absolute without parent-directory segments");
    }
    const name = sourcePath.split("/").filter(Boolean).pop() ?? "module.rb";
    const now = Date.now();
    const record: MsfModuleRecord = {
      id: `msf-mod-demo-${demoMsf.sequence++}`,
      name,
      kind: kind ?? "exploits",
      relativePath: `${kind ?? "exploits"}/custom/${name}`,
      path: `/tmp/crucible-demo-msf/modules/${kind ?? "exploits"}/custom/${name}`,
      sha256: "a".repeat(64),
      sourcePath,
      installedAt: now,
    };
    demoMsf.modules.unshift(record);
    return { modules: [record], warning: DEMO_MSF_WARNING };
  }
  return invoke<MsfModuleInstallResult>("msf_module_install", { sourcePath, kind });
}

export async function msfModuleList(): Promise<MsfModuleRecord[]> {
  if (!isTauri()) return demoMsf.modules.map((module) => ({ ...module }));
  return invoke<MsfModuleRecord[]>("msf_module_list", { limit: 100 });
}

export async function msfModuleRemove(id: string): Promise<void> {
  if (!isTauri()) {
    const index = demoMsf.modules.findIndex((module) => module.id === id);
    if (index >= 0) demoMsf.modules.splice(index, 1);
    return;
  }
  await invoke("msf_module_remove", { id });
}

export async function msfvenomOptions(): Promise<MsfvenomOptions> {
  if (!isTauri()) {
    return {
      payloads: DEMO_MSF_OPTIONS.payloads.map((payload) => ({ ...payload })),
      formats: DEMO_MSF_OPTIONS.formats.map((format) => ({ ...format })),
    };
  }
  return invoke<MsfvenomOptions>("msfvenom_options");
}

function demoMsfvenomPlan(request: MsfvenomRequest): MsfvenomPlan {
  const payload = DEMO_MSF_OPTIONS.payloads.find((candidate) => candidate.id === request.payload);
  if (!payload) throw new Error(`unknown payload: ${request.payload}`);
  const format = DEMO_MSF_OPTIONS.formats.find((candidate) => candidate.id === request.format);
  if (!format) throw new Error(`unknown payload format: ${request.format}`);
  if (!Number.isInteger(request.lport) || request.lport < 1 || request.lport > 65535) {
    throw new Error("LPORT must be between 1 and 65535");
  }
  const lhost = payload.needsHost ? request.lhost?.trim() ?? "" : null;
  if (payload.needsHost && (!lhost || /\s|=/.test(lhost))) {
    throw new Error("this payload requires LHOST");
  }
  if (!payload.needsHost && request.lhost?.trim()) {
    throw new Error("this payload does not take LHOST");
  }
  const outputPath = `/tmp/crucible-demo-payloads/payload-${demoMsf.sequence}.${format.extension}`;
  const args = ["-p", payload.id];
  if (lhost) args.push(`LHOST=${lhost}`);
  args.push(`LPORT=${request.lport}`, "-f", format.id, "-o", outputPath);
  return {
    payload: payload.id,
    format: format.id,
    lhost,
    lport: request.lport,
    args,
    outputPath,
    timeoutMs: 180000,
  };
}

export async function msfvenomPlan(request: MsfvenomRequest): Promise<MsfvenomPlan> {
  if (!isTauri()) return demoMsfvenomPlan(request);
  return invoke<MsfvenomPlan>("msfvenom_plan", { request });
}

export async function msfvenomRun(
  request: MsfvenomRequest,
  projectId?: string,
): Promise<MsfPayloadRecord> {
  if (!isTauri()) {
    const plan = demoMsfvenomPlan(request);
    const now = Date.now();
    const record: MsfPayloadRecord = {
      id: `msf-payload-demo-${demoMsf.sequence++}`,
      projectId: projectId ?? "scratch",
      jobId: `demo-msfvenom-${now}`,
      payload: plan.payload,
      format: plan.format,
      lhost: plan.lhost,
      lport: plan.lport,
      path: plan.outputPath,
      sha256: "b".repeat(64),
      sizeBytes: 128,
      status: "verified",
      createdAt: now,
      verifiedAt: now,
    };
    demoMsf.payloads.unshift(record);
    return { ...record };
  }
  return invoke<MsfPayloadRecord>("msfvenom_run", { request, projectId });
}

export async function msfvenomVerify(payloadId: string): Promise<MsfPayloadRecord> {
  if (!isTauri()) {
    const record = demoMsf.payloads.find((item) => item.id === payloadId);
    if (!record) throw new Error(`unknown payload record: ${payloadId}`);
    return { ...record };
  }
  return invoke<MsfPayloadRecord>("msfvenom_verify", { payloadId });
}

export async function msfvenomPayloads(projectId?: string, limit = 50): Promise<MsfPayloadRecord[]> {
  if (!isTauri()) {
    return demoMsf.payloads
      .filter((record) => !projectId || record.projectId === projectId)
      .slice(0, limit)
      .map((record) => ({ ...record }));
  }
  return invoke<MsfPayloadRecord[]>("msfvenom_payloads", { projectId, limit });
}

export async function msfLabExercises(): Promise<MsfLabExercise[]> {
  if (!isTauri()) {
    return DEMO_MSF_EXERCISES.map((exercise) => ({
      ...exercise,
      steps: exercise.steps.map((step) => ({ ...step, commands: [...step.commands] })),
      references: [...exercise.references],
    }));
  }
  return invoke<MsfLabExercise[]>("msf_lab_exercises");
}

export async function msfLabStart(
  exerciseId: string,
  projectId?: string,
  targetHost?: string | null,
  targetPort?: number | null,
): Promise<MsfLabSession> {
  if (!isTauri()) {
    if (targetHost && targetHost !== "127.0.0.1") {
      throw new Error("the MSF lab profile only accepts the managed loopback target; public addresses and host interfaces are refused");
    }
    if (targetPort && targetPort !== 18080) {
      throw new Error("the MSF lab profile only accepts the managed loopback target port");
    }
    const exercise = DEMO_MSF_EXERCISES.find((item) => item.id === exerciseId);
    if (!exercise) throw new Error(`unknown Metasploit lab exercise: ${exerciseId}`);
    const now = Date.now();
    const session: MsfLabSession = {
      id: `msf-lab-demo-${demoMsf.sequence++}`,
      projectId: projectId ?? "scratch",
      exerciseId,
      runId: `msf-run-demo-${now}`,
      targetHost: "127.0.0.1",
      targetPort: 18080,
      status: "active",
      transcript: "",
      code: exercise.steps.map((step) => ({ ...step, commands: [...step.commands] })),
      createdAt: now,
      updatedAt: now,
      resetAt: null,
    };
    demoMsf.sessions.unshift(session);
    return session;
  }
  return invoke<MsfLabSession>("msf_lab_start", {
    exerciseId,
    projectId,
    targetHost: targetHost ?? null,
    targetPort: targetPort ?? null,
  });
}

export async function msfLabSessions(projectId?: string, limit = 50): Promise<MsfLabSession[]> {
  if (!isTauri()) {
    return demoMsf.sessions
      .filter((session) => !projectId || session.projectId === projectId)
      .slice(0, limit)
      .map((session) => ({ ...session, code: session.code.map((step) => ({ ...step, commands: [...step.commands] })) }));
  }
  return invoke<MsfLabSession[]>("msf_lab_sessions", { projectId, limit });
}

export async function msfLabSaveTranscript(sessionId: string, transcript: string): Promise<MsfLabSession> {
  if (!isTauri()) {
    const session = demoMsf.sessions.find((item) => item.id === sessionId);
    if (!session) throw new Error(`unknown lab session: ${sessionId}`);
    session.transcript = session.transcript ? `${session.transcript}\n${transcript}` : transcript;
    session.updatedAt = Date.now();
    return { ...session };
  }
  return invoke<MsfLabSession>("msf_lab_save_transcript", { sessionId, transcript });
}

export async function msfLabReset(sessionId: string): Promise<MsfLabSession> {
  if (!isTauri()) {
    const session = demoMsf.sessions.find((item) => item.id === sessionId);
    if (!session) throw new Error(`unknown lab session: ${sessionId}`);
    session.status = "reset";
    session.resetAt = Date.now();
    session.updatedAt = Date.now();
    return { ...session };
  }
  return invoke<MsfLabSession>("msf_lab_reset", { sessionId });
}

export async function msfLabReplay(sessionId: string): Promise<MsfLabSession> {
  if (!isTauri()) {
    const previous = demoMsf.sessions.find((item) => item.id === sessionId);
    if (!previous) throw new Error(`unknown lab session: ${sessionId}`);
    const now = Date.now();
    previous.status = "replayed";
    const next: MsfLabSession = {
      ...previous,
      id: `msf-lab-demo-${demoMsf.sequence++}`,
      runId: `msf-run-demo-${now}`,
      status: "active",
      transcript: "",
      createdAt: now,
      updatedAt: now,
      resetAt: null,
      code: previous.code.map((step) => ({ ...step, commands: [...step.commands] })),
    };
    demoMsf.sessions.unshift(next);
    return { ...next };
  }
  return invoke<MsfLabSession>("msf_lab_replay", { sessionId });
}
