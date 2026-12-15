inductive SafetyMode where
  | safe
  | intrusive
  | destructive
  deriving DecidableEq, Repr

inductive Phase where
  | host
  | preparing
  | isolated
  | monitor
  | running
  | stopping
  | restoring
  | recovering
  deriving DecidableEq, Repr

inductive Event where
  | start
  | prepared
  | isolated
  | monitor
  | run
  | stop
  | stopped
  | recover
  | restored
  | fail
  deriving DecidableEq, Repr

def nextPhase (current : Phase) (event : Event) : Phase :=
  match current, event with
  | .host, .start => .preparing
  | .preparing, .prepared => .preparing
  | .preparing, .isolated => .isolated
  | .isolated, .monitor => .monitor
  | .monitor, .monitor => .monitor
  | .isolated, .run => .running
  | .monitor, .run => .running
  | .running, .monitor => .monitor
  | .isolated, .stop => .stopping
  | .monitor, .stop => .stopping
  | .running, .stop => .stopping
  | .stopping, .stopped => .restoring
  | .restoring, .restored => .host
  | _, .recover => .recovering
  | .recovering, .stopped => .restoring
  | .preparing, .fail => .recovering
  | .isolated, .fail => .recovering
  | .monitor, .fail => .recovering
  | .running, .fail => .recovering
  | .stopping, .fail => .recovering
  | .restoring, .fail => .recovering
  | .recovering, .fail => .recovering
  | status, _ => status

def capabilityManaged (hasAdapter : Bool) : Bool := hasAdapter

def capabilityMonitor (hasAdapter monitorProven : Bool) : Bool :=
  hasAdapter && monitorProven

def capabilityInjection (hasAdapter monitorProven injectionProven : Bool) : Bool :=
  hasAdapter && monitorProven && injectionProven

def capabilityAp (hasAdapter apProven : Bool) : Bool :=
  hasAdapter && apProven

inductive Action where
  | scan
  | capture
  | deauth
  | wps
  | macChange
  deriving DecidableEq, Repr

def actionAllowed (action : Action) (hasAdapter monitorProven injectionProven _apProven : Bool)
    (mode : SafetyMode) : Bool :=
  match action with
  | .scan => capabilityManaged hasAdapter
  | .capture => capabilityMonitor hasAdapter monitorProven
  | .deauth | .wps =>
      capabilityMonitor hasAdapter monitorProven &&
      capabilityInjection hasAdapter monitorProven injectionProven &&
      decide (mode = .destructive)
  | .macChange => capabilityManaged hasAdapter

def sharedMacChangeAllowed (shared hasAdapter monitorProven injectionProven : Bool) : Bool :=
  !shared || (capabilityMonitor hasAdapter monitorProven &&
    capabilityInjection hasAdapter monitorProven injectionProven)

theorem recover_always_recovers (s : Phase) : nextPhase s .recover = .recovering := by
  cases s <;> rfl

theorem recovering_never_resumes (event : Event) :
    nextPhase .recovering event = .recovering ∨
    nextPhase .recovering event = .restoring := by
  cases event <;> simp [nextPhase]

theorem stopping_stops_to_restoring : nextPhase .stopping .stopped = .restoring := rfl

theorem restoring_returns_host : nextPhase .restoring .restored = .host := rfl

theorem deauth_needs_destructive (hasAdapter monitorProven injectionProven _apProven : Bool)
    (mode : SafetyMode)
    (h : actionAllowed .deauth hasAdapter monitorProven injectionProven _apProven mode = true) :
    mode = .destructive ∧ hasAdapter = true ∧ monitorProven = true ∧ injectionProven = true := by
  simp [actionAllowed, capabilityMonitor, capabilityInjection] at h
  exact ⟨h.2, h.1.1.1, h.1.1.2, h.1.2⟩

theorem wps_needs_destructive (hasAdapter monitorProven injectionProven _apProven : Bool)
    (mode : SafetyMode)
    (h : actionAllowed .wps hasAdapter monitorProven injectionProven _apProven mode = true) :
    mode = .destructive ∧ hasAdapter = true ∧ monitorProven = true ∧ injectionProven = true := by
  simp [actionAllowed, capabilityMonitor, capabilityInjection] at h
  exact ⟨h.2, h.1.1.1, h.1.1.2, h.1.2⟩

theorem capture_needs_monitor (hasAdapter monitorProven _injectionProven _apProven : Bool)
    (mode : SafetyMode)
    (h : actionAllowed .capture hasAdapter monitorProven _injectionProven _apProven mode = true) :
    hasAdapter = true ∧ monitorProven = true := by
  simp [actionAllowed, capabilityMonitor] at h
  exact ⟨h.1, h.2⟩

theorem shared_mac_needs_proof (hasAdapter monitorProven injectionProven : Bool)
    (h : sharedMacChangeAllowed true hasAdapter monitorProven injectionProven = true) :
    hasAdapter = true ∧ monitorProven = true ∧ injectionProven = true := by
  simp [sharedMacChangeAllowed, capabilityMonitor, capabilityInjection] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

def boolText (b : Bool) : String :=
  if b then "true" else "false"

def phaseText : Phase → String
  | .host => "host"
  | .preparing => "preparing"
  | .isolated => "isolated"
  | .monitor => "monitor"
  | .running => "running"
  | .stopping => "stopping"
  | .restoring => "restoring"
  | .recovering => "recovering"

def eventText : Event → String
  | .start => "start"
  | .prepared => "prepared"
  | .isolated => "isolated"
  | .monitor => "monitor"
  | .run => "run"
  | .stop => "stop"
  | .stopped => "stopped"
  | .recover => "recover"
  | .restored => "restored"
  | .fail => "fail"

def modeText : SafetyMode → String
  | .safe => "safe"
  | .intrusive => "intrusive"
  | .destructive => "destructive"

def actionText : Action → String
  | .scan => "scan"
  | .capture => "capture"
  | .deauth => "deauth"
  | .wps => "wps"
  | .macChange => "mac-change"

def allPhases : List Phase :=
  [.host, .preparing, .isolated, .monitor, .running, .stopping, .restoring, .recovering]

def allEvents : List Event :=
  [.start, .prepared, .isolated, .monitor, .run, .stop, .stopped, .recover, .restored, .fail]

def allBools : List Bool := [false, true]

def allModes : List SafetyMode := [.safe, .intrusive, .destructive]

def allActions : List Action := [.scan, .capture, .deauth, .wps, .macChange]

def phaseLines : List String :=
  allPhases.flatMap fun phase =>
    allEvents.map fun event =>
      s!"phase={phaseText phase},{eventText event}={phaseText (nextPhase phase event)}"

def capLines : List String :=
  allBools.flatMap fun hasAdapter =>
    allBools.flatMap fun monitorProven =>
      allBools.flatMap fun injectionProven =>
        allBools.flatMap fun apProven =>
          allActions.flatMap fun action =>
            allModes.map fun mode =>
              s!"cap={boolText hasAdapter},{boolText monitorProven},{boolText injectionProven},{boolText apProven},{actionText action},{modeText mode}={boolText (actionAllowed action hasAdapter monitorProven injectionProven apProven mode)}"

def sharedLines : List String :=
  allBools.flatMap fun shared =>
    allBools.flatMap fun hasAdapter =>
      allBools.flatMap fun monitorProven =>
        allBools.map fun injectionProven =>
          s!"sharedMac={boolText shared},{boolText hasAdapter},{boolText monitorProven},{boolText injectionProven}={boolText (sharedMacChangeAllowed shared hasAdapter monitorProven injectionProven)}"

def main : IO Unit := do
  for line in phaseLines ++ capLines ++ sharedLines do
    IO.println line
