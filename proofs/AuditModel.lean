inductive IpClass where
  | private_10
  | private_172
  | private_192
  | cgnat
  | link_local
  | multicast
  | loopback
  | «public»
  | other
  deriving DecidableEq, Repr

def classifyOctets (a b c d : Nat) : IpClass :=
  if a > 255 ∨ b > 255 ∨ c > 255 ∨ d > 255 then
    .other
  else if a = 10 then
    .private_10
  else if a = 172 ∧ 16 ≤ b ∧ b ≤ 31 then
    .private_172
  else if a = 192 ∧ b = 168 then
    .private_192
  else if a = 100 ∧ 64 ≤ b ∧ b ≤ 127 then
    .cgnat
  else if a = 169 ∧ b = 254 then
    .link_local
  else if 224 ≤ a ∧ a ≤ 239 then
    .multicast
  else if a = 127 then
    .loopback
  else
    .«public»

def classifyNetwork (network : Nat) : IpClass :=
  classifyOctets
    ((network / 16777216) % 256)
    ((network / 65536) % 256)
    ((network / 256) % 256)
    (network % 256)

def IpClass.isPrivate : IpClass → Bool
  | .private_10 => true
  | .private_172 => true
  | .private_192 => true
  | _ => false

def withinSubnet (address network prefixLen : Nat) : Bool :=
  if prefixLen > 32 then
    false
  else
    let mask := ((1 <<< prefixLen) - 1) <<< (32 - prefixLen)
    decide ((address &&& mask) = (network &&& mask))

def broadcastAddress (network prefixLen : Nat) : Nat :=
  if prefixLen ≥ 32 then
    network
  else
    network ||| ((1 <<< (32 - prefixLen)) - 1)

def usableHost (network address prefixLen : Nat) : Bool :=
  if prefixLen > 32 then
    false
  else if prefixLen ≤ 30 then
    address != network && address != broadcastAddress network prefixLen
  else
    true

def gatewayInside (network gateway prefixLen : Nat) : Bool :=
  withinSubnet gateway network prefixLen && usableHost network gateway prefixLen

def scopeValid (network prefixLen : Nat) (gateway : Option Nat) : Bool :=
  decide (24 ≤ prefixLen ∧ prefixLen ≤ 32) &&
  (classifyNetwork network).isPrivate &&
  (match gateway with
    | none => true
    | some g => gatewayInside network g prefixLen)

theorem prefix_wider_than_24_rejected (network prefixLen : Nat) (gateway : Option Nat)
    (h : prefixLen < 24) : scopeValid network prefixLen gateway = false := by
  have hrange : ¬ (24 ≤ prefixLen ∧ prefixLen ≤ 32) := by omega
  simp [scopeValid, hrange]

theorem public_cgnat_link_local_rejected (network prefixLen : Nat) (gateway : Option Nat)
    (h : classifyNetwork network = .«public» ∨ classifyNetwork network = .cgnat ∨
      classifyNetwork network = .link_local ∨ classifyNetwork network = .multicast ∨
      classifyNetwork network = .loopback ∨ classifyNetwork network = .other) :
    scopeValid network prefixLen gateway = false := by
  rcases h with h | h | h | h | h | h <;> simp [scopeValid, IpClass.isPrivate, h]

theorem gateway_must_be_usable (network gateway prefixLen : Nat)
    (h : scopeValid network prefixLen (some gateway) = true) :
    usableHost network gateway prefixLen = true := by
  simp [scopeValid, gatewayInside] at h
  exact h.2.2

theorem within_subnet_reflexive (address prefixLen : Nat) (h : prefixLen ≤ 32) :
    withinSubnet address address prefixLen = true := by
  simp [withinSubnet, Nat.not_lt.mpr h]

theorem scope_valid_gateway_inside (network gateway prefixLen : Nat)
    (h : scopeValid network prefixLen (some gateway) = true) :
    gatewayInside network gateway prefixLen = true := by
  simp [scopeValid] at h
  exact h.2

inductive SafetyMode where
  | safe
  | intrusive
  | destructive
  deriving DecidableEq, Repr

namespace SafetyMode

def rank : SafetyMode → Nat
  | safe => 0
  | intrusive => 1
  | destructive => 2

end SafetyMode

inductive AuditLevel where
  | safe
  | intrusive
  | destructive
  deriving DecidableEq, Repr

namespace AuditLevel

def rank : AuditLevel → Nat
  | safe => 0
  | intrusive => 1
  | destructive => 2

end AuditLevel

inductive AuditStatus where
  | review
  | running
  | completed
  | abortedLinkLost
  | abortedScope
  | failed
  deriving DecidableEq, Repr

def terminal : AuditStatus → Bool
  | .review => false
  | .running => false
  | .completed => true
  | .abortedLinkLost => true
  | .abortedScope => true
  | .failed => true

inductive Event where
  | startScan
  | deviceDone
  | scopeChanged
  | linkLost
  | complete
  | fail
  | retest
  deriving DecidableEq, Repr

def nextStatus (s : AuditStatus) (e : Event) : AuditStatus :=
  match s with
  | .review =>
      match e with
      | .startScan => .running
      | .scopeChanged => .abortedScope
      | .linkLost => .abortedLinkLost
      | _ => .review
  | .running =>
      match e with
      | .complete => .completed
      | .scopeChanged => .abortedScope
      | .linkLost => .abortedLinkLost
      | .fail => .failed
      | _ => .running
  | .completed => .completed
  | .abortedLinkLost => .abortedLinkLost
  | .abortedScope => .abortedScope
  | .failed => .failed

def variantAllowed (variant : SafetyMode) (auditLevel : AuditLevel)
    (globalMode : SafetyMode) (deviceIntrusive : Bool) (deviceSpare : Bool) : Bool :=
  match variant with
  | .safe => true
  | .intrusive =>
      (match auditLevel with
        | .safe => false
        | .intrusive => true
        | .destructive => true) &&
      decide (SafetyMode.rank globalMode ≥ 1) &&
      deviceIntrusive
  | .destructive =>
      decide (auditLevel = .destructive) &&
      decide (globalMode = .destructive) &&
      deviceSpare

theorem safe_audit_runs_only_safe (variant : SafetyMode) (mode : SafetyMode)
    (intrusive spare : Bool)
    (h : variantAllowed variant .safe mode intrusive spare = true) : variant = .safe := by
  cases variant <;> simp [variantAllowed] at h ⊢

theorem intrusive_needs_device_opt_in (auditLevel : AuditLevel) (globalMode : SafetyMode)
    (spare : Bool) :
    variantAllowed .intrusive auditLevel globalMode false spare = false := by
  cases auditLevel <;> simp [variantAllowed]

theorem intrusive_needs_level_and_mode (auditLevel : AuditLevel) (globalMode : SafetyMode)
    (spare : Bool)
    (h : variantAllowed .intrusive auditLevel globalMode true spare = true) :
    auditLevel ≠ .safe ∧ globalMode ≠ .safe := by
  cases auditLevel <;> cases globalMode <;> simp [variantAllowed, SafetyMode.rank] at h ⊢

theorem destructive_needs_spare_and_destructive_mode (auditLevel : AuditLevel)
    (globalMode : SafetyMode) (deviceIntrusive spare : Bool)
    (h : variantAllowed .destructive auditLevel globalMode deviceIntrusive spare = true) :
    auditLevel = .destructive ∧ globalMode = .destructive ∧ spare = true := by
  simp [variantAllowed] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

theorem terminal_never_resumes (s : AuditStatus) (e : Event) (h : terminal s = true) :
    nextStatus s e = s := by
  cases s <;> simp [terminal, nextStatus] at h ⊢

theorem link_loss_aborts : nextStatus .running .linkLost = .abortedLinkLost := rfl

theorem scope_change_aborts : nextStatus .running .scopeChanged = .abortedScope := rfl

theorem complete_only_from_running (s : AuditStatus)
    (h : nextStatus s .complete = .completed) : s = .running ∨ s = .completed := by
  cases s <;> simp [nextStatus] at h ⊢

theorem complete_only_from_running_open (s : AuditStatus)
    (h : nextStatus s .complete = .completed) (hopen : terminal s = false) :
    s = .running := by
  cases s <;> simp [nextStatus, terminal] at h hopen ⊢

theorem link_lost_keeps_terminal (s : AuditStatus) (h : terminal s = true) :
    nextStatus s .linkLost = s :=
  terminal_never_resumes s .linkLost h

def boolText (b : Bool) : String :=
  if b then "true" else "false"

def levelText : AuditLevel → String
  | .safe => "safe"
  | .intrusive => "intrusive"
  | .destructive => "destructive"

def modeText : SafetyMode → String
  | .safe => "safe"
  | .intrusive => "intrusive"
  | .destructive => "destructive"

def statusText : AuditStatus → String
  | .review => "review"
  | .running => "running"
  | .completed => "completed"
  | .abortedLinkLost => "aborted-link-lost"
  | .abortedScope => "aborted-scope"
  | .failed => "failed"

def eventText : Event → String
  | .startScan => "start-scan"
  | .deviceDone => "device-done"
  | .scopeChanged => "scope-changed"
  | .linkLost => "link-lost"
  | .complete => "complete"
  | .fail => "fail"
  | .retest => "retest"

def gatewayText : Option Nat → String
  | none => "none"
  | some g => toString g

def modelNetworks : List Nat :=
  [ 0, 167772160, 167772161, 167772416, 2886729728, 2887778048
  , 2887778304, 3232235520, 3232235776, 3232301056, 1681915904
  , 1686044672, 1686110208, 2851995648, 3758096384, 2130706432
  , 134744064, 3405803776 ]

def modelPrefixes : List Nat := [16, 23, 24, 25, 30, 31, 32]

def gatewayChoices (network : Nat) : List (Option Nat) :=
  [none, some (network + 1), some (network + 255)]

def scopeLines : List String :=
  modelNetworks.flatMap fun network =>
    modelPrefixes.flatMap fun prefixLen =>
      (gatewayChoices network).map fun gateway =>
        s!"scope={network},{prefixLen},{gatewayText gateway}={boolText (scopeValid network prefixLen gateway)}"

def gateLines : List String :=
  modelNetworks.flatMap fun network =>
    modelPrefixes.flatMap fun prefixLen =>
      ([network + 1, network + 255]).map fun gateway =>
        s!"gate={network},{prefixLen},{gateway}={boolText (gatewayInside network gateway prefixLen)}"

def allStatuses : List AuditStatus :=
  [.review, .running, .completed, .abortedLinkLost, .abortedScope, .failed]

def allEvents : List Event :=
  [.startScan, .deviceDone, .scopeChanged, .linkLost, .complete, .fail, .retest]

def statusLines : List String :=
  allStatuses.flatMap fun status =>
    allEvents.map fun event =>
      s!"status={statusText status},{eventText event}={statusText (nextStatus status event)}"

def allVariants : List SafetyMode := [.safe, .intrusive, .destructive]
def allLevels : List AuditLevel := [.safe, .intrusive, .destructive]
def allModes : List SafetyMode := [.safe, .intrusive, .destructive]
def allBools : List Bool := [false, true]

def variantLines : List String :=
  allVariants.flatMap fun variant =>
    allLevels.flatMap fun level =>
      allModes.flatMap fun mode =>
        allBools.flatMap fun intrusive =>
          allBools.map fun spare =>
            s!"variant={modeText variant},{levelText level},{modeText mode},{boolText intrusive},{boolText spare}={boolText (variantAllowed variant level mode intrusive spare)}"

def main : IO Unit := do
  for line in scopeLines ++ gateLines ++ statusLines ++ variantLines do
    IO.println line
