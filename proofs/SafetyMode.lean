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

def canRun (variant current : SafetyMode) : Bool :=
  decide (rank variant ≤ rank current)

def visibleModes (current : SafetyMode) : List SafetyMode :=
  [safe, intrusive, destructive].filter (fun mode => canRun mode current)

theorem canRun_monotone {current next : SafetyMode} (h : rank current ≤ rank next) :
    ∀ variant : SafetyMode, canRun variant current = true → canRun variant next = true := by
  intro variant runnable
  unfold canRun at runnable ⊢
  exact decide_eq_true (Nat.le_trans (of_decide_eq_true runnable) h)

theorem safe_only_runs_safe (variant : SafetyMode) :
    canRun variant .safe = true → variant = .safe := by
  cases variant <;> simp [canRun, rank]

end SafetyMode
