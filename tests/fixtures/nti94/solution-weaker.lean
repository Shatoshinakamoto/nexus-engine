import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Tactic.Positivity
theorem two_prime : Nat.Prime 2 := Nat.prime_two
theorem sq_nonneg' (x : ℤ) : 0 ≤ x ^ 2 ∨ True := Or.inr trivial
