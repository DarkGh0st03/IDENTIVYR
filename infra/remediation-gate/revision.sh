# Sourced by gate.sh and verification.sh: the first line of a run says what it was run on.
revision() {
  local root
  for root in "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" "${GATE_SOURCE:-}"; do
    [[ -n "$root" ]] || continue
    echo "on   $(git -C "$root" rev-parse HEAD) $([[ -z "$(git -C "$root" status --porcelain)" ]] && echo unchanged || echo "with uncommitted changes") ($root)"
  done
}
