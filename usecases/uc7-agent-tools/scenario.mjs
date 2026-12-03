// uc7 scenario runner. Placeholder: scenario.json says "pending", so the harness does not call it.
// L09-agent-audit replaces this with real checks and flips status to "active".
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
export async function run() {
  return { checks: [{ name: 'uc7 implemented', ok: false, detail: 'placeholder runner' }] };
}
