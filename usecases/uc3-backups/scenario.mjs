// uc3 scenario runner. Placeholder: scenario.json says "pending", so the harness does not call it.
// L06-seal-data replaces this with real checks and flips status to "active".
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
export async function run() {
  return { checks: [{ name: 'uc3 implemented', ok: false, detail: 'placeholder runner' }] };
}
