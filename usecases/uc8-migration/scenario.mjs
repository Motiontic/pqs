// uc8 scenario runner. Placeholder: scenario.json says "pending", so the harness does not call it.
// L10-scanner-cbom replaces this with real checks and flips status to "active".
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
export async function run() {
  return { checks: [{ name: 'uc8 implemented', ok: false, detail: 'placeholder runner' }] };
}
