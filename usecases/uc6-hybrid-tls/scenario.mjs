// uc6 scenario runner. Placeholder: scenario.json says "pending", so the harness does not call it.
// L08-tls-hybrid replaces this with real checks and flips status to "active".
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
export async function run() {
  return { checks: [{ name: 'uc6 implemented', ok: false, detail: 'placeholder runner' }] };
}
