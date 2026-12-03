// uc5 scenario runner. Placeholder: scenario.json says "pending", so the harness does not call it.
// L07-sign-release-webhooks replaces this with real checks and flips status to "active".
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
export async function run() {
  return { checks: [{ name: 'uc5 implemented', ok: false, detail: 'placeholder runner' }] };
}
