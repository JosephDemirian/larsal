// Larsal's web vault page (E20-S4; WEB-01.6). One ES module with no import: it loads the vault code and writes how
// that went into the page, as text only (WEB-01.20). E20-S8a makes the pages of WEB-01.23 from here.

// WEB-01.6's outcomes, each one message of the cards.
const SIGNIN_TITLE = "Sign in to your Larsal account"; // MSG-WEB-SIGNIN-TITLE
const WASM_OFF = // MSG-WEB-WASM-OFF
  "This browser has WebAssembly turned off, so the web vault cannot run here. Lockdown Mode and some security settings turn it off. Use Larsal on your Mac, or allow WebAssembly for this site.";
const CODE_LOAD_FAILED = // MSG-WEB-CODE-LOAD-FAILED
  "Larsal could not load its code from the server. Reload the page. If this keeps happening, the server's files may have changed: use Larsal on your Mac.";

// Fetches vault.wasm and compiles it. The browser refuses bytes that do not match the integrity value, which
// scripts/repro-build.sh --web writes here over sha384-vault.wasm (WEB-02.7), so changed code never runs.
async function load() {
  if (typeof WebAssembly === "undefined") return WASM_OFF;
  let reply;
  try {
    reply = await fetch("vault.wasm", { integrity: "sha384-vault.wasm" });
  } catch {
    return CODE_LOAD_FAILED;
  }
  if (reply.status !== 200) return CODE_LOAD_FAILED;
  try {
    await WebAssembly.compileStreaming(reply);
  } catch {
    return WASM_OFF;
  }
  return SIGNIN_TITLE;
}

const state = document.getElementById("state");
state.textContent = ""; // MSG-WEB-LOADING and MSG-WEB-LOAD-STUCK go once this runs
document.getElementById("stuck").remove();
state.textContent = await load();
