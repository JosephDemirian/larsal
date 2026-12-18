// Which browser this package was built for (INT-11.2; story E7-S7e): build.py
// writes one manifest per browser, and the background and the popup read their
// own with runtime.getManifest(), so every file still ships as written. Pure:
// tested under macOS's jsc (INT-11.43, extension/test/pure_test.js).

/**
 * The browser of `manifest`: {name, minimum, safari}. The Safari build is the
 * one whose manifest has `browser_specific_settings.safari` (INT-11.2); it
 * takes the Safari route (INT-11.9). Any other is the Chrome build.
 * The Firefox build is the one with `browser_specific_settings.gecko` (E7-S7j).
 */
export function target(manifest) {
  const safari = manifest?.browser_specific_settings?.safari;
  if (safari) return { name: 'Safari', minimum: String(safari.strict_min_version), safari: true };
  const gecko = manifest?.browser_specific_settings?.gecko;
  if (gecko) return { name: 'Firefox', minimum: String(gecko.strict_min_version), safari: false };
  return { name: 'Chrome', minimum: String(manifest?.minimum_chrome_version), safari: false };
}
