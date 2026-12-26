import { defineConfig } from "@playwright/test";

/** Tests the build in dist. Run `npm run build` first. */
export default defineConfig({
    testDir: "test/browser",
    // the *.test.ts there run in Node.js
    testMatch: "*.spec.ts",
    timeout: 20_000,
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    reporter: "list",
    projects: (["chromium", "firefox", "webkit"] as const).map(browserName => ({ name: browserName, use: { browserName } }))
});
