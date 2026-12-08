import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config.js";

const base = { DATABASE_URL: "postgres://u:p@localhost:5432/db" };

describe("loadConfig", () => {
  it("applies safe defaults", () => {
    expect(loadConfig(base)).toMatchObject({
      PORT: 3000,
      PROBE_TIMEOUT_MS: 3_000,
      SCAN_CONCURRENCY: 20,
      ALLOW_PRIVATE_TARGETS: false,
      SKIP_DOMAIN_VERIFICATION: false,
    });
  });
  it("treats empty strings as unset and fails fast on bad values", () => {
    expect(loadConfig({ ...base, ANTHROPIC_API_KEY: "" }).ANTHROPIC_API_KEY).toBeUndefined();
    expect(() => loadConfig({})).toThrow(/DATABASE_URL/);
    expect(() => loadConfig({ ...base, SCAN_CONCURRENCY: "0" })).toThrow(/SCAN_CONCURRENCY/);
  });
  it("refuses the dev-only scanning switches in production", () => {
    expect(() => loadConfig({ ...base, APP_ENV: "production", ALLOW_PRIVATE_TARGETS: "true" })).toThrow(/refused in production/);
    expect(() => loadConfig({ ...base, APP_ENV: "production", SKIP_DOMAIN_VERIFICATION: "true" })).toThrow(/refused in production/);
    expect(loadConfig({ ...base, APP_ENV: "staging", ALLOW_PRIVATE_TARGETS: "true" }).ALLOW_PRIVATE_TARGETS).toBe(true);
  });
});
