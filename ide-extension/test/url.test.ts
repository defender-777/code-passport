import { describe, expect, it } from "vitest";

import { CodePassportApiClient } from "../src/core/apiClient";
import {
  BackendUrlError,
  normalizeBackendBaseUrl,
  validateBackendBaseUrl,
} from "../src/core/url";

describe("backend URL validation", () => {
  it("accepts HTTPS remote URLs and normalizes trailing slashes", () => {
    expect(normalizeBackendBaseUrl("https://passport.example.com/")).toBe(
      "https://passport.example.com",
    );
    expect(normalizeBackendBaseUrl("  https://passport.example.com/api///  ")).toBe(
      "https://passport.example.com/api",
    );
    expect(validateBackendBaseUrl("https://passport.example.com")).toBeUndefined();
  });

  it("allows plain HTTP only for localhost and loopback hosts", () => {
    expect(normalizeBackendBaseUrl("http://localhost:8000")).toBe(
      "http://localhost:8000",
    );
    expect(normalizeBackendBaseUrl("http://127.0.0.1:8000/")).toBe(
      "http://127.0.0.1:8000",
    );
    expect(normalizeBackendBaseUrl("http://127.12.0.5:8000")).toBe(
      "http://127.12.0.5:8000",
    );
    expect(normalizeBackendBaseUrl("http://[::1]:8000")).toBe("http://[::1]:8000");
  });

  it("rejects HTTP for non-loopback hosts", () => {
    for (const url of [
      "http://example.com",
      "http://192.168.1.10:8000",
      "http://127example.com",
      "http://10.0.0.5",
    ]) {
      expect(() => normalizeBackendBaseUrl(url)).toThrow(BackendUrlError);
      expect(validateBackendBaseUrl(url)).toContain("https://");
    }
  });

  it("rejects embedded credentials", () => {
    for (const url of [
      "https://user:secret@passport.example.com",
      "https://user@passport.example.com",
      "http://admin:pass@localhost:8000",
      "https://:secret@passport.example.com",
    ]) {
      expect(() => normalizeBackendBaseUrl(url)).toThrow(BackendUrlError);
      expect(validateBackendBaseUrl(url)).toContain("credentials");
    }
  });

  it("rejects non-http protocols and malformed URLs", () => {
    expect(() => normalizeBackendBaseUrl("ftp://example.com")).toThrow(BackendUrlError);
    expect(() => normalizeBackendBaseUrl("not a url")).toThrow(BackendUrlError);
    expect(() => normalizeBackendBaseUrl("")).toThrow(BackendUrlError);
    expect(() => normalizeBackendBaseUrl("https://example.com?token=1")).toThrow(
      BackendUrlError,
    );
    expect(() => normalizeBackendBaseUrl("https://example.com#frag")).toThrow(
      BackendUrlError,
    );
  });

  it("blocks API clients from unsafe base URLs", () => {
    expect(() => new CodePassportApiClient("http://example.com")).toThrow(
      BackendUrlError,
    );
    expect(
      new CodePassportApiClient("https://passport.example.com/").getBaseUrl(),
    ).toBe("https://passport.example.com");
  });
});
