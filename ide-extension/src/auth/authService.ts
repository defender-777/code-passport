import * as vscode from "vscode";

import { readConfig } from "../config";
import { ApiError, CodePassportApiClient } from "../core/apiClient";
import { ConnectionState } from "../core/types";
import { normalizeBackendBaseUrl, validateBackendBaseUrl } from "../core/url";
import { Logger } from "../logging/output";

interface AuthMeta {
  email: string;
  username: string;
  baseUrl: string;
  expiresAt: number;
}

export interface TestCredentials {
  baseUrl: string;
  email: string;
  password: string;
}

const TOKEN_SECRET_KEY = "codePassport.accessToken";
const AUTH_META_KEY = "codePassport.authMeta.v1";

export class AuthService implements vscode.Disposable {
  private connection: ConnectionState;

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly logger: Logger,
    private readonly onDidChange: () => void,
  ) {
    this.connection = {
      status: "disconnected",
      baseUrl: readConfig().apiBaseUrl,
    };
  }

  private readMeta(): AuthMeta | undefined {
    return this.context.globalState.get<AuthMeta | undefined>(AUTH_META_KEY);
  }

  private async writeMeta(meta: AuthMeta | undefined): Promise<void> {
    await this.context.globalState.update(AUTH_META_KEY, meta);
  }

  async initialize(): Promise<void> {
    const meta = this.readMeta();
    const configBaseUrl = readConfig().apiBaseUrl;
    if (!meta) {
      this.connection = { status: "disconnected", baseUrl: configBaseUrl };
      return;
    }
    const token = await this.context.secrets.get(TOKEN_SECRET_KEY);
    if (!token) {
      this.connection = {
        status: "disconnected",
        email: meta.email,
        baseUrl: meta.baseUrl,
      };
      return;
    }
    if (meta.expiresAt <= Date.now()) {
      await this.context.secrets.delete(TOKEN_SECRET_KEY);
      this.connection = {
        status: "expired",
        email: meta.email,
        username: meta.username,
        baseUrl: meta.baseUrl,
      };
      this.logger.warn("Stored Code Passport session has expired");
      return;
    }
    this.connection = {
      status: "connected",
      email: meta.email,
      username: meta.username,
      baseUrl: meta.baseUrl,
    };
  }

  getConnectionState(): ConnectionState {
    return { ...this.connection };
  }

  getActiveBaseUrl(): string {
    return this.connection.baseUrl || readConfig().apiBaseUrl;
  }

  createApiClient(baseUrlOverride?: string): CodePassportApiClient {
    const baseUrl = (baseUrlOverride ?? this.getActiveBaseUrl()).replace(/\/+$/, "");
    return new CodePassportApiClient(baseUrl);
  }

  async getValidToken(): Promise<string | null> {
    if (this.connection.status !== "connected") {
      return null;
    }
    const meta = this.readMeta();
    if (!meta || meta.expiresAt <= Date.now()) {
      await this.expireSession("Your Code Passport session expired");
      return null;
    }
    const token = await this.context.secrets.get(TOKEN_SECRET_KEY);
    if (!token) {
      await this.expireSession("Your Code Passport session is no longer available");
      return null;
    }
    return token;
  }

  private async expireSession(reason: string): Promise<void> {
    await this.context.secrets.delete(TOKEN_SECRET_KEY);
    const meta = this.readMeta();
    this.connection = {
      status: "expired",
      email: meta?.email,
      username: meta?.username,
      baseUrl: this.getActiveBaseUrl(),
    };
    this.logger.warn(reason);
    this.onDidChange();
  }

  async handleUnauthorized(): Promise<void> {
    if (this.connection.status === "connected") {
      await this.expireSession(
        "Code Passport rejected the stored credentials; reconnect to continue",
      );
    }
  }

  async connect(): Promise<boolean> {
    const config = readConfig();
    const baseUrlInput = await vscode.window.showInputBox({
      title: "Code Passport: Connect (1/3)",
      prompt: "Base URL of your Code Passport backend",
      value: config.apiBaseUrl,
      ignoreFocusOut: true,
      validateInput: (value) => validateBackendBaseUrl(value),
    });
    if (baseUrlInput === undefined) {
      return false;
    }
    let baseUrl: string;
    try {
      baseUrl = normalizeBackendBaseUrl(baseUrlInput);
    } catch (error) {
      void vscode.window.showErrorMessage(
        `Code Passport: ${error instanceof Error ? error.message : "Invalid backend URL"}`,
      );
      return false;
    }

    const emailInput = await vscode.window.showInputBox({
      title: "Code Passport: Connect (2/3)",
      prompt: "Email address for your Code Passport account",
      ignoreFocusOut: true,
      validateInput: (value) =>
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim())
          ? undefined
          : "Enter a valid email address",
    });
    if (emailInput === undefined) {
      return false;
    }
    const email = emailInput.trim().toLowerCase();

    const password = await vscode.window.showInputBox({
      title: "Code Passport: Connect (3/3)",
      prompt: "Password (sent only to your configured backend)",
      password: true,
      ignoreFocusOut: true,
      validateInput: (value) => (value.length > 0 ? undefined : "Enter your password"),
    });
    if (password === undefined) {
      return false;
    }

    const api = this.createApiClient(baseUrl);
    try {
      const login = await api.login(email, password);
      let username = email.split("@")[0];
      try {
        const me = await api.getCurrentUser(login.access_token);
        username = me.username;
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) {
          throw error;
        }
        this.logger.warn("Could not load profile after login; continuing", error);
      }
      const meta: AuthMeta = {
        email,
        username,
        baseUrl,
        expiresAt: Date.now() + login.expires_in * 1000,
      };
      await this.context.secrets.store(TOKEN_SECRET_KEY, login.access_token);
      await this.writeMeta(meta);
      this.connection = {
        status: "connected",
        email,
        username,
        baseUrl,
      };
      this.logger.info(`Connected to Code Passport at ${baseUrl} as ${username}`);
      this.onDidChange();
      return true;
    } catch (error) {
      this.logger.error("Connect failed", error);
      if (error instanceof ApiError) {
        if (error.status === 401) {
          void vscode.window.showErrorMessage(
            "Code Passport: Invalid email or password.",
          );
        } else if (error.status === 0) {
          void vscode.window.showErrorMessage(
            `Code Passport: ${error.message}. Check the backend URL and that the backend is running.`,
          );
        } else {
          void vscode.window.showErrorMessage(
            `Code Passport: Sign in failed — ${error.message}`,
          );
        }
      } else {
        void vscode.window.showErrorMessage(
          "Code Passport: Sign in failed. See the Code Passport output for details.",
        );
      }
      return false;
    }
  }

  /**
   * Test-only authentication seam for automated Extension Host tests.
   *
   * Requires the explicit ``codePassport.e2eTestMode`` flag, accepts only
   * disposable runtime-provided credentials (never hardcoded), and stores the
   * resulting token through SecretStorage exactly like the production flow.
   * Tokens are never logged. Production mode is unchanged.
   */
  async connectWithTestCredentials(credentials: TestCredentials): Promise<boolean> {
    if (!readConfig().e2eTestMode) {
      throw new Error(
        "Test authentication requires the codePassport.e2eTestMode flag",
      );
    }
    const baseUrl = normalizeBackendBaseUrl(credentials.baseUrl);
    const api = this.createApiClient(baseUrl);
    const login = await api.login(credentials.email, credentials.password);
    let username = credentials.email.split("@")[0];
    try {
      const me = await api.getCurrentUser(login.access_token);
      username = me.username;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        throw error;
      }
    }
    const meta: AuthMeta = {
      email: credentials.email,
      username,
      baseUrl,
      expiresAt: Date.now() + login.expires_in * 1000,
    };
    await this.context.secrets.store(TOKEN_SECRET_KEY, login.access_token);
    await this.writeMeta(meta);
    this.connection = {
      status: "connected",
      email: credentials.email,
      username,
      baseUrl,
    };
    this.onDidChange();
    return true;
  }

  async disconnect(): Promise<void> {
    if (this.connection.status === "connected") {
      const meta = this.readMeta();
      const token = await this.context.secrets.get(TOKEN_SECRET_KEY);
      if (token) {
        this.logger.info(`Disconnected Code Passport account ${meta?.username ?? ""}`);
      }
    }
    await this.context.secrets.delete(TOKEN_SECRET_KEY);
    const meta = this.readMeta();
    await this.writeMeta(undefined);
    this.connection = {
      status: "disconnected",
      baseUrl: readConfig().apiBaseUrl,
      email: meta?.email,
    };
    this.onDidChange();
  }

  dispose(): void {
    // Nothing to dispose; secret storage is managed by VS Code.
  }
}
