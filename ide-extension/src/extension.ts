import * as vscode from "vscode";

import { PassportController } from "./controller";
import { Logger } from "./logging/output";
import { StatusBarController } from "./status/statusBar";
import { ActivityPanel } from "./views/activityPanel";
import { SidebarViewProvider } from "./views/sidebarViewProvider";

function registerCommand(
  context: vscode.ExtensionContext,
  logger: Logger,
  command: string,
  action: (...args: unknown[]) => Promise<unknown> | unknown,
): void {
  const disposable = vscode.commands.registerCommand(command, async (...args: unknown[]) => {
    try {
      await action(...args);
    } catch (error) {
      logger.error(`Command ${command} failed`, error);
      void vscode.window.showErrorMessage(
        `Code Passport: ${error instanceof Error ? error.message : "Unexpected error"}`,
      );
    }
  });
  context.subscriptions.push(disposable);
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const logger = new Logger();
  logger.info("Activating Code Passport extension");

  const controller = new PassportController(context, logger);
  const sidebar = new SidebarViewProvider(() => controller.getState());
  const statusBar = new StatusBarController();
  const activityPanel = new ActivityPanel({
    getState: () => controller.getState(),
    fetchLatestActivity: () => controller.fetchLatestActivity(),
  });

  const refreshViews = (state: ReturnType<PassportController["getState"]>) => {
    sidebar.update(state);
    statusBar.update(state);
    activityPanel.update(state);
  };

  context.subscriptions.push(
    logger,
    controller,
    statusBar,
    activityPanel,
    vscode.window.registerWebviewViewProvider(SidebarViewProvider.viewType, sidebar, {
      webviewOptions: { retainContextWhenHidden: true },
    }),
    controller.onDidChange(refreshViews),
  );

  registerCommand(context, logger, "codePassport.connect", () =>
    controller.connect(),
  );
  registerCommand(context, logger, "codePassport.connectWithTestCredentials", (...args: unknown[]) =>
    controller.connectWithTestCredentials(args[0]),
  );
  registerCommand(context, logger, "codePassport.disconnect", () =>
    controller.disconnect(),
  );
  registerCommand(context, logger, "codePassport.startSession", () =>
    controller.startSession(),
  );
  registerCommand(context, logger, "codePassport.stopSession", () =>
    controller.stopSession(),
  );
  registerCommand(context, logger, "codePassport.syncEvidence", () =>
    controller.syncEvidence(true),
  );
  registerCommand(context, logger, "codePassport.viewActivity", () =>
    activityPanel.show(),
  );
  registerCommand(context, logger, "codePassport.recordTestRun", () =>
    controller.recordTestRun(),
  );
  registerCommand(context, logger, "codePassport.recordBuildRun", () =>
    controller.recordBuildRun(),
  );
  registerCommand(context, logger, "codePassport.pauseSession", () =>
    controller.pauseSession(),
  );
  registerCommand(context, logger, "codePassport.resumeSession", () =>
    controller.resumeSession(),
  );
  registerCommand(context, logger, "codePassport.recordAgentActivity", () =>
    controller.recordAgentActivity(),
  );
  registerCommand(context, logger, "codePassport.confirmAuthorship", () =>
    controller.confirmAuthorship(),
  );
  registerCommand(context, logger, "codePassport.manageAgentIntegrations", () =>
    controller.manageAgentIntegrations(),
  );
  registerCommand(context, logger, "codePassport.configureAgentIntegration", () =>
    controller.configureAgentIntegration(),
  );
  registerCommand(context, logger, "codePassport.createDevelopmentPassport", () =>
    controller.createDevelopmentPassport(),
  );
  registerCommand(context, logger, "codePassport.recordAgentActivityWithTestInput", (...args: unknown[]) =>
    controller.recordAgentActivityWithTestInput(args[0]),
  );
  registerCommand(context, logger, "codePassport.createDevelopmentPassportWithTestInput", (...args: unknown[]) =>
    controller.createDevelopmentPassportWithTestInput(args[0]),
  );
  registerCommand(context, logger, "codePassport.refreshTimeline", () =>
    controller.refreshTimeline(),
  );
  registerCommand(context, logger, "codePassport.refresh", () =>
    controller.refresh(),
  );
  registerCommand(context, logger, "codePassport.openSidebar", async () => {
    await vscode.commands.executeCommand("workbench.view.extension.codePassport");
  });

  await controller.initialize();
  refreshViews(controller.getState());
  logger.info("Code Passport extension activated");
}

export function deactivate(): void {
  // Resources are disposed through context.subscriptions.
}
