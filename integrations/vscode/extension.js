const vscode = require("vscode");
const { execFile } = require("child_process");

function runBinScope(args, outputChannel) {
  outputChannel.show(true);
  outputChannel.appendLine(`> binscope ${args.join(" ")}`);
  execFile("binscope", args, { maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
    if (stdout) outputChannel.appendLine(stdout);
    if (stderr) outputChannel.appendLine(stderr);
    if (err && err.code !== 2) {
      vscode.window.showErrorMessage(`BinScope error: ${err.message}`);
    } else if (err && err.code === 2) {
      vscode.window.showWarningMessage("BinScope security gate flagged findings. See BinScope output.");
    }
  });
}

function activate(context) {
  const channel = vscode.window.createOutputChannel("BinScope");

  context.subscriptions.push(
    vscode.commands.registerCommand("binscope.scanFile", (uri) => {
      const target = uri ? uri.fsPath : vscode.window.activeTextEditor?.document.uri.fsPath;
      if (!target) {
        vscode.window.showInformationMessage("Select a binary or archive file first.");
        return;
      }
      runBinScope(["scan", target], channel);
    }),
    vscode.commands.registerCommand("binscope.verifyFile", (uri) => {
      const target = uri ? uri.fsPath : vscode.window.activeTextEditor?.document.uri.fsPath;
      if (!target) {
        vscode.window.showInformationMessage("Select a binary or archive file first.");
        return;
      }
      runBinScope(["verify", target], channel);
    }),
    vscode.commands.registerCommand("binscope.compareReleases", async () => {
      const files = await vscode.window.showOpenDialog({
        canSelectMany: true,
        openLabel: "Select Baseline & Target Release (2 files)",
      });
      if (!files || files.length !== 2) {
        vscode.window.showInformationMessage("Select exactly 2 release files (baseline first, target second).");
        return;
      }
      runBinScope(["diff", files[0].fsPath, files[1].fsPath], channel);
    }),
    vscode.commands.registerCommand("binscope.openDashboard", () => {
      const term = vscode.window.createTerminal("BinScope Dashboard");
      term.show();
      term.sendText("binscope dashboard --open-browser");
    }),
    vscode.commands.registerCommand("binscope.launchDesktop", () => {
      const term = vscode.window.createTerminal("BinScope Desktop");
      term.show();
      term.sendText("binscope desktop");
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
