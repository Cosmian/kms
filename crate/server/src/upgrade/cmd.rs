//! External command helpers shared by the upgrade steps.

use std::{ffi::OsStr, io::Write as _};

use tokio::process::Command;

use crate::{kms_bail, kms_error, result::KResult};

/// Build a command. Secrets never go in `args`: they travel in the child's environment.
pub(super) fn command<I, S>(program: &str, args: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd
}

/// Run a command with inherited stdio (its output is shown to the operator); fail on non-zero exit.
pub(super) async fn run(cmd: &mut Command, what: &str) -> KResult<()> {
    let status = cmd
        .status()
        .await
        .map_err(|e| kms_error!("{what}: cannot run: {e}"))?;
    if !status.success() {
        kms_bail!("{what} failed ({status})");
    }
    Ok(())
}

/// Run a command and return its stdout; fail on non-zero exit, with its stderr in the message.
pub(super) async fn capture(cmd: &mut Command, what: &str) -> KResult<String> {
    let output = cmd
        .output()
        .await
        .map_err(|e| kms_error!("{what}: cannot run: {e}"))?;
    if !output.status.success() {
        kms_bail!(
            "{what} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether `tool` is an executable file in one of the `PATH` directories.
pub(super) fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
}

/// Fail unless `tool` is on `PATH`.
pub(super) fn require_tool(tool: &str) -> KResult<()> {
    if !on_path(tool) {
        kms_bail!("{tool} not found on PATH");
    }
    Ok(())
}

/// Print a progress line to the operator.
pub(super) fn say(message: impl std::fmt::Display) -> KResult<()> {
    writeln!(std::io::stdout().lock(), "{message}")?;
    Ok(())
}
