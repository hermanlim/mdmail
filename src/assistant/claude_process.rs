//! Process ownership for Claude Code. A running CLI and its bridge go down together on Stop.
use std::io;
use std::process::{Child, Command, ExitStatus};

pub(super) fn hidden(command: &mut Command) -> &mut Command {
    command
}

/// Spawns `command`, retrying while Linux says "Text file busy": the executable was just written
/// (a copy for launch, a test's fake CLI) and a child another thread forked meanwhile still holds
/// the write handle until it execs.
fn spawn(command: &mut Command) -> io::Result<Child> {
    let mut tries = 0;
    loop {
        match command.spawn() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10 * tries));
            }
            result => return result,
        }
    }
}

pub(super) struct Process {
    pub child: Child,
    finished: bool,
}

impl Process {
    pub fn start(command: &mut Command) -> io::Result<Self> {
        hidden(command);
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = spawn(command)?;
        Ok(Self { child, finished: false })
    }

    pub fn status(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        self.finished |= status.is_some();
        Ok(status)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        {
            unsafe extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
            // A negative pid addresses the isolated process group created at spawn.
            if let Ok(pid) = i32::try_from(self.child.id()) { unsafe { kill(-pid, 9); } }
        }
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}




