//! Where things are on this machine.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use tokio::process::Command;

const LONGEST_RUN: std::time::Duration = std::time::Duration::from_mins(1);

/// The folders of this program and of x0x.
pub(crate) struct Place {
    pub(crate) data: PathBuf,
    pub(crate) x0x: PathBuf,
}

/// How to talk to x0xd.
#[derive(Eq, PartialEq)]
pub(crate) struct X0xd {
    pub(crate) url: String,
    pub(crate) token: String,
}

/// Where a program keeps its data for whoever is signed in.
fn usual(name: &str) -> Result<PathBuf> {
    let home = std::env::home_dir().context("nobody's home folder is known")?;
    Ok(if cfg!(target_os = "macos") {
        home.join("Library/Application Support").join(name)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|folder| folder.is_absolute())
            .unwrap_or_else(|| home.join(".local/share"))
            .join(name)
    })
}

impl Place {
    pub(crate) fn find(data: Option<PathBuf>, x0x: Option<PathBuf>) -> Result<Self> {
        let data = data.map_or_else(|| usual("x0x-lend"), Ok)?;
        private_folder(&data)?;
        Ok(Self {
            // Others start us in folders of their own.
            data: std::fs::canonicalize(&data)?,
            x0x: x0x.map_or_else(|| usual("x0x"), Ok)?,
        })
    }

    /// The `x0x` program finds its data itself, so it has to be this.
    pub(crate) fn check_x0x_is_usual(&self) -> Result<()> {
        if self.x0x == usual("x0x")? {
            return Ok(());
        }
        bail!("agents can only be made for the x0x in its usual place")
    }

    /// The x0xd that runs here now.
    pub(crate) fn x0xd(&self) -> Result<X0xd> {
        let read = |name: &str| {
            let text = std::fs::read_to_string(self.x0x.join(name));
            text.map(|text| text.trim().to_owned())
                .context("x0x does not run on this machine")
        };
        let address = read("api.port")?;
        let here = address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback());
        if !here {
            bail!("x0x's api.port is not an address on this machine");
        }
        Ok(X0xd {
            url: format!("http://{address}"),
            token: read("api-token")?,
        })
    }
}

/// Make a folder that only its owner can look into.
pub(crate) fn private_folder(folder: &Path) -> Result<()> {
    let made = std::fs::create_dir_all(folder);
    made.with_context(|| format!("cannot use {}", folder.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// What a program says, or why it refused.
pub(crate) async fn run(program: &Path, args: &[&str]) -> Result<String> {
    let done = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let name = program.display();
    let done = tokio::time::timeout(LONGEST_RUN, done).await;
    let done = done.with_context(|| format!("{name} took too long"))?;
    let done = done.with_context(|| format!("cannot run {name}"))?;
    if done.status.success() {
        return Ok(String::from_utf8_lossy(&done.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&done.stderr);
    let why = said.lines().rfind(|line| !line.trim().is_empty());
    bail!("{name}: {}", why.unwrap_or("it gave no reason").trim())
}
