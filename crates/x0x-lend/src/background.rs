//! Keeps `serve` running while you are signed in, through the system's own
//! means: launchd on macOS and systemd on Linux.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::place::{run, Place};

const LABEL: &str = "com.saorsalabs.x0x-lend";
const UNIT: &str = "x0x-lend.service";
const LONGEST_END: std::time::Duration = std::time::Duration::from_secs(20);

pub(crate) async fn set(place: &Place, on: bool) -> Result<()> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.context("HOME is not set")?;
    let me = std::env::current_exe()?;
    if cfg!(target_os = "macos") {
        return launchd(place, &home, &me, on).await;
    }
    if cfg!(target_os = "linux") {
        return systemd(place, &home, &me, on).await;
    }
    bail!("lending does not work on this system yet")
}

async fn launchd(place: &Place, home: &Path, me: &Path, on: bool) -> Result<()> {
    let file = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let id = run(Path::new("/usr/bin/id"), &["-u"]).await?;
    let domain = format!("gui/{}", id.trim());
    let launchctl = Path::new("/bin/launchctl");
    // It may not run. If it does, it closes the loans before it ends.
    let _ = run(launchctl, &["bootout", &format!("{domain}/{LABEL}")]).await;
    if !on {
        return remove(&file);
    }
    put(&file, &plist(place, me)?)?;
    let path = file.to_str().context("the home folder has an odd name")?;
    // launchd refuses a new one until the old one is gone.
    let until = tokio::time::Instant::now() + LONGEST_END;
    loop {
        match run(launchctl, &["bootstrap", &domain, path]).await {
            Err(_) if tokio::time::Instant::now() < until => {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            started => return started.map(drop),
        }
    }
}

async fn systemd(place: &Place, home: &Path, me: &Path, on: bool) -> Result<()> {
    let file = home.join(".config/systemd/user").join(UNIT);
    let systemctl = Path::new("/usr/bin/systemctl");
    if !on {
        let _ = run(systemctl, &["--user", "disable", "--now", UNIT]).await;
        return remove(&file);
    }
    put(&file, &unit(place, me)?)?;
    run(systemctl, &["--user", "daemon-reload"]).await?;
    run(systemctl, &["--user", "enable", UNIT]).await?;
    run(systemctl, &["--user", "restart", UNIT]).await.map(drop)
}

fn plist(place: &Place, me: &Path) -> Result<String> {
    let escape = |path: &Path| {
        let text = path.to_str().context("a folder has an odd name")?;
        Ok::<_, anyhow::Error>(
            text.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;"),
        )
    };
    let arguments = [
        escape(me)?,
        "--data".to_owned(),
        escape(&place.data)?,
        "--x0x".to_owned(),
        escape(&place.x0x)?,
        "serve".to_owned(),
    ]
    .map(|word| format!("    <string>{word}</string>\n"))
    .concat();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \x20 <key>Label</key><string>{LABEL}</string>\n\
         \x20 <key>ProgramArguments</key>\n  <array>\n{arguments}  </array>\n\
         \x20 <key>RunAtLoad</key><true/>\n\
         \x20 <key>KeepAlive</key><true/>\n\
         \x20 <key>ThrottleInterval</key><integer>10</integer>\n\
         \x20 <key>ProcessType</key><string>Background</string>\n\
         </dict>\n</plist>\n"
    ))
}

fn unit(place: &Place, me: &Path) -> Result<String> {
    // systemd reads `%`, `$`, `"` and `\` in its own way.
    let word = |path: &Path| {
        let text = path.to_str().unwrap_or_default();
        let odd = |c: char| c.is_control() || matches!(c, '%' | '$' | '"' | '\\');
        if text.is_empty() || text.contains(odd) {
            bail!("systemd cannot be told of {}", path.display());
        }
        Ok(format!("\"{text}\""))
    };
    Ok(format!(
        "[Unit]\nDescription=Lends models on this machine to friends over x0x\n\n\
         [Service]\nExecStart={} --data {} --x0x {} serve\nRestart=always\nRestartSec=10\n\n\
         [Install]\nWantedBy=default.target\n",
        word(me)?,
        word(&place.data)?,
        word(&place.x0x)?
    ))
}

fn put(file: &Path, text: &str) -> Result<()> {
    let folder = file.parent().context("a file is in a folder")?;
    std::fs::create_dir_all(folder)?;
    std::fs::write(file, text).with_context(|| format!("cannot write {}", file.display()))
}

fn remove(file: &Path) -> Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("cannot remove {}", file.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn place(data: &str) -> Place {
        Place {
            data: data.into(),
            x0x: "/home/fern/x0x".into(),
        }
    }

    #[test]
    fn odd_folders_stay_in_their_place() {
        let me = Path::new("/opt/x0x-lend");
        let text = plist(&place("/home/a<b & c"), me).expect("plist");
        assert!(text.contains("<string>/home/a&lt;b &amp; c</string>"));
        assert!(text.contains("<string>serve</string>"));
        let text = unit(&place("/home/fern/my data"), me).expect("unit");
        assert!(text.contains("--data \"/home/fern/my data\" --x0x"));
        assert!(unit(&place("/home/%h"), me).is_err());
    }
}
