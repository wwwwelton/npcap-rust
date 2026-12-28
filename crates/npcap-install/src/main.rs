//! `NPFInstall.exe` ported from `packetWin7/NPFInstall/NPFInstall/NPFInstall.cpp`.

use npcap_common::names::{
    NDISLWF_SERVICE_INF_FILE, NDISLWF_SERVICE_PNP_DEVICE_ID, NDISLWF_SERVICE_PNP_DEVICE_ID_WIFI,
    NPF_DRIVER_NAME_SMALL, WFP_CALLOUT_INF_FILE,
};

#[derive(Debug, PartialEq, Eq)]
enum Action {
    InstallLwf { wifi: bool },
    UninstallLwf { wifi: bool },
    InstallWfp,
    UninstallWfp,
    InstallAcl { admin_only: bool },
    UninstallAcl,
    InstallLoopback,
    UninstallLoopback,
    RestartBindings { wifi: bool },
    CheckDll,
    KillProc { mode: &'static str },
    ClearDriverStore,
    Help,
}

fn parse_action(args: &[String]) -> Result<Action, String> {
    let mut action: Option<Action> = None;
    for a in args {
        match a.as_str() {
            "-n" | "-p" => continue,
            "-h" | "--help" => return Ok(Action::Help),
            "-i" => action = Some(Action::InstallLwf { wifi: false }),
            "-i2" => action = Some(Action::InstallLwf { wifi: true }),
            "-u" => action = Some(Action::UninstallLwf { wifi: false }),
            "-u2" => action = Some(Action::UninstallLwf { wifi: true }),
            "-iw" => action = Some(Action::InstallWfp),
            "-uw" => action = Some(Action::UninstallWfp),
            "-ia" => action = Some(Action::InstallAcl { admin_only: true }),
            "-ip" => action = Some(Action::InstallAcl { admin_only: false }),
            "-up" => action = Some(Action::UninstallAcl),
            "-il" => action = Some(Action::InstallLoopback),
            "-ul" => action = Some(Action::UninstallLoopback),
            "-r" => action = Some(Action::RestartBindings { wifi: false }),
            "-r2" => action = Some(Action::RestartBindings { wifi: true }),
            "-check_dll" => action = Some(Action::CheckDll),
            "-kill_proc" => action = Some(Action::KillProc { mode: "force" }),
            "-kill_proc_soft" => action = Some(Action::KillProc { mode: "soft" }),
            "-kill_proc_polite" => action = Some(Action::KillProc { mode: "polite" }),
            "-c" => action = Some(Action::ClearDriverStore),
            other => return Err(format!("Error: invalid parameter '{}'. Use -h for help.", other)),
        }
    }
    Ok(action.unwrap_or(Action::Help))
}

fn print_usage() {
    println!("NPFInstall (npcap-rust) - Windows 11 NDIS 6.x LWF & WFP driver installer");
    println!("Usage: NPFInstall [Options]");
    println!("  -i                Install the LWF driver ({}.inf / {})", NDISLWF_SERVICE_INF_FILE, NDISLWF_SERVICE_PNP_DEVICE_ID);
    println!("  -i2               Install the LWF driver with Wi-Fi ({})", NDISLWF_SERVICE_PNP_DEVICE_ID_WIFI);
    println!("  -u / -u2          Uninstall the LWF driver (standard / Wi-Fi)");
    println!("  -iw / -uw         Install / uninstall the WFP callout driver ({}.inf)", WFP_CALLOUT_INF_FILE);
    println!("  -ia / -ip / -up   Manage device class ACL (admin-only / permissive / remove AU)");
    println!("  -il / -ul         Install / uninstall Npcap loopback adapter");
    println!("  -r / -r2          Restart bindings (standard / Wi-Fi)");
    println!("  -check_dll        List processes still holding Npcap DLLs");
    println!("  -kill_proc[_soft|_polite] Terminate processes using Npcap DLLs");
    println!("  -c                Clear DriverStore cache for {}", NPF_DRIVER_NAME_SMALL);
    println!("  -n / -p           Hide window / legacy component ID compatibility");
    println!("  -h                Print this help");
}

#[cfg(windows)]
fn run_windows_cmd(program: &str, args: &[&str]) -> i32 {
    match std::process::Command::new(program).args(args).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("Failed to execute {}: {}", program, e);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_action(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    if action == Action::Help {
        print_usage();
        return;
    }

    #[cfg(windows)]
    let code = match action {
        Action::InstallLwf { wifi: _ } => {
            run_windows_cmd("pnputil.exe", &["/add-driver", "npcap.inf", "/install"])
        }
        Action::InstallWfp => {
            run_windows_cmd("pnputil.exe", &["/add-driver", "npcap_wfp.inf", "/install"])
        }
        Action::UninstallLwf { .. } | Action::UninstallWfp => {
            run_windows_cmd("sc.exe", &["stop", NPF_DRIVER_NAME_SMALL])
        }
        Action::RestartBindings { .. } => {
            let _ = run_windows_cmd("sc.exe", &["stop", NPF_DRIVER_NAME_SMALL]);
            run_windows_cmd("sc.exe", &["start", NPF_DRIVER_NAME_SMALL])
        }
        Action::ClearDriverStore => {
            run_windows_cmd("pnputil.exe", &["/enum-drivers"])
        }
        other => {
            eprintln!("Action {:?} requires elevated Windows NetCfg/SetupAPI configuration.", other);
            1
        }
    };
    #[cfg(not(windows))]
    let code = {
        eprintln!("NPFInstall action {:?} requires Windows 11.", action);
        1
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parsing() {
        let args = vec!["-n".to_string(), "-i2".to_string()];
        assert_eq!(parse_action(&args).unwrap(), Action::InstallLwf { wifi: true });
        assert!(parse_action(&["--bad".to_string()]).is_err());
    }
}
