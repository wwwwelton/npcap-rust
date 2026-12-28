//! Self-contained Windows 11 installer (`npcap-rust-setup.exe`).
//!
//! Embeds all compiled artifacts from `dist/windows11-x64/`:
//! - `npcap.sys` (signed)
//! - `npcap.cat`
//! - `Packet.dll`
//! - `wpcap.dll`
//! - `NpcapQuery.exe`
//! - `NpcapHelper.exe`
//! - `WlanHelper.exe`
//! - `NPFInstall.exe`
//! - `npcap.inf`
//! - `npcap_wfp.inf`

use std::fs;
use std::path::{Path, PathBuf};

const VERSION: &str = "1.90.0";
const NPCAP_VER_SHORT: &str = "1.90";
const DISPLAY_NAME: &str = "Npcap-Rust 1.90 (Windows 11 x64)";
const NPCAP_KEY: &str = r"HKLM\SOFTWARE\Npcap";
const NPCAP_WOW_KEY: &str = r"HKLM\SOFTWARE\WOW6432Node\Npcap";
const UNINSTALL_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NpcapRust";
const PARAMS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters";

struct PayloadFile {
    name: &'static str,
    bytes: &'static [u8],
}

const PAYLOAD: &[PayloadFile] = &[
    PayloadFile {
        name: "npcap.sys",
        bytes: include_bytes!("../../../dist/windows11-x64/npcap.sys"),
    },
    PayloadFile {
        name: "npcap.cat",
        bytes: include_bytes!("../../../dist/windows11-x64/npcap.cat"),
    },
    PayloadFile {
        name: "Packet.dll",
        bytes: include_bytes!("../../../dist/windows11-x64/Packet.dll"),
    },
    PayloadFile {
        name: "wpcap.dll",
        bytes: include_bytes!("../../../dist/windows11-x64/wpcap.dll"),
    },
    PayloadFile {
        name: "NpcapQuery.exe",
        bytes: include_bytes!("../../../dist/windows11-x64/NpcapQuery.exe"),
    },
    PayloadFile {
        name: "NpcapHelper.exe",
        bytes: include_bytes!("../../../dist/windows11-x64/NpcapHelper.exe"),
    },
    PayloadFile {
        name: "WlanHelper.exe",
        bytes: include_bytes!("../../../dist/windows11-x64/WlanHelper.exe"),
    },
    PayloadFile {
        name: "NPFInstall.exe",
        bytes: include_bytes!("../../../dist/windows11-x64/NPFInstall.exe"),
    },
    PayloadFile {
        name: "npcap.inf",
        bytes: include_bytes!("../../../dist/windows11-x64/npcap.inf"),
    },
    PayloadFile {
        name: "npcap_wfp.inf",
        bytes: include_bytes!("../../../dist/windows11-x64/npcap_wfp.inf"),
    },
];

#[derive(Debug, Clone)]
struct Config {
    mode: Mode,
    silent: bool,
    install_dir: PathBuf,
    loopback: bool,
    dlt_null: bool,
    wifi: bool,
    admin_only: bool,
    skip_sys: bool,
    force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Install,
    Uninstall,
    ExtractOnly(PathBuf),
    Status,
    Help,
}

fn default_install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(windir).join("System32").join("Npcap")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("./npcap-rust-installed")
    }
}

fn parse_bool_flag(val: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "on" | "yes" | "true" => Ok(true),
        "0" | "off" | "no" | "false" => Ok(false),
        other => Err(format!("Valor booleano inválido: '{}' (use on/off)", other)),
    }
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        mode: Mode::Install,
        silent: false,
        install_dir: default_install_dir(),
        loopback: true,
        dlt_null: true,
        wifi: false,
        admin_only: false,
        skip_sys: false,
        force: false,
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-h" || a == "--help" || a == "/?" {
            cfg.mode = Mode::Help;
            return Ok(cfg);
        } else if a == "/S" || a == "--silent" || a == "-s" {
            cfg.silent = true;
        } else if a == "--skip-sys" {
            cfg.skip_sys = true;
        } else if a == "--force" || a == "-f" {
            cfg.force = true;
        } else if a == "--install" {
            cfg.mode = Mode::Install;
        } else if a == "--uninstall" || a == "/uninstall" {
            cfg.mode = Mode::Uninstall;
        } else if a == "--status" {
            cfg.mode = Mode::Status;
        } else if a == "--extract-only" {
            i += 1;
            let dir = args
                .get(i)
                .ok_or_else(|| "Faltou o diretório após --extract-only".to_string())?;
            cfg.mode = Mode::ExtractOnly(PathBuf::from(dir));
        } else if a == "--install-dir" {
            i += 1;
            let dir = args
                .get(i)
                .ok_or_else(|| "Faltou o diretório após --install-dir".to_string())?;
            cfg.install_dir = PathBuf::from(dir);
        } else if let Some(v) = a.strip_prefix("--loopback=") {
            cfg.loopback = parse_bool_flag(v)?;
        } else if let Some(v) = a.strip_prefix("--dlt-null=") {
            cfg.dlt_null = parse_bool_flag(v)?;
        } else if let Some(v) = a.strip_prefix("--wifi=") {
            cfg.wifi = parse_bool_flag(v)?;
        } else if let Some(v) = a.strip_prefix("--admin-only=") {
            cfg.admin_only = parse_bool_flag(v)?;
        } else {
            return Err(format!("Argumento desconhecido: '{}' (use --help)", a));
        }
        i += 1;
    }
    if cfg.skip_sys && cfg.force {
        return Err("Flags conflitantes: não combine --skip-sys com --force.".to_string());
    }
    Ok(cfg)
}

fn print_help() {
    println!("{} - Instalador self-contained", DISPLAY_NAME);
    println!();
    println!("Uso: npcap-rust-setup.exe [opções]");
    println!("  --install                  Instala driver, DLL, utilitários e registro (padrão)");
    println!("  /S, --silent               Instalação silenciosa sem confirmação");
    println!("  --skip-sys                 Mantém drivers\\npcap.sys ativo (atualiza DLLs, CLIs e registro)");
    println!("  -f, --force                Para o serviço npcap antes de substituir drivers\\npcap.sys");
    println!("  --uninstall                Remove serviço, arquivos e entrada no Painel de Controle");
    println!("  --extract-only <dir>       Apenas extrai os {} arquivos embutidos", PAYLOAD.len());
    println!("  --status                   Mostra status de instalação, serviço e Test Signing");
    println!("  --install-dir <dir>        Diretório de destino (padrão: %WINDIR%\\System32\\Npcap)");
    println!("  --loopback=on|off          Suporte WFP loopback (padrão: on)");
    println!("  --dlt-null=on|off          Cabeçalho DLT_NULL no loopback (padrão: on)");
    println!("  --wifi=on|off              Suporte Wi-Fi monitor mode / Dot11 (padrão: off)");
    println!("  --admin-only=on|off        Restringir captura a Administradores (padrão: off)");
    println!("  -h, --help                 Exibe esta ajuda");
    println!();
    println!("Arquivos embutidos ({} bytes total):", total_payload_bytes());
    for f in PAYLOAD {
        println!("  - {:18} ({} bytes)", f.name, f.bytes.len());
    }
}

fn total_payload_bytes() -> usize {
    PAYLOAD.iter().map(|f| f.bytes.len()).sum()
}

fn extract_all(dest: &Path) -> Result<(), String> {
    fs::create_dir_all(dest)
        .map_err(|e| format!("Falha ao criar '{}': {}", dest.display(), e))?;
    for f in PAYLOAD {
        let out = dest.join(f.name);
        fs::write(&out, f.bytes)
            .map_err(|e| format!("Falha ao gravar '{}': {}", out.display(), e))?;
        println!("  [+] {} ({} bytes)", out.display(), f.bytes.len());
    }
    Ok(())
}

#[cfg(windows)]
mod win {
    use super::*;
    use core::ffi::c_void;
    use core::ptr;
    use std::io::{self, Write};
    use std::process::Command;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GetOEMCP() -> u32;
        fn GetACP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            mb_str: *const u8,
            mb_len: i32,
            wc_str: *mut u16,
            wc_len: i32,
        ) -> i32;
    }

    fn decode_win_bytes(bytes: &[u8], code_page: u32) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            return s.to_string();
        }
        let needed = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).to_string();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).to_string();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(proc_h: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            info_class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    pub fn is_elevated() -> bool {
        let mut token: *mut c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elev: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elev as *mut u32).cast(),
                4,
                &mut ret_len,
            )
        };
        unsafe { CloseHandle(token) };
        ok != 0 && elev != 0
    }

    fn run_cmd(prog: &str, args: &[&str]) -> (bool, String) {
        let cp = unsafe {
            if prog.eq_ignore_ascii_case("pnputil.exe") {
                GetACP()
            } else {
                GetOEMCP()
            }
        };
        match Command::new(prog).args(args).output() {
            Ok(out) => {
                let mut text = decode_win_bytes(&out.stdout, cp);
                let err = decode_win_bytes(&out.stderr, cp);
                if !err.is_empty() {
                    text.push_str(&err);
                }
                (out.status.success(), text)
            }
            Err(e) => (false, format!("Erro ao executar {}: {}", prog, e)),
        }
    }

    fn reg_add_dword(key: &str, name: &str, val: u32) -> Result<(), String> {
        let val_s = val.to_string();
        let (ok, out) = run_cmd(
            "reg.exe",
            &["add", key, "/v", name, "/t", "REG_DWORD", "/d", &val_s, "/f"],
        );
        if ok {
            Ok(())
        } else {
            Err(format!("reg add {}={} falhou: {}", name, val, out.trim()))
        }
    }

    fn reg_add_sz(key: &str, name: &str, val: &str) -> Result<(), String> {
        let (ok, out) = run_cmd(
            "reg.exe",
            &["add", key, "/v", name, "/t", "REG_SZ", "/d", val, "/f"],
        );
        if ok {
            Ok(())
        } else {
            Err(format!("reg add {} falhou: {}", name, out.trim()))
        }
    }

    fn parse_testsigning_line(bcd_out: &str, ok: bool) -> (Option<bool>, String) {
        if let Some(line) = bcd_out
            .lines()
            .find(|l| l.to_ascii_lowercase().contains("testsigning"))
        {
            let trimmed = line.trim().to_string();
            let val = trimmed
                .split_whitespace()
                .last()
                .unwrap_or("")
                .to_ascii_lowercase();
            let enabled = match val.as_str() {
                "yes" | "sim" | "on" | "1" => Some(true),
                "no" | "não" | "nao" | "off" | "0" => Some(false),
                _ => None,
            };
            (enabled, trimmed)
        } else if ok {
            (
                Some(false),
                "testsigning desativado (padrão do Windows 11).".to_string(),
            )
        } else {
            (None, format!("falha ao ler BCD ({}).", bcd_out.trim()))
        }
    }

    fn query_testsigning() -> (Option<bool>, String) {
        let (ok, bcd_out) = run_cmd("bcdedit.exe", &["/enum", "{current}"]);
        parse_testsigning_line(&bcd_out, ok)
    }

    fn stop_npcap_service() {
        println!("  [*] Parando serviço npcap (--force)...");
        let (_ok, out) = run_cmd("sc.exe", &["stop", "npcap"]);
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            println!("  {}", trimmed);
        }
        // Wait briefly for STOP_PENDING -> STOPPED so the kernel releases npcap.sys.
        for _ in 0..10 {
            let (_qok, qout) = run_cmd("sc.exe", &["query", "npcap"]);
            let upper = qout.to_ascii_uppercase();
            if upper.contains("STOPPED") || upper.contains("PARADO") || upper.contains("1060") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    pub fn install(cfg: &Config) -> Result<(), String> {
        println!("=== {} ===", DISPLAY_NAME);
        if !is_elevated() {
            return Err(
                "Permissão negada: execute o instalador como Administrador.".to_string(),
            );
        }

        let (testsigning, _) = if cfg.skip_sys {
            (None, String::new())
        } else {
            query_testsigning()
        };

        if !cfg.silent {
            println!("Destino:   {}", cfg.install_dir.display());
            println!(
                "Opções:    loopback={} dlt_null={} wifi={} admin_only={} skip_sys={} force={}",
                cfg.loopback, cfg.dlt_null, cfg.wifi, cfg.admin_only, cfg.skip_sys, cfg.force
            );
            println!();
            if cfg.skip_sys {
                println!("Modo --skip-sys: drivers\\npcap.sys ativo será preservado;");
                println!("                 apenas DLLs, CLIs, arquivos em System32\\Npcap e registro serão atualizados.");
            } else {
                println!("AVISO: npcap.sys não possui assinatura EV/WHQL.");
                println!("       No Windows 11, para carregar o driver é necessário Test Signing Mode ou assinatura válida.");
                if testsigning == Some(false) {
                    println!("       ATENÇÃO: Test Signing está DESATIVADO. Substituir um npcap.sys WHQL pode falhar");
                    println!("       ao iniciar o serviço (erro 577) e quebrar aplicativos como Questlog.");
                }
            }
            print!("Deseja continuar a instalação? [s/N]: ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
            let ans = line.trim().to_ascii_lowercase();
            if ans != "s" && ans != "sim" && ans != "y" && ans != "yes" {
                println!("Instalação cancelada.");
                return Ok(());
            }
        }

        println!("[1/4] Extraindo arquivos para {}...", cfg.install_dir.display());
        extract_all(&cfg.install_dir)?;

        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let drivers_dir = PathBuf::from(&windir).join("System32").join("drivers");
        let sys_dst = drivers_dir.join("npcap.sys");
        if cfg.skip_sys {
            println!("  [=] Preservando {} ativo (--skip-sys).", sys_dst.display());
        } else if let Some(sys_payload) = PAYLOAD.iter().find(|f| f.name == "npcap.sys") {
            if testsigning == Some(false) {
                eprintln!(
                    "  [!] AVISO: Test Signing está desativado; substituir npcap.sys WHQL pode gerar erro 577."
                );
            }
            if cfg.force {
                stop_npcap_service();
            }
            fs::write(&sys_dst, sys_payload.bytes).map_err(|e| {
                if !cfg.force && e.raw_os_error() == Some(32) {
                    format!(
                        "Falha ao copiar '{}': {}\nDica: use --skip-sys para atualizar apenas DLLs/CLIs mantendo o driver ativo, ou --force para parar o serviço npcap antes de substituir.",
                        sys_dst.display(),
                        e
                    )
                } else {
                    format!("Falha ao copiar '{}': {}", sys_dst.display(), e)
                }
            })?;
            println!("  [+] {}", sys_dst.display());
        }

        println!("[2/4] Registrando chaves Npcap e parâmetros do serviço...");
        let dir_s = cfg.install_dir.to_string_lossy();
        let _ = run_cmd("reg.exe", &["add", NPCAP_KEY, "/ve", "/t", "REG_SZ", "/d", &dir_s, "/f"]);
        let _ = reg_add_sz(NPCAP_KEY, "Version", NPCAP_VER_SHORT);
        let _ = run_cmd("reg.exe", &["add", NPCAP_WOW_KEY, "/ve", "/t", "REG_SZ", "/d", &dir_s, "/f"]);
        let _ = reg_add_sz(NPCAP_WOW_KEY, "Version", NPCAP_VER_SHORT);
        reg_add_dword(PARAMS_KEY, "LoopbackSupport", cfg.loopback as u32)?;
        reg_add_dword(PARAMS_KEY, "DltNull", cfg.dlt_null as u32)?;
        reg_add_dword(PARAMS_KEY, "Dot11Support", cfg.wifi as u32)?;
        reg_add_dword(PARAMS_KEY, "AdminOnly", cfg.admin_only as u32)?;
        reg_add_sz(PARAMS_KEY, "Edition", "Npcap")?;

        if cfg.skip_sys {
            println!("[3/4] Ignorando pnputil.exe (--skip-sys).");
        } else {
            println!("[3/4] Instalando driver via pnputil.exe...");
            let inf = cfg.install_dir.join("npcap.inf");
            let (ok, out) = run_cmd("pnputil.exe", &["/add-driver", &inf.to_string_lossy(), "/install"]);
            println!("  {}", out.trim());
            if !ok {
                eprintln!("  [!] Aviso: pnputil retornou erro (comum se npcap.sys não estiver assinado).");
            }
            if cfg.loopback {
                let inf_wfp = cfg.install_dir.join("npcap_wfp.inf");
                let (_ok2, out2) = run_cmd(
                    "pnputil.exe",
                    &["/add-driver", &inf_wfp.to_string_lossy(), "/install"],
                );
                println!("  {}", out2.trim());
            }
        }

        println!("[4/4] Gravando entrada de desinstalação...");
        let self_exe = cfg.install_dir.join("npcap-rust-setup.exe");
        if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe != self_exe {
                let _ = fs::copy(&cur_exe, &self_exe);
            }
        }
        let uninst_cmd = format!("\"{}\" --uninstall", self_exe.display());
        let _ = reg_add_sz(UNINSTALL_KEY, "DisplayName", DISPLAY_NAME);
        let _ = reg_add_sz(UNINSTALL_KEY, "DisplayVersion", VERSION);
        let _ = reg_add_sz(UNINSTALL_KEY, "Publisher", "npcap-rust (local build)");
        let _ = reg_add_sz(UNINSTALL_KEY, "InstallLocation", &cfg.install_dir.to_string_lossy());
        let _ = reg_add_sz(UNINSTALL_KEY, "UninstallString", &uninst_cmd);
        let _ = reg_add_dword(UNINSTALL_KEY, "NoModify", 1);
        let _ = reg_add_dword(UNINSTALL_KEY, "NoRepair", 1);

        println!("Concluído! Execute '{} --status' para verificar.", self_exe.display());
        Ok(())
    }

    pub fn uninstall(cfg: &Config) -> Result<(), String> {
        println!("=== Desinstalando {} ===", DISPLAY_NAME);
        if !is_elevated() {
            return Err(
                "Permissão negada: execute a desinstalação como Administrador.".to_string(),
            );
        }

        let _ = run_cmd("sc.exe", &["stop", "npcap"]);
        let _ = run_cmd("sc.exe", &["delete", "npcap"]);
        let _ = run_cmd("reg.exe", &["delete", NPCAP_KEY, "/f"]);
        let _ = run_cmd("reg.exe", &["delete", NPCAP_WOW_KEY, "/f"]);
        let _ = run_cmd("reg.exe", &["delete", UNINSTALL_KEY, "/f"]);

        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys_dst = PathBuf::from(&windir)
            .join("System32")
            .join("drivers")
            .join("npcap.sys");
        if sys_dst.exists() {
            let _ = fs::remove_file(&sys_dst);
            println!("  [-] {}", sys_dst.display());
        }
        for f in PAYLOAD {
            let p = cfg.install_dir.join(f.name);
            if p.exists() {
                let _ = fs::remove_file(&p);
                println!("  [-] {}", p.display());
            }
        }
        println!("Desinstalação concluída.");
        Ok(())
    }

    pub fn status(cfg: &Config) {
        println!("=== Status {} ===", DISPLAY_NAME);
        println!("Elevado (Admin): {}", if is_elevated() { "sim" } else { "não" });
        println!("Diretório:       {} ({})", cfg.install_dir.display(), if cfg.install_dir.exists() { "existe" } else { "ausente" });
        for f in PAYLOAD {
            let p = cfg.install_dir.join(f.name);
            println!(
                "  - {:18} {}",
                f.name,
                if p.exists() { "instalado" } else { "ausente" }
            );
        }
        let (_ok, sc_out) = run_cmd("sc.exe", &["query", "npcap"]);
        println!("\nServiço npcap:\n{}", sc_out.trim());
        let admin = is_elevated();
        if !admin {
            println!("\nBoot config: requer privilégio Admin para ler BCD.");
        } else {
            let (_enabled, msg) = query_testsigning();
            println!("\nBoot config: {}", msg);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Erro: {}", e);
            std::process::exit(1);
        }
    };

    let res = match &cfg.mode {
        Mode::Help => {
            print_help();
            Ok(())
        }
        Mode::ExtractOnly(dest) => {
            println!("Extraindo {} arquivos para {}...", PAYLOAD.len(), dest.display());
            extract_all(dest)
        }
        Mode::Install => {
            #[cfg(windows)]
            {
                win::install(&cfg)
            }
            #[cfg(not(windows))]
            {
                Err("A instalação requer Windows 11. Use --extract-only <dir> no Linux.".to_string())
            }
        }
        Mode::Uninstall => {
            #[cfg(windows)]
            {
                win::uninstall(&cfg)
            }
            #[cfg(not(windows))]
            {
                Err("A desinstalação requer Windows 11.".to_string())
            }
        }
        Mode::Status => {
            #[cfg(windows)]
            {
                win::status(&cfg);
                Ok(())
            }
            #[cfg(not(windows))]
            {
                print_help();
                Ok(())
            }
        }
    };

    if let Err(e) = res {
        eprintln!("Erro: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_installer_flags() {
        let cfg = parse_args(&[
            "/S".into(),
            "--wifi=on".into(),
            "--loopback=off".into(),
            "--admin-only=true".into(),
            "--install-dir".into(),
            r"C:\Temp\npcap".into(),
        ])
        .unwrap();
        assert!(cfg.silent);
        assert!(cfg.wifi);
        assert!(!cfg.loopback);
        assert!(cfg.admin_only);
        assert!(!cfg.skip_sys);
        assert!(!cfg.force);
        assert_eq!(cfg.install_dir, PathBuf::from(r"C:\Temp\npcap"));
    }

    #[test]
    fn parses_skip_sys_and_force_flags() {
        let cfg_skip = parse_args(&["--skip-sys".into(), "/S".into()]).unwrap();
        assert!(cfg_skip.skip_sys);
        assert!(!cfg_skip.force);
        assert!(cfg_skip.silent);

        let cfg_force = parse_args(&["--force".into()]).unwrap();
        assert!(cfg_force.force);
        assert!(!cfg_force.skip_sys);

        let cfg_short = parse_args(&["-f".into()]).unwrap();
        assert!(cfg_short.force);
        assert!(!cfg_short.skip_sys);
    }

    #[test]
    fn rejects_conflicting_skip_sys_and_force() {
        assert!(parse_args(&["--skip-sys".into(), "--force".into()]).is_err());
        assert!(parse_args(&["-f".into(), "--skip-sys".into()]).is_err());
    }

    #[test]
    fn payload_contains_all_ten_files() {
        assert_eq!(PAYLOAD.len(), 10);
        assert!(PAYLOAD.iter().all(|f| !f.bytes.is_empty()));
    }
}
