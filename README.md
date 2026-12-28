# npcap-rust (Windows 11)

Conversão em Rust do **Npcap 1.90 / SDK 1.17** (clonado de [`nmap/npcap`](https://github.com/nmap/npcap) em `upstream/npcap/`, commit `ce0ae99`) direcionada para **Windows 11 x64**.

> **Aviso de Licença:** O código-fonte original do Npcap (`upstream/npcap/`) é *source-available* / proprietário (copyright Nmap Software LLC) e **não é software open source**. Consulte `upstream/npcap/LICENSE` antes de redistribuir ou usar em produção.

## Estrutura do Workspace

| Crate | Saída Windows 11 | Origem C/C++ | Descrição |
| --- | --- | --- | --- |
| `crates/npcap-common` | biblioteca `#![no_std]` | `Common/*.h`, `ioctls.h`, `win_bpf_filter.c`, `valid_insns.h`, `time_calls.h`, `ieee80211_radiotap.h`, `HelperProtocol.h` | Tipos ABI `#[repr(C)]`, códigos `CTL_CODE` dos IOCTLs `BIOC*`, validador e VM BPF (com extensões VLAN `NPCAP_AD_*`), timestamps (`QPC`/`SystemTime`/ns), cabeçalhos Radiotap/`DLT_NULL`/Ethernet, contadores de captura e protocolo IPC do helper. |
| `crates/npcap-npf-sys` | `npcap.sys` | `packetWin7/npf/npf/*` | Driver de kernel `#![no_std]` NDIS 6.x LWF + WFP loopback para Windows 11 (offsets x64 verificados contra WDK `10.0.26100.0`). Alocador via `ExAllocatePool2`, BPF zero-copy sobre cadeias `MDL`/`NET_BUFFER`, IOCTLs `BIOC*` e `DriverEntry`/`NPF_Unload`. |
| `crates/npcap-packet-dll` | `Packet.dll` | `packetWin7/Dll/Packet32.cpp`, `Packet.def` | Biblioteca C-ABI (`cdylib`) exportando os 40 símbolos de `Packet.def`. |
| `crates/npcap-query` | `NpcapQuery.exe` | `packetWin7/NpcapQuery/NpcapQuery.c` | CLI de consulta de versão, `BIOCGETINFO`, estatísticas e adaptadores. |
| `crates/npcap-helper` | `NpcapHelper.exe` | `packetWin7/Helper/NpcapHelper/*` | Servidor de *named pipe* local (`PIPE_REJECT_REMOTE_CLIENTS`) implementando `HelperProtocol.h` v1. |
| `crates/npcap-wlan-helper` | `WlanHelper.exe` | `packetWin7/WlanHelper/*` | CLI para modo monitor/canal/frequência Wi-Fi (`wlanapi.dll`). |
| `crates/npcap-install` | `NPFInstall.exe` | `packetWin7/NPFInstall/*` | CLI de instalação/remoção/serviço (`pnputil.exe` / `sc.exe`). |
| `crates/npcap-setup` | `dist/npcap-rust-setup.exe` | — | Instalador *self-contained* Windows 11 (embute os 8 arquivos, suporta `/S`, `--uninstall`, `--status`, `--extract-only`, `--wifi=on/off`, `--loopback=on/off`, `--dlt-null=on/off`, `--admin-only=on/off`). |

## Build e Testes

```bash
# Testes no host Linux + verificação no_std + cross-compile Win11 + driver npcap.sys (via WDK)
chmod +x installer/build-win11.sh
./installer/build-win11.sh
```

No Windows 11 (PowerShell):

```powershell
.\installer\build-win11.ps1
```

## Nota sobre Carregamento de Driver no Windows 11

O Windows 11 exige assinatura de código em modo kernel (EV + WHQL attestation) para carregar `npcap.sys` em produção, ou **Test Signing Mode** em ambientes de laboratório/desenvolvimento (`bcdedit /set testsigning on` com Secure Boot desativado).

Para gerar `npcap.cat` e assinar `npcap.sys` + `npcap.cat` com um certificado de **teste** local (usando `Inf2Cat.exe` e `signtool.exe` do WDK):

```powershell
.\installer\sign-test-driver.ps1
# (opcional: -SignSetup para assinar também dist\npcap-rust-setup.exe)
```
