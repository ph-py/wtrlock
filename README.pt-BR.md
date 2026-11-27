# wtrlock

> Bloqueio transparente de teclado e mouse no **Wayland** — inspirado no clássico `xtrlock`, escrito em **Rust** com foco em segurança.

*Read this documentation in [English](README.md).*

O `wtrlock` captura exclusivamente todos os dispositivos de entrada (teclados, keypads, mouses, touchpads e touchscreens) mantendo a tela completamente visível, e só libera o sistema quando você digita sua senha de usuário validada via **PAM**.

---

## Principais Recursos

- **Independente de compositor Wayland**: atua diretamente via `evdev` (`/dev/input/event*`) com `EVIOCGRAB` e liberação garantida por RAII (`Drop`).
- **Bloqueio instantâneo via Polkit (`pkexec`)**: com a política [io.github.wtrlock.policy](io.github.wtrlock.policy) instalada, o bloqueio ocorre imediatamente na sessão ativa sem pedir senha de administrador.
- **Hotplug em tempo real (`udev`)**: qualquer teclado ou mouse conectado *enquanto o sistema está travado* é capturado automaticamente; desconexões são tratadas sem interrupção.
- **Teclado XKB completo (`libxkbcommon`)**:
  - Layouts e variantes (`br`, `us`, `abnt2`, `intl`, etc.).
  - Suporte a *dead keys* / Compose (`~`, `^`, `´`, `` ` `` — ex.: `ã`, `ê`, `á`).
  - Sincronização automática de **Caps Lock** e **Num Lock** com os LEDs físicos do teclado (no início e em tempo real durante o bloqueio).
  - Espera inteligente para teclas pressionadas no momento da invocação (`Enter`, `Super+L`) serem soltas antes do *grab*.
- **Autenticação via PAM (`libpam`)** com auditoria em `syslog` (`LOG_AUTH`).

---

## Instalação

### 1. Instalar dependências

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y build-essential pkg-config cargo rustc pkexec libpam0g-dev libxkbcommon-dev libudev-dev

# Fedora
sudo dnf install gcc pkgconf-pkg-config cargo rust polkit pam-devel libxkbcommon-devel systemd-devel

# Arch Linux
sudo pacman -S base-devel pkgconf rust polkit pam libxkbcommon systemd-libs
```

> **Nota (Debian/Ubuntu):** o antigo pacote `policykit-1` foi substituído por `pkexec`.

### 2. Compilar e testar

```bash
cargo test
cargo build --release
```

### 3. Instalar no sistema (com política Polkit)

```bash
sudo install -m 0755 target/release/wtrlock /usr/local/bin/wtrlock
sudo install -m 0644 io.github.wtrlock.policy /usr/share/polkit-1/actions/io.github.wtrlock.policy
```

---

## Uso

Recomenda-se testar pela primeira vez com `--timeout` para garantir desbloqueio automático:

```bash
wtrlock --timeout 20
```

Para uso diário, execute `wtrlock` diretamente ou associe `/usr/local/bin/wtrlock` a um atalho de teclado no seu ambiente gráfico (GNOME, KDE, Sway, Hyprland, etc.).

### Controles enquanto travado

- **Digite sua senha + `Enter`**: autentica via PAM e destrava os dispositivos.
- **`Backspace`**: apaga o último caractere UTF-8 (zerando imediatamente os bytes removidos).
- **`Esc`**: limpa e zera todo o buffer da senha digitada até o momento.

### Opções de linha de comando

| Opção | Padrão | Descrição |
| :--- | :--- | :--- |
| `--layout <LAYOUT>` | `us` | Layout XKB do teclado (ex.: `us`, `br`). |
| `--variant <VARIANT>` | `""` | Variante do layout XKB (ex.: `abnt2`, `intl`). |
| `--user <USER>` | usuário da sessão | Usuário alvo (permitido **apenas** quando executado diretamente como `root`; bloqueado via `pkexec`). |
| `--pam-service <SERVICE>` | `login` | Serviço PAM (customização permitida **apenas** como `root`; via `pkexec` usa sempre `login`). |
| `--timeout <SEGUNDOS>` | `0` (sem limite) | Destrava automaticamente após `N` segundos (máx. `86400`). |
| `--no-pkexec` | desativado | Não tenta elevar automaticamente via `pkexec` (exige execução direta como `root`). |

Exemplo com layout US internacional:

```bash
wtrlock --layout us --variant intl
```

---

## Auditoria (Logs)

Os eventos de bloqueio, desbloqueio e falhas de autenticação são registrados via `syslog` na categoria `LOG_AUTH`:

```bash
sudo journalctl -t wtrlock -n 10
```

Exemplo de saída:

```text
Nov 26 16:55:50 myhost wtrlock[10238]: Screen locked for user 'alice' (5 devices grabbed).
Nov 26 16:56:00 myhost wtrlock[10238]: Screen unlocked for user 'alice'.
```

---

## Estrutura do Projeto

```text
.
├── Cargo.toml                # Manifesto, perfil de release endurecido e lints de segurança
├── io.github.wtrlock.policy  # Política Polkit (allow_active=yes para /usr/local/bin/wtrlock)
├── LICENSE                   # Licença MIT
├── README.md                 # Documentação em inglês (padrão)
├── README.pt-BR.md           # Documentação em português do Brasil
└── src/
    ├── main.rs               # Orquestração, hardening inicial, sinais e loop poll(2)
    ├── config.rs             # CLI (clap) e validação por allowlists
    ├── privilege.rs          # PR_SET_DUMPABLE/RLIMIT_CORE, PKEXEC_UID e elevação via pkexec
    ├── secret.rs             # Buffer de senha protegido (zeroize + mlock + limite fixo)
    ├── input.rs              # Captura evdev (O_NOFOLLOW + fstat major 13 + RAII) e udev hotplug
    ├── xkb.rs                # Decodificador libxkbcommon + Compose (dead keys) + sync de LEDs
    ├── pam.rs                # Wrapper FFI auditado sobre libpam
    └── audit.rs              # Registro seguro via syslog (LOG_AUTH)
```

---

## Inspiração e Referência

O `wtrlock` é uma implementação independente (*clean-room*) inspirada na ideia do [`xtrlock`](https://tracker.debian.org/pkg/xtrlock) (criado originalmente por Ian Jackson e empacotado no Debian sob a licença **GNU General Public License v2 ou posterior — GPL-2.0-or-later**). Nenhum código-fonte do `xtrlock` é reutilizado neste projeto.

---

## Licença

Distribuído sob a **Licença MIT**. Veja [LICENSE](LICENSE) para mais detalhes.
