//! Graphical terminal banner modeled after the Distill icon (`[••• | >___] distill.`).
use distill_core::PRODUCT_VERSION;
use std::io::IsTerminal;

pub const PLAIN: &str = "\
╭──────────────╮      ██  ██           ██   ██  ██  ██
│ • • •        │      ██               ██       ██  ██
├──────────────┤  ██████  ██  ██████  █████ ██  ██  ██
│              │ ██   ██  ██  ██▄▄    ██    ██  ██  ██
│  ❯ ━━ ━━ ━━  │ ██   ██  ██   ▀▀██   ██    ██  ██  ██
│              │  ██████  ██  █████    ████ ██  ██  ██  ▄
╰──────────────╯";

pub fn render() -> String {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    if !color {
        return format!(
            "{PLAIN}\n  distill. v{PRODUCT_VERSION} — Pre-execution command safety for Antigravity, Codex & Claude\n"
        );
    }
    let reset = "\x1b[0m";
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let cyan = "\x1b[36m";
    let white = "\x1b[97m";
    let red = "\x1b[31m";
    let yellow = "\x1b[33m";
    let green = "\x1b[32m";
    format!(
        "\
{cyan}╭──────────────╮{reset}      {bold}{white}██  ██           ██   ██  ██  ██{reset}
{cyan}│{reset} {red}•{reset} {yellow}•{reset} {green}•{reset}        {cyan}│{reset}      {bold}{white}██               ██       ██  ██{reset}
{cyan}├──────────────┤{reset}  {bold}{white}██████  ██  ██████  █████ ██  ██  ██{reset}
{cyan}│{reset}              {cyan}│{reset} {bold}{white}██   ██  ██  ██▄▄    ██    ██  ██  ██{reset}
{cyan}│{reset}  {bold}{cyan}❯{reset} {white}━━ ━━ ━━{reset}  {cyan}│{reset} {bold}{white}██   ██  ██   ▀▀██   ██    ██  ██  ██{reset}
{cyan}│{reset}              {cyan}│{reset}  {bold}{white}██████  ██  █████    ████ ██  ██  ██{reset}  {bold}{cyan}▄{reset}
{cyan}╰──────────────╯{reset}
  {bold}{white}distill.{reset} {dim}v{PRODUCT_VERSION} — Pre-execution command safety for Antigravity, Codex & Claude{reset}
"
    )
}

pub fn print_welcome() {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    println!("{}", render());
    if color {
        println!("\x1b[1mQuick start:\x1b[0m");
        println!(
            "  \x1b[36mdistill setup\x1b[0m                        Connect Antigravity, Codex & Claude hooks"
        );
        println!(
            "  \x1b[36mdistill analyze -c \"rm -rf /\" --human\x1b[0m Analyze a shell command locally"
        );
        println!(
            "  \x1b[36mdistill doctor\x1b[0m                       Inspect installation and hook health"
        );
        println!(
            "  \x1b[36mdistill --help\x1b[0m                       Show all commands and options"
        );
    } else {
        println!("Quick start:");
        println!(
            "  distill setup                        Connect Antigravity, Codex & Claude hooks"
        );
        println!("  distill analyze -c \"rm -rf /\" --human Analyze a shell command locally");
        println!("  distill doctor                       Inspect installation and hook health");
        println!("  distill --help                       Show all commands and options");
    }
}
