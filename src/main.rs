use clap::Parser;
use log_security_monitor::{scan_content, Matcher, MonitorConfig};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "log-security-monitor", about = "Tail logs and alert on security regex patterns")]
struct Args {
    /// Log file to monitor
    #[arg(short, long)]
    file: PathBuf,

    /// JSON file with regex patterns
    #[arg(short, long, default_value = "patterns.json")]
    config: PathBuf,

    /// Read existing content then follow appended lines
    #[arg(long, default_value_t = true)]
    follow: bool,
}

fn load_config(path: &PathBuf) -> Result<MonitorConfig, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

fn emit_alert(event: &log_security_monitor::MatchEvent, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "[ALERT] severity={} rule={} line={} text={}",
        event.severity, event.rule, event.line_number, event.line
    )
}

fn main() {
    let args = Args::parse();

    let config = load_config(&args.config).unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });

    let matcher = Matcher::from_config(&config).unwrap_or_else(|e| {
        eprintln!("matcher error: {e}");
        std::process::exit(2);
    });

    let content = fs::read_to_string(&args.file).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {e}", args.file.display());
        std::process::exit(1);
    });

    let mut stdout = io::stdout().lock();
    for event in scan_content(&content, &matcher) {
        emit_alert(&event, &mut stdout).expect("write alert");
    }

    if !args.follow {
        return;
    }

    // Simple tail-follow: poll for appended bytes (good enough for portfolio demo)
    let mut last_len = content.len();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let updated = match fs::read_to_string(&args.file) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if updated.len() <= last_len {
            continue;
        }
        let delta = &updated[last_len..];
        last_len = updated.len();
        let base_line = updated[..last_len - delta.len()].lines().count();
        for (offset, line) in delta.lines().enumerate() {
            for event in matcher.scan_line(line, base_line + offset + 1) {
                emit_alert(&event, &mut stdout).expect("write alert");
            }
        }
    }
}
