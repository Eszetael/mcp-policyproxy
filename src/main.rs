#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use mcp_policyproxy::{
    audit::AuditLog, config::Config, lockfile::Lockfile, protocol, proxy::Proxy,
    upstream::UpstreamManager, wrap,
};
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tracing_subscriber::fmt::writer::MakeWriterExt;

#[derive(Parser)]
#[command(
    name = "mcp-policyproxy",
    version,
    about = "Fail-closed local MCP policy proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP stdio proxy.
    Run {
        #[arg(long, default_value = "policy.yaml")]
        config: PathBuf,
    },
    /// Wrap or restore an IDE JSON config.
    Wrap {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "policy.yaml")]
        policy: PathBuf,
        #[arg(long, default_value = "policy.env.json")]
        env_file: PathBuf,
        #[arg(long)]
        unwrap: bool,
    },
    /// Create a lockfile from the currently reachable tool catalog.
    Lock {
        #[command(subcommand)]
        command: LockCommand,
    },
    /// Summarize audit.jsonl.
    Stats {
        #[arg(long, default_value = "audit.jsonl")]
        audit: PathBuf,
    },
}

#[derive(Subcommand)]
enum LockCommand {
    Init {
        #[arg(long, default_value = "policy.yaml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(io::stderr.with_max_level(tracing::Level::TRACE))
        .init();
    std::panic::set_hook(Box::new(|info| eprintln!("mcp-policyproxy panic: {info}")));
    match run_cli(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mcp-policyproxy: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Run { config } => run_proxy(config).await,
        Command::Wrap {
            file,
            policy,
            env_file,
            unwrap: do_unwrap,
        } => {
            if do_unwrap {
                wrap::unwrap(&file)?;
            } else {
                let result = wrap::wrap(&file, &policy, &env_file)?;
                eprintln!(
                    "wrote policy to {}; secrets to {}",
                    result.policy_path.display(),
                    result.env_file.display()
                );
                for server in result.skipped_oauth {
                    eprintln!("skipped IDE-managed OAuth server {server}");
                }
            }
            Ok(())
        }
        Command::Lock {
            command: LockCommand::Init { config },
        } => lock_init(config).await,
        Command::Stats { audit } => {
            let stats = AuditLog::new(audit).stats()?;
            println!("Total calls: {}", stats.total_calls);
            println!("Blocked calls: {}", stats.blocked_calls);
            println!("Secrets redacted: {}", stats.secrets_redacted);
            println!("Upfront Context Saved: {}", stats.upfront_context_saved);
            println!("Net Tokens Saved: {}", stats.net_tokens_saved);
            Ok(())
        }
    }
}

async fn run_proxy(config_path: PathBuf) -> Result<(), String> {
    let mut config = Config::from_path(&config_path)?;
    if config.lockfile.path.is_relative() {
        let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
        config.lockfile.path = parent.join(&config.lockfile.path);
    }
    let lockfile = Lockfile::load(&config.lockfile.path)?;
    if lockfile.version != 1 {
        return Err("unsupported lockfile version".into());
    }
    for (server, server_config) in &config.servers {
        if server_config.transport == "stdio"
            && lockfile.commands.get(server) != Some(&server_config.cmd)
        {
            return Err(format!("lockfile command pin mismatch for {server}"));
        }
    }
    let proxy = Proxy::new(config, lockfile, config_path);
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let mut input = BufReader::new(stdin);
    let mut output = tokio::io::BufWriter::new(stdout);
    loop {
        let line = match mcp_policyproxy::transport::stdio::read_bounded_line(
            &mut input,
            proxy.config.defaults.max_frame_bytes,
        )
        .await
        {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                write_json_line(
                    &mut output,
                    &protocol::error_response(
                        Value::Null,
                        -32700,
                        "frame exceeds configured limit",
                    ),
                )
                .await?;
                continue;
            }
        };
        let message: Value = match serde_json::from_slice(&line) {
            Ok(value) => value,
            Err(_) => {
                write_json_line(
                    &mut output,
                    &protocol::error_response(Value::Null, -32700, "parse error"),
                )
                .await?;
                continue;
            }
        };
        if let Some(response) = proxy.handle(message).await {
            write_json_line(&mut output, &response).await?;
        }
    }
    output.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn write_json_line<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    writer.write_all(&bytes).await.map_err(|e| e.to_string())?;
    writer.write_all(b"\n").await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

async fn lock_init(config_path: PathBuf) -> Result<(), String> {
    let mut config = Config::from_path(&config_path)?;
    let lock_path = if config.lockfile.path.is_relative() {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&config.lockfile.path)
    } else {
        config.lockfile.path.clone()
    };
    let upstreams = UpstreamManager::default();
    let mut lockfile = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    for (server, server_config) in &config.servers {
        let response = upstreams
            .call(server, server_config, "tools/list", json!({}), json!(1))
            .await?;
        if let Some(tools) = response.pointer("/result/tools").and_then(Value::as_array) {
            for tool in tools {
                for warning in mcp_policyproxy::lockfile::suspicious_patterns(tool) {
                    eprintln!(
                        "warning: {server}/{} {warning}",
                        tool["name"].as_str().unwrap_or("?")
                    );
                }
                lockfile.pin_tool(server, tool)?;
            }
        }
        if !server_config.cmd.is_empty() {
            let pinned = server_config
                .cmd
                .iter()
                .any(|arg| arg.contains('@') && !arg.starts_with('@'));
            if !pinned
                && server_config
                    .cmd
                    .iter()
                    .any(|arg| arg == "npx" || arg == "uvx")
            {
                eprintln!("warning: {server} uses unpinned npx/uvx command");
            }
            lockfile
                .commands
                .insert(server.clone(), server_config.cmd.clone());
        }
    }
    lockfile.write(&lock_path)?;
    config.lockfile.path = lock_path;
    eprintln!(
        "lockfile initialized with {} pinned tools",
        lockfile.tools.len()
    );
    Ok(())
}
