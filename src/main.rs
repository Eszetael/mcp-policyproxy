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
use tokio::{
    io::{AsyncWriteExt, BufReader},
    sync::mpsc,
};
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
        #[arg(
            long,
            required_unless_present_any = ["cursor", "claude_code", "claude_desktop"],
            conflicts_with_all = ["cursor", "claude_code", "claude_desktop"]
        )]
        file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["file", "claude_code", "claude_desktop"])]
        cursor: bool,
        #[arg(long, conflicts_with_all = ["file", "cursor", "claude_desktop"])]
        claude_code: bool,
        #[arg(long, conflicts_with_all = ["file", "cursor", "claude_code"])]
        claude_desktop: bool,
        #[arg(long, default_value = "policy.yaml")]
        policy: PathBuf,
        #[arg(long, default_value = "policy.env.json")]
        env_file: PathBuf,
        #[arg(long)]
        unwrap: bool,
    },
    /// Restore a previously wrapped IDE JSON config (alias for `wrap --unwrap`).
    Unwrap {
        #[arg(
            long,
            required_unless_present_any = ["cursor", "claude_code", "claude_desktop"],
            conflicts_with_all = ["cursor", "claude_code", "claude_desktop"]
        )]
        file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["file", "claude_code", "claude_desktop"])]
        cursor: bool,
        #[arg(long, conflicts_with_all = ["file", "cursor", "claude_desktop"])]
        claude_code: bool,
        #[arg(long, conflicts_with_all = ["file", "cursor", "claude_code"])]
        claude_desktop: bool,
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
            cursor,
            claude_code,
            claude_desktop,
            policy,
            env_file,
            unwrap: do_unwrap,
        } => {
            let file = wrap::resolve_client_path(file, cursor, claude_code, claude_desktop)?;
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
                for warning in result.warnings {
                    eprintln!("warning: {warning}");
                }
                eprintln!(
                    "next: run mcp-policyproxy lock init --config {}",
                    result.policy_path.display()
                );
            }
            Ok(())
        }
        Command::Lock {
            command: LockCommand::Init { config },
        } => lock_init(config).await,
        Command::Unwrap {
            file,
            cursor,
            claude_code,
            claude_desktop,
        } => {
            let file = wrap::resolve_client_path(file, cursor, claude_code, claude_desktop)?;
            wrap::unwrap(&file)?;
            Ok(())
        }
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
    let mut proxy = Proxy::new(config, lockfile, config_path);
    let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel::<Value>();
    let client_rpc = mcp_policyproxy::client::ClientRpc::new(outgoing_tx.clone());
    proxy.client_rpc = Some(client_rpc.clone());
    let (incoming_tx, mut incoming_rx) = mpsc::channel::<Value>(32);
    let input_rpc = client_rpc.clone();
    let input_tx = incoming_tx.clone();
    // Keep no extra sender alive: when stdin reaches EOF the input task drops
    // its clone and the main loop must observe the closed channel and exit.
    drop(incoming_tx);
    let error_tx = outgoing_tx.clone();
    let max_frame_bytes = proxy.config.defaults.max_frame_bytes;
    let input_task = tokio::spawn(async move {
        let mut input = BufReader::new(tokio::io::stdin());
        loop {
            let line = match mcp_policyproxy::transport::stdio::read_bounded_line(
                &mut input,
                max_frame_bytes,
            )
            .await
            {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(_) => {
                    // Frame-cap/parse errors are protocol replies to the
                    // client: send them straight to the outgoing writer so
                    // they are not re-validated as client requests.
                    if error_tx
                        .send(protocol::error_response(
                            Value::Null,
                            -32700,
                            "frame exceeds configured limit",
                        ))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            };
            let message: Value = match serde_json::from_slice(&line) {
                Ok(value) => value,
                Err(_) => {
                    if error_tx
                        .send(protocol::error_response(Value::Null, -32700, "parse error"))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            };
            if input_rpc.dispatch_response(&message).await {
                continue;
            }
            if input_tx.send(message).await.is_err() {
                break;
            }
        }
    });

    let writer_task = tokio::spawn(async move {
        let mut output = tokio::io::BufWriter::new(tokio::io::stdout());
        while let Some(message) = outgoing_rx.recv().await {
            if write_json_line(&mut output, &message).await.is_err() {
                break;
            }
        }
    });

    let mut terminated = false;
    let mut termination = termination_stream();
    loop {
        tokio::select! {
            message = incoming_rx.recv() => {
                let Some(message) = message else {
                    break;
                };
                for response in proxy.handle(message).await {
                    if outgoing_tx.send(response).is_err() {
                        break;
                    }
                }
            }
            _ = termination_signal(&mut termination) => {
                tracing::info!("termination signal received; shutting down upstreams");
                terminated = true;
                break;
            }
        }
    }
    // Kill and reap every upstream child process group before exiting so
    // no zombie (or orphaned grandchild) processes are left behind.
    proxy.upstreams.shutdown().await;
    drop(proxy);
    drop(client_rpc);
    drop(outgoing_tx);
    // On a termination signal the stdin task may still be blocked reading;
    // abort it so shutdown never hangs. On clean EOF it has already finished.
    input_task.abort();
    let _ = input_task.await;
    let _ = writer_task.await;
    if terminated {
        // A signal can arrive while the blocking stdin reader is still open.
        // Tokio's runtime drop waits for that blocking read forever, so exit
        // explicitly after every upstream child has been killed and reaped.
        std::process::exit(0);
    }
    Ok(())
}

#[cfg(unix)]
type TermStream = Option<tokio::signal::unix::Signal>;

#[cfg(not(unix))]
struct TermStream;

#[cfg(unix)]
fn termination_stream() -> TermStream {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok()
}

#[cfg(not(unix))]
fn termination_stream() -> TermStream {
    TermStream
}

/// Register the SIGTERM/SIGINT stream ONCE (before the main loop) so no
/// signal can be lost in the gap between handler invocations.
async fn termination_signal(stream: &mut TermStream) {
    #[cfg(not(unix))]
    let _ = stream;
    #[cfg(unix)]
    match stream {
        Some(sigterm) => {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        None => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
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
    let mut upstreams = UpstreamManager::with_options(
        config.defaults.list_timeout_ms,
        config.defaults.call_timeout_ms,
        config.defaults.circuit_breaker.failures,
        config.defaults.circuit_breaker.cooldown_s,
    );
    upstreams.set_max_frame_bytes(config.defaults.max_frame_bytes);
    let mut lockfile = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    for (server, server_config) in &config.servers {
        let response = upstreams
            .call(server, server_config, "tools/list", json!({}), json!(1))
            .await?;
        let tools = response
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{server} tools/list returned no tools array"))?;
        for tool in tools {
            eprintln!(
                "lock init review: {server}/{}: {}",
                tool["name"].as_str().unwrap_or("?"),
                tool["description"].as_str().unwrap_or("")
            );
            for warning in mcp_policyproxy::lockfile::suspicious_patterns(tool) {
                eprintln!(
                    "warning: {server}/{} {warning}",
                    tool["name"].as_str().unwrap_or("?")
                );
            }
            lockfile.pin_tool(server, tool)?;
        }
        let instructions = upstreams.instructions(server).await.unwrap_or(Value::Null);
        if !instructions.is_null() {
            eprintln!("lock init review: {server} instructions: {instructions}");
        }
        lockfile.pin_surface(server, "instructions", &instructions)?;
        for method in ["prompts/list", "resources/list", "resources/templates/list"] {
            let surface = upstreams
                .call(server, server_config, method, json!({}), json!(2))
                .await?;
            let metadata = surface
                .get("result")
                .cloned()
                .unwrap_or_else(|| json!({"unsupported":true}));
            if !metadata.is_null() && metadata.get("unsupported").is_none() {
                eprintln!("lock init review: {server} {method}: {metadata}");
            }
            lockfile.pin_surface(server, method, &metadata)?;
        }
        if !server_config.cmd.is_empty() {
            if mcp_policyproxy::lockfile::command_is_unpinned(&server_config.cmd) {
                eprintln!(
                    "warning: {server} uses an unpinned npx/uvx command; pin an explicit @version"
                );
            }
            lockfile
                .commands
                .insert(server.clone(), server_config.cmd.clone());
        }
    }
    lockfile.write(&lock_path)?;
    upstreams.shutdown().await;
    config.lockfile.path = lock_path;
    eprintln!(
        "lockfile initialized with {} pinned tools",
        lockfile.tools.len()
    );
    Ok(())
}
