use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(name = "execsnoopctl")]
#[command(about = "CLI tool to query execsnoopd")]
struct Args {
    #[arg(long, default_value = "/run/execsnoopd.sock")]
    socket: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Parser)]
enum Commands {
    List,
    Dep {
        pid: i32,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let stream = UnixStream::connect(&args.socket).await?;
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let command = match args.command {
        Commands::List => "list".to_string(),
        Commands::Dep { pid } => format!("dep {}", pid),
    };

    writer.write_all(command.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    if let Some(line) = lines.next_line().await? {
        let response: serde_json::Value = serde_json::from_str(&line)?;
        if response["success"].as_bool().unwrap_or(false) {
            if let Some(data) = response.get("data") {
                println!("{}", serde_json::to_string_pretty(data)?);
            }
        } else if let Some(error) = response.get("error") {
            eprintln!("Error: {}", error);
        }
    }

    Ok(())
}
