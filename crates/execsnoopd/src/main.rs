use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use execsnoop_rs::{Event, ExecsnoopSkelBuilder};
use jiff::Zoned;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::PerfBufferBuilder;
use papaya::HashMap as PapayaMap;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

#[derive(Parser)]
#[command(name = "execsnoopd")]
#[command(about = "A json-lines logging daemon for execsnoop")]
struct Args {
    #[arg(long, value_name = "FILE")]
    user_file: Option<PathBuf>,

    #[arg(long, default_value = "/run/execsnoopd.sock")]
    socket: PathBuf,
}

#[derive(Clone, Serialize)]
struct LogEntry {
    timestamp: String,
    pid: i32,
    ppid: i32,
    uid: u32,
    gid: u32,
    comm: String,
    args: String,
}

struct ProcessInfo {
    ppid: i32,
    comm: String,
    args: String,
}

struct DaemonState {
    processes: Arc<PapayaMap<u32, Arc<PapayaMap<i32, ProcessInfo>>>>,
    log_file: Option<File>,
}

impl DaemonState {
    fn new(log_file: Option<File>) -> Self {
        Self {
            processes: Arc::new(PapayaMap::new()),
            log_file,
        }
    }

    fn record_event(&mut self, event: &Event) {
        let entry = LogEntry {
            timestamp: Zoned::now().to_string(),
            pid: event.pid,
            ppid: event.ppid,
            uid: event.uid,
            gid: event.gid,
            comm: event.comm_str().to_string(),
            args: event.args_str().to_string(),
        };

        let uid_map = self
            .processes
            .pin()
            .get_or_insert_with(event.uid, || Arc::new(PapayaMap::new()))
            .clone();

        uid_map.pin().insert(
            event.pid,
            ProcessInfo {
                ppid: event.ppid,
                comm: entry.comm.clone(),
                args: entry.args.clone(),
            },
        );

        if let Some(ref mut file) = self.log_file {
            if let Ok(line) = serde_json::to_string(&entry) {
                let _ = writeln!(file, "{}", line);
                let _ = file.flush();
            }
        }
    }

    fn list_processes(&self, uid: u32) -> Vec<(i32, i32, String, String)> {
        let processes = self.processes.pin();
        if let Some(uid_map) = processes.get(&uid) {
            let uid_map = uid_map.pin();
            uid_map
                .iter()
                .map(|(pid, info)| (*pid, info.ppid, info.comm.clone(), info.args.clone()))
                .collect()
        } else {
            Vec::new()
        }
    }

    fn get_parent(&self, uid: u32, pid: i32) -> Option<i32> {
        let processes = self.processes.pin();
        processes.get(&uid).and_then(|uid_map| {
            uid_map.pin().get(&pid).map(|info| info.ppid)
        })
    }

    fn get_dependencies(&self, uid: u32, pid: i32) -> Vec<i32> {
        let mut deps = Vec::new();
        let mut current_pid = pid;
        let mut seen = HashSet::new();

        let processes = self.processes.pin();
        if let Some(uid_map) = processes.get(&uid) {
            let uid_map = uid_map.pin();
            while let Some(info) = uid_map.get(&current_pid) {
                if seen.contains(&info.ppid) || info.ppid == 0 || info.ppid == current_pid {
                    break;
                }
                seen.insert(info.ppid);
                deps.push(info.ppid);
                current_pid = info.ppid;
            }
        }
        deps
    }
}

#[derive(Serialize)]
struct Response {
    success: bool,
    data: Option<serde_json::Value>,
    error: Option<String>,
}

fn get_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut len,
        )
    };

    if ret == 0 {
        Ok(cred.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn handle_client(mut stream: UnixStream, state: Arc<Mutex<DaemonState>>) -> Result<()> {
    let uid = get_peer_uid(&stream)?;
    let (reader, mut writer) = stream.split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        let parts: Vec<&str> = line.split_whitespace().collect();

        let response = match parts.first().copied() {
            Some("list") => {
                let state = state.lock().await;
                let processes = state.list_processes(uid);
                Response {
                    success: true,
                    data: Some(serde_json::to_value(&processes)?),
                    error: None,
                }
            }
            Some("dep") => {
                let pid: i32 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);

                if pid == 0 {
                    Response {
                        success: false,
                        data: None,
                        error: Some("pid required".to_string()),
                    }
                } else {
                    let state = state.lock().await;
                    let deps = state.get_dependencies(uid, pid);
                    Response {
                        success: true,
                        data: Some(serde_json::to_value(&deps)?),
                        error: None,
                    }
                }
            }
            Some("parent") => {
                let pid: i32 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);

                if pid == 0 {
                    Response {
                        success: false,
                        data: None,
                        error: Some("pid required".to_string()),
                    }
                } else {
                    let state = state.lock().await;
                    match state.get_parent(uid, pid) {
                        Some(ppid) => Response {
                            success: true,
                            data: Some(serde_json::json!({"ppid": ppid})),
                            error: None,
                        },
                        None => Response {
                            success: false,
                            data: None,
                            error: Some("process not found".to_string()),
                        },
                    }
                }
            }
            _ => Response {
                success: false,
                data: None,
                error: Some(format!("unknown command: {}", line)),
            },
        };

        let json = serde_json::to_string(&response)?;
        writer.write_all(json.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }

    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let log_file = if let Some(ref path) = args.user_file {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Some(OpenOptions::new().create(true).append(true).open(path)?)
    } else {
        None
    };

    let state = Arc::new(Mutex::new(DaemonState::new(log_file)));

    if let Some(parent) = args.socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if args.socket.exists() {
        std::fs::remove_file(&args.socket)?;
    }

    let listener = UnixListener::bind(&args.socket)?;
    std::fs::set_permissions(&args.socket, std::fs::Permissions::from_mode(0o666))?;

    tracing::info!("Listening on {:?}", args.socket);

    let state_clone = state.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let state = state_clone.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client(stream, state).await {
                            tracing::error!("client error: {}", e);
                        }
                    });
                }
                Err(e) => {
                    tracing::error!("accept error: {}", e);
                }
            }
        }
    });

    let skel_builder = ExecsnoopSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let open_skel = skel_builder.open(&mut open_object)?;
    let mut skel = open_skel.load()?;
    skel.attach()?;

    tracing::info!("Tracing exec() calls.");

    let state_clone = state.clone();
    let perf = PerfBufferBuilder::new(&skel.maps.events)
        .sample_cb(move |_cpu, data| {
            let mut event = Event::default();
            if plain::copy_from_bytes(&mut event, data).is_ok() {
                let mut state = state_clone.blocking_lock();
                state.record_event(&event);
            }
        })
        .build()?;

    loop {
        perf.poll(Duration::from_millis(100))?;
    }
}
