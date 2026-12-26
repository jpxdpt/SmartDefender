//! Finite, local, non-production demonstrator. Only starts fixed subcommands of
//! this executable, uses its own temporary directory and loopback endpoints.
//! The watcher observes only benign files created by this demonstrator.
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tempfile::TempDir;
type Error = Box<dyn std::error::Error>;
const ENDPOINT: &str = "LAB-AGENTE-01";
const ORG: &str = "lab-live";
const BURST_AFTER: Duration = Duration::from_secs(15);
const READY_TIMEOUT: Duration = Duration::from_secs(10);

fn token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "não foi possível gerar uma credencial aleatória")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn digest(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}
fn new_file(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(contents)?;
    Ok(())
}
fn path_arg(path: &Path) -> Result<String, Error> {
    Ok(path
        .to_str()
        .ok_or("caminho temporário não representável em UTF-8")?
        .to_owned())
}
fn private_temp() -> Result<TempDir, Error> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("defender-live-lab-").rand_bytes(24);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir()?;
    Ok(dir)
}
fn parse_port(line: &str, prefix: &str) -> Result<u16, Error> {
    let addr = line
        .strip_prefix(prefix)
        .ok_or("resposta de arranque inesperada")?
        .split_whitespace()
        .next()
        .ok_or("endereço ausente")?;
    let socket: SocketAddr = addr.parse()?;
    if socket.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) || socket.port() == 0 {
        return Err("endereço não é loopback IPv4 válido".into());
    }
    Ok(socket.port())
}
struct ManagedChild {
    name: &'static str,
    child: Child,
    drain: Option<JoinHandle<()>>,
}
struct Lab {
    children: Vec<ManagedChild>,
    temp: Option<TempDir>,
    exe: PathBuf,
    cancelled: Arc<AtomicBool>,
}
impl Lab {
    fn new(cancelled: Arc<AtomicBool>) -> Result<Self, Error> {
        Ok(Self {
            children: Vec::new(),
            temp: Some(private_temp()?),
            exe: std::env::current_exe()?,
            cancelled,
        })
    }
    fn directory(&self) -> &Path {
        self.temp.as_ref().expect("lab exists").path()
    }
    fn spawn(
        &mut self,
        name: &'static str,
        args: &[String],
        ready: Option<&str>,
        sender_token: Option<&str>,
    ) -> Result<Option<String>, Error> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err("laboratório interrompido".into());
        }
        let mut command = Command::new(&self.exe);
        command
            .args(args)
            .current_dir(self.directory())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .env_remove("DEFENDER_LAB_TOKEN");
        if let Some(token) = sender_token {
            command.env("DEFENDER_LAB_TOKEN", token);
        }
        if ready.is_some() {
            command.stderr(Stdio::piped());
        } else {
            command.stderr(Stdio::null());
        }
        let mut child = command.spawn()?;
        let (receiver, drain) = if ready.is_some() {
            // Child stderr is bounded during readiness and drained afterwards.
            let Some(stderr) = child.stderr.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err("canal de arranque indisponível".into());
            };
            let (tx, rx) = mpsc::sync_channel(1);
            let thread = thread::Builder::new()
                .name("defender-lab-stderr".into())
                .spawn(move || {
                    let mut reader = BufReader::new(stderr);
                    let mut line = Vec::new();
                    let result = crate::ingest::read_record(&mut reader, &mut line, 4096)
                        .map_err(|_| ())
                        .and_then(|ok| {
                            if ok {
                                String::from_utf8(line).map_err(|_| ())
                            } else {
                                Err(())
                            }
                        });
                    let _ = tx.send(result);
                    let _ = io::copy(&mut reader, &mut io::sink());
                });
            let thread = match thread {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            };
            (Some(rx), Some(thread))
        } else {
            (None, None)
        };
        self.children.push(ManagedChild { name, child, drain });
        if let (Some(rx), Some(prefix)) = (receiver, ready) {
            let deadline = Instant::now() + READY_TIMEOUT;
            loop {
                if self.cancelled.load(Ordering::Relaxed) {
                    return Err("laboratório interrompido".into());
                }
                if Instant::now() >= deadline {
                    return Err(format!("{name}: tempo de arranque excedido").into());
                }
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(Ok(line)) if line.starts_with(prefix) => {
                        return Ok(Some(line.trim().to_owned()));
                    }
                    Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(format!("{name}: arranque falhou").into());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }
        Ok(None)
    }
    fn poll(&mut self) -> Result<(), Error> {
        for child in &mut self.children {
            if let Some(status) = child.child.try_wait()? {
                return Err(format!(
                    "{} terminou antes do fim do laboratório ({status})",
                    child.name
                )
                .into());
            }
        }
        Ok(())
    }
    fn stop(&mut self) -> Result<(), Error> {
        let mut failure = false;
        for managed in self.children.iter_mut().rev() {
            let stopped = match managed.child.try_wait() {
                Ok(Some(_)) => true,
                Ok(None) => {
                    if managed.child.kill().is_ok() {
                        managed.child.wait().is_ok()
                    } else {
                        matches!(managed.child.try_wait(), Ok(Some(_)))
                    }
                }
                Err(_) => false,
            };
            if stopped {
                if let Some(handle) = managed.drain.take() {
                    let _ = handle.join();
                }
            } else {
                failure = true;
            }
        }
        if failure {
            return Err(
                "não foi possível confirmar o encerramento de todos os componentes do laboratório"
                    .into(),
            );
        }
        self.children.clear();
        Ok(())
    }
    fn cleanup(&mut self) -> Result<(), Error> {
        if let Err(error) = self.stop() {
            // Do not remove the directory while an owned child may still use it.
            if let Some(temp) = self.temp.take() {
                let _ = temp.keep();
            }
            return Err(error);
        }
        if let Some(temp) = self.temp.take() {
            temp.close()?;
        }
        Ok(())
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("Laboratório: falha no encerramento: {error}");
        }
    }
}
fn run_inner(lab: &mut Lab, seconds: u64, local_model: Option<(&str, u16)>) -> Result<(), Error> {
    let base = lab.directory().to_path_buf();
    let watch = base.join("watch");
    let dbs = base.join("dbs");
    fs::create_dir(&watch)?;
    fs::create_dir(&dbs)?;
    let queue = base.join("queue.db");
    let enroll = base.join("enrollment.json");
    let operators = base.join("operators.json");
    let rules = base.join("rules.yaml");
    let collector_token = token()?;
    let enrollment = json!({"organizations":[{"id":ORG,"endpoints":[{"id":ENDPOINT,"token_sha256":digest(&collector_token)}]}]});
    new_file(&enroll, serde_json::to_string(&enrollment)?.as_bytes())?;
    let mut credentials = Vec::new();
    let mut records = Vec::new();
    for role in ["viewer", "analyst", "approver", "responder"] {
        let token = token()?;
        records.push(json!({"id":format!("demo-{role}"),"organization":ORG,"role":role,"token_sha256":digest(&token)}));
        credentials.push((role, token));
    }
    new_file(
        &operators,
        serde_json::to_string(&json!({"operators":records}))?.as_bytes(),
    )?;
    new_file(&rules, include_bytes!("../examples/live-lab-rules.yaml"))?;
    let collector_ready = lab
        .spawn(
            "collector",
            &[
                "serve-collector-lab".into(),
                path_arg(&dbs)?,
                path_arg(&enroll)?,
                path_arg(&rules)?,
                "0".into(),
            ],
            Some("Collector multi-org LAB: http://"),
            None,
        )?
        .ok_or("collector sem resposta de arranque")?;
    let collector_port = parse_port(&collector_ready, "Collector multi-org LAB: http://")?;
    let mut dashboard_args = vec![
        "serve-operators-lab".into(),
        path_arg(&dbs)?,
        path_arg(&operators)?,
        "0".into(),
    ];
    if let Some((model, port)) = local_model {
        dashboard_args[0] = "serve-operators-ai-lab".into();
        dashboard_args.push(model.into());
        dashboard_args.push(port.to_string());
    }
    let dashboard_ready = lab
        .spawn(
            "painel",
            &dashboard_args,
            Some("Painel de operadores LAB: http://"),
            None,
        )?
        .ok_or("painel sem resposta de arranque")?;
    let dashboard_port = parse_port(&dashboard_ready, "Painel de operadores LAB: http://")?;
    if local_model.is_some_and(|(_, port)| port == dashboard_port || port == collector_port) {
        return Err("porta do modelo coincide com porta do laboratório".into());
    }
    // Children have a slightly larger finite limit; the parent stops them at
    // the advertised deadline even if model work or initial startup is delayed.
    let child_seconds = (seconds + 15).to_string();
    lab.spawn(
        "captura",
        &[
            "queue-monitor-files".into(),
            ENDPOINT.into(),
            path_arg(&watch)?,
            child_seconds.clone(),
            path_arg(&queue)?,
        ],
        Some("Observação de pasta ativa"),
        None,
    )?;
    lab.spawn(
        "envio",
        &[
            "queue-run-local".into(),
            path_arg(&queue)?,
            collector_port.to_string(),
            child_seconds,
        ],
        None,
        Some(&collector_token),
    )?;
    let start = Instant::now();
    lab.poll()?;
    println!("Laboratório Defender: http://127.0.0.1:{dashboard_port}");
    println!("Tokens efémeros (só neste terminal; não partilhar):");
    for (role, token) in credentials {
        println!("{role}: {token}");
    }
    println!("1. Abra o endereço local acima num navegador desta VM.");
    println!("2. Use o token analyst para investigar; viewer permite apenas consultar.");
    println!(
        "3. Acompanhe os eventos, abra o alerta e reveja as evidências. A resposta é virtual."
    );
    println!("Atividade benigna começa em 15 segundos. Ctrl+C termina; duração: {seconds} s.");
    io::stdout().flush()?;
    let mut burst = false;
    while start.elapsed() < Duration::from_secs(seconds) {
        if lab.cancelled.load(Ordering::Relaxed) {
            break;
        }
        lab.poll()?;
        if !burst && start.elapsed() >= BURST_AFTER {
            burst = true;
            for i in 1..=12 {
                if lab.cancelled.load(Ordering::Relaxed) {
                    break;
                }
                new_file(
                    &watch.join(format!("benign-{i}.txt")),
                    b"Ficheiro inofensivo de laboratorio.\n",
                )?;
                thread::sleep(Duration::from_millis(80));
            }
            println!("Atividade benigna criada; o alerta depende da recolha e regra reais.");
            io::stdout().flush()?;
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
pub fn run(seconds: u64, local_model: Option<(&str, u16)>) -> Result<(), Error> {
    if !(30..=600).contains(&seconds) {
        return Err("duração do laboratório: 30 a 600 segundos".into());
    }
    if local_model.is_some_and(|(m, p)| {
        p == 0 || m.trim().is_empty() || m.len() > 128 || m.chars().any(|c| c.is_control())
    }) {
        return Err("modelo/porta do laboratório inválidos".into());
    }
    // Do not silently override an externally configured rule-signing policy.
    if [
        "DEFENDER_RULE_VERIFY_KEY",
        "DEFENDER_POLICY_STATE",
        "DEFENDER_POLICY_SCOPE",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        return Err("este laboratório usa uma regra embebida de teste; usar ambiente de laboratório separado, sem alterar a política de produção".into());
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    ctrlc::try_set_handler(move || flag.store(true, Ordering::Relaxed))?;
    let mut lab = Lab::new(cancelled.clone())?;
    let result = run_inner(&mut lab, seconds, local_model);
    lab.cleanup()?;
    if !cancelled.load(Ordering::Relaxed) {
        result?;
    }
    println!("Laboratório encerrado; pasta temporária removida.");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readiness_only_accepts_actual_loopback_port() {
        assert_eq!(
            parse_port(
                "Collector multi-org LAB: http://127.0.0.1:12345 (loopback only)",
                "Collector multi-org LAB: http://"
            )
            .unwrap(),
            12345
        );
        assert!(
            parse_port(
                "Collector multi-org LAB: http://0.0.0.0:12345",
                "Collector multi-org LAB: http://"
            )
            .is_err()
        );
        assert!(
            parse_port(
                "Collector multi-org LAB: http://127.0.0.1:0",
                "Collector multi-org LAB: http://"
            )
            .is_err()
        );
        assert!(parse_port("wrong", "Collector multi-org LAB: http://").is_err());
    }
    #[test]
    fn tokens_and_temp_are_bounded_and_cleanup() {
        let a = token().unwrap();
        let b = token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, b);
        let temp = private_temp().unwrap();
        let path = temp.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        new_file(&path.join("test"), b"benign").unwrap();
        assert!(new_file(&path.join("test"), b"not overwritten").is_err());
        temp.close().unwrap();
        assert!(!path.exists());
    }
}
