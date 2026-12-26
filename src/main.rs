use defender_detector::ingest::files::{FileProfile, watch_profile};
#[cfg(feature = "journal")]
use defender_detector::journal::Journal;
use defender_detector::{
    Detector, Event, Rule,
    ingest::{MAX_RECORD_BYTES, MAX_RULE_BYTES, MAX_XML_BYTES, normalize_windows_xml, read_record},
};
#[cfg(feature = "journal")]
use std::path::Path;
use std::{
    env,
    fs::File,
    io::{self, BufReader, Read, Write},
    process::ExitCode,
};

fn bounded_file(
    path: impl AsRef<std::path::Path>,
    maximum: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(format!("ficheiro excede limite de {maximum} bytes").into());
    }
    Ok(bytes)
}
fn load_rules(path: &str) -> Result<Vec<Rule>, Box<dyn std::error::Error>> {
    let bytes = bounded_file(path, MAX_RULE_BYTES)?;
    let state = env::var_os("DEFENDER_POLICY_STATE");
    let scope = env::var_os("DEFENDER_POLICY_SCOPE");
    if state.is_some() || scope.is_some() {
        #[cfg(not(feature = "journal"))]
        return Err("política versionada requer a feature journal".into());
        #[cfg(feature = "journal")]
        {
            let state = state.ok_or("define DEFENDER_POLICY_STATE")?;
            let scope = scope
                .ok_or("define DEFENDER_POLICY_SCOPE")?
                .into_string()
                .map_err(|_| "âmbito inválido")?;
            let key =
                env::var_os("DEFENDER_RULE_VERIFY_KEY").ok_or("define DEFENDER_RULE_VERIFY_KEY")?;
            let key = bounded_file(std::path::PathBuf::from(key), 256)?;
            let manifest = bounded_file(
                format!("{path}.policy.json"),
                defender_detector::signed_policy::MAX_MANIFEST_BYTES,
            )?;
            let sig = bounded_file(format!("{path}.policy.json.sig"), 256)?;
            let rules = defender_detector::signed_policy::load_accepted(
                Path::new(&state),
                &bytes,
                &manifest,
                &sig,
                &key,
                &scope,
            )?;
            eprintln!("Regras: política versionada aceite e assinatura Ed25519 verificada.");
            return Ok(rules);
        }
    }
    if let Some(key_path) = env::var_os("DEFENDER_RULE_VERIFY_KEY") {
        let public_key_hex = bounded_file(std::path::PathBuf::from(key_path), 256)?;
        let signature_hex = bounded_file(format!("{path}.sig"), 256)?;
        defender_detector::signed_rules::verify_rule_bytes(
            &bytes,
            &public_key_hex,
            &signature_hex,
        )?;
        eprintln!("Regras: assinatura Ed25519 verificada.");
    }
    Ok(serde_yaml::from_slice(&bytes)?)
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut output = io::BufWriter::new(io::stdout().lock());
    match args.as_slice() {
        [cmd] if cmd=="--version" || cmd=="version" => {
            serde_json::to_writer(&mut output,&serde_json::json!({
                "name":"defender-detector","version":env!("CARGO_PKG_VERSION"),
                "os":std::env::consts::OS,"arch":std::env::consts::ARCH,
                "mode":"observation_only_no_real_containment",
                "features":{"journal":cfg!(feature="journal"),"dashboard":cfg!(feature="dashboard"),"agent":cfg!(feature="agent"),"transport":cfg!(feature="transport"),"windows_event_log":cfg!(windows),"demo_lab":cfg!(feature="demo-lab")}
            }))?;writeln!(output)?;
        }
        #[cfg(feature="demo-lab")]
        [cmd,seconds] if cmd=="demo-lab" => {drop(output);return defender_detector::demo_lab::run(seconds.parse()?,None);}
        #[cfg(feature="demo-lab")]
        [cmd,seconds,model,port] if cmd=="demo-lab" => {drop(output);return defender_detector::demo_lab::run(seconds.parse()?,Some((model,port.parse()?)));}
        #[cfg(feature="journal")]
        [cmd,state,scope,rules,key] if cmd=="init-signed-policy"||cmd=="accept-signed-policy"||cmd=="verify-signed-policy" => {
            use defender_detector::signed_policy as policy;
            let bytes=bounded_file(rules,MAX_RULE_BYTES)?;
            let manifest=bounded_file(format!("{rules}.policy.json"),policy::MAX_MANIFEST_BYTES)?;
            let signature=bounded_file(format!("{rules}.policy.json.sig"),256)?;
            let key=bounded_file(key,256)?;
            let status=match cmd.as_str(){
              "init-signed-policy"=>policy::init(Path::new(state),&bytes,&manifest,&signature,&key,scope)?,
              "accept-signed-policy"=>policy::accept(Path::new(state),&bytes,&manifest,&signature,&key,scope)?,
              _=>{policy::load_accepted(Path::new(state),&bytes,&manifest,&signature,&key,scope)?;policy::verify(&bytes,&manifest,&signature,&key,scope)?}
            };
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        [cmd,rules,corpus] if cmd=="evaluate-corpus" => {
            let data=bounded_file(corpus,2*1024*1024)?;
            let corpus=serde_json::from_slice(&data)?;
            let report=defender_detector::evaluate::evaluate(load_rules(rules)?,corpus)?;
            serde_json::to_writer_pretty(&mut output,&report)?;writeln!(output)?;
        }
        [cmd,rules,events] if cmd=="replay" => {
            let mut detector=Detector::new(load_rules(rules)?)?;
            let mut input=BufReader::new(File::open(events)?);
            let mut line=Vec::new(); let mut number=0;
            while read_record(&mut input,&mut line,MAX_RECORD_BYTES)? {
                number+=1;
                if line.iter().all(u8::is_ascii_whitespace) {continue;}
                let event:Event=serde_json::from_slice(&line).map_err(|e|format!("linha {number}: {e}"))?;
                for alert in detector.process(event).map_err(|e|format!("linha {number}: {e}"))? {serde_json::to_writer(&mut output,&alert)?;writeln!(output)?;}
            }
            eprintln!("métricas: {}",serde_json::to_string(&detector.metrics())?);
        }
        #[cfg(feature = "journal")]
        [cmd,rules,events,db] if cmd=="replay-store" => {
            let mut journal=Journal::open(Path::new(db))?;
            let alerts=journal.replay(load_rules(rules)?,BufReader::new(File::open(events)?))?;
            for alert in alerts {serde_json::to_writer(&mut output,&alert)?;writeln!(output)?;}
        }
        #[cfg(feature = "journal")]
        [cmd,db] if cmd=="journal-capacity" => {
            serde_json::to_writer_pretty(&mut output,&Journal::open_read_only(Path::new(db))?.capacity()?)?;writeln!(output)?;
        }
        #[cfg(feature = "journal")]
        [cmd,db] if cmd=="alerts" => {
            if !Path::new(db).is_file() {return Err("journal não encontrado".into());}
            Journal::open_read_only(Path::new(db))?.visit_alerts(|line| {writeln!(output,"{line}")?;Ok(())})?;
        }
        [cmd,endpoint,xml] if cmd=="normalize-xml" => {
            let bytes=bounded_file(xml,MAX_XML_BYTES)?;
            let text=std::str::from_utf8(&bytes)?;
            serde_json::to_writer(&mut output,&normalize_windows_xml(text,endpoint)?)?;writeln!(output)?;
        }
        #[cfg(feature = "transport")]
        [cmd,queue,events] if cmd=="queue-add" => {let mut queue=defender_detector::spool::Spool::open(std::path::Path::new(queue))?;let inserted=queue.enqueue(File::open(events)?)?;writeln!(output,"{{\"queued\":{inserted}}}")?;}
        #[cfg(feature = "transport")]
        [cmd,queue] if cmd=="queue-status" => {let queue=defender_detector::spool::Spool::read_only(std::path::Path::new(queue))?;serde_json::to_writer(&mut output,&queue.status()?)?;writeln!(output)?;}
        #[cfg(feature = "transport")]
        [cmd,queue,port] if cmd=="queue-send-local" => {let token=env::var("DEFENDER_LAB_TOKEN").map_err(|_|"define DEFENDER_LAB_TOKEN")?;let mut queue=defender_detector::spool::Spool::open(std::path::Path::new(queue))?;let delivered=queue.send_local(port.parse()?,&token)?;writeln!(output,"{{\"acknowledged_events\":{delivered}}}")?;}
        #[cfg(feature = "transport")]
        [cmd,queue,port,seconds] if cmd=="queue-run-local" => {let token=env::var("DEFENDER_LAB_TOKEN").map_err(|_|"define DEFENDER_LAB_TOKEN")?;let mut queue=defender_detector::spool::Spool::open(std::path::Path::new(queue))?;let report=queue.run_local(port.parse()?,&token,seconds.parse()?)?;serde_json::to_writer(&mut output,&report)?;writeln!(output)?;}
        #[cfg(feature = "transport")]
        [cmd,queue,port,seconds,ca,cert,key] if cmd=="queue-run-mtls-local" => {let token=env::var("DEFENDER_LAB_TOKEN").map_err(|_|"define DEFENDER_LAB_TOKEN")?;let mut queue=defender_detector::spool::Spool::open(std::path::Path::new(queue))?;let report=queue.run_tls_local(port.parse()?,&token,seconds.parse()?,std::path::Path::new(ca),std::path::Path::new(cert),std::path::Path::new(key))?;serde_json::to_writer(&mut output,&report)?;writeln!(output)?;}
        #[cfg(feature = "dashboard")]
        [cmd,root,config,rules,port,cert,key,ca] if cmd=="serve-collector-mtls-lab" => { defender_detector::collector::serve_tls(Path::new(root),Path::new(config),load_rules(rules)?,port.parse()?,Path::new(cert),Path::new(key),Path::new(ca))?; }
        #[cfg(feature = "transport")]
        [cmd,queue,port,ca,cert,key] if cmd=="queue-send-mtls-local" => {let token=env::var("DEFENDER_LAB_TOKEN").map_err(|_|"define DEFENDER_LAB_TOKEN")?;let mut queue=defender_detector::spool::Spool::open(std::path::Path::new(queue))?;let delivered=queue.send_tls_local(port.parse()?,&token,std::path::Path::new(ca),std::path::Path::new(cert),std::path::Path::new(key))?;writeln!(output,"{{\"acknowledged_events\":{delivered}}}")?;}
        #[cfg(feature = "dashboard")]
        [cmd,root,config,rules,port] if cmd=="serve-collector-lab" => { defender_detector::collector::serve(Path::new(root),Path::new(config),load_rules(rules)?,port.parse()?)?; }
        #[cfg(feature = "dashboard")]
        [cmd,db,rules,endpoint,port] if cmd=="serve-lab" => { defender_detector::dashboard::serve_lab(Path::new(db).to_path_buf(),port.parse()?,endpoint.clone(),load_rules(rules)?)?; }
        #[cfg(all(feature="dashboard",feature="agent"))]
        [cmd,root,config,port,model,model_port] if cmd=="serve-operators-ai-lab" => {defender_detector::operators::serve_with_local_model(Path::new(root),Path::new(config),port.parse()?,model,model_port.parse()?)?;}
        #[cfg(all(feature="dashboard",feature="agent"))]
        [cmd,root,config,port] if cmd=="serve-operators-lab" => {defender_detector::operators::serve(Path::new(root),Path::new(config),port.parse()?)?;}
        #[cfg(all(feature="dashboard",feature="agent"))]
        [cmd,db,port] if cmd=="serve-review-lab" => { defender_detector::dashboard::serve_review_lab(Path::new(db).to_path_buf(),port.parse()?)?; }
        #[cfg(feature = "dashboard")]
        [cmd,db,port] if cmd=="serve" => { defender_detector::dashboard::serve(Path::new(db).to_path_buf(),port.parse()?)?; }
        #[cfg(feature = "agent")]
        [cmd,db,id] if cmd=="investigate-demo" => {
            let alert=Journal::open_read_only(Path::new(db))?.get_alert(id)?;
            serde_json::to_writer_pretty(&mut output,&defender_detector::investigator::demo_proposal(&alert)?)?;writeln!(output)?;
        }
        #[cfg(feature = "agent")]
        [cmd,db,id,model,port] if cmd=="investigate-agent-local" => {
            let journal=Journal::open_read_only(Path::new(db))?;
            let alert=journal.get_alert(id)?;
            serde_json::to_writer_pretty(&mut output,&defender_detector::investigator::local_agent(&journal,&alert,model,port.parse()?)?)?;writeln!(output)?;
        }
        #[cfg(feature = "agent")]
        [cmd,db,id,model,port] if cmd=="investigate-local-structured" => {
            let journal=Journal::open_read_only(Path::new(db))?;
            let alert=journal.get_alert(id)?;
            let evidence=journal.evidence_for_alert(&alert)?;
            serde_json::to_writer_pretty(&mut output,&defender_detector::investigator::local_structured(&alert,&evidence,model,port.parse()?)?)?;writeln!(output)?;
        }
        #[cfg(feature = "agent")]
        [cmd,db,id,model,port] if cmd=="investigate-local" => {
            let journal=Journal::open_read_only(Path::new(db))?;
            let alert=journal.get_alert(id)?;
            let evidence=journal.evidence_for_alert(&alert)?;
            serde_json::to_writer_pretty(&mut output,&defender_detector::investigator::local_model(&alert,&evidence,model,port.parse()?)?)?;writeln!(output)?;
        }
        #[cfg(feature = "transport")]
        [cmd,endpoint,directory,seconds,queue] if cmd=="queue-monitor-files-context" => {
            let status=defender_detector::capture_queue::monitor_files_context(endpoint,std::path::Path::new(directory),seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        #[cfg(feature = "transport")]
        [cmd,endpoint,directory,seconds,queue] if cmd=="queue-capture-files-context" => {
            let status=defender_detector::capture_queue::capture_files_context(endpoint,std::path::Path::new(directory),seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        #[cfg(feature = "transport")]
        [cmd,endpoint,directory,seconds,queue] if cmd=="queue-monitor-files" => {
            let status=defender_detector::capture_queue::monitor_files(endpoint,std::path::Path::new(directory),seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        #[cfg(feature = "transport")]
        [cmd,endpoint,directory,seconds,queue] if cmd=="queue-capture-files" => {
            let status=defender_detector::capture_queue::capture_files(endpoint,std::path::Path::new(directory),seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        #[cfg(all(windows,feature = "transport"))]
        [cmd,endpoint,channel,seconds,queue] if cmd=="queue-capture-resume" => {
            let status=defender_detector::capture_queue::capture_windows_resume(endpoint,channel,seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        #[cfg(all(windows,feature = "transport"))]
        [cmd,endpoint,channel,seconds,queue] if cmd=="queue-capture" => {
            let status=defender_detector::capture_queue::capture_windows(endpoint,channel,seconds.parse()?,std::path::Path::new(queue))?;
            serde_json::to_writer(&mut output,&status)?;writeln!(output)?;
        }
        [cmd,endpoint,directory,seconds] if cmd=="capture-files" || cmd=="capture-files-context" => {
            let profile = if cmd=="capture-files-context" { FileProfile::Context } else { FileProfile::Legacy };
            watch_profile(endpoint,std::path::Path::new(directory),seconds.parse()?,profile,|event| {
                serde_json::to_writer(&mut output,&event).map_err(|e|e.to_string())?;
                writeln!(output).and_then(|_|output.flush()).map_err(|e|e.to_string())
            })?;
        }
        [cmd,rules,endpoint,directory,seconds] if cmd=="watch-files" || cmd=="watch-files-context" => {
            let profile = if cmd=="watch-files-context" { FileProfile::Context } else { FileProfile::Legacy };
            let mut detector=Detector::new(load_rules(rules)?)?;
            watch_profile(endpoint,std::path::Path::new(directory),seconds.parse()?,profile,|event| {
                for alert in detector.process(event)? {
                    serde_json::to_writer(&mut output,&alert).map_err(|e|e.to_string())?;
                    writeln!(output).map_err(|e|e.to_string())?;
                }
                output.flush().map_err(|e|e.to_string())
            })?;
            eprintln!("métricas: {}",serde_json::to_string(&detector.metrics())?);
        }
        #[cfg(windows)]
        [cmd,endpoint,channel,seconds] if cmd=="capture" => {
            defender_detector::ingest::windows::subscribe(endpoint,channel,seconds.parse()?,|event| {
                serde_json::to_writer(&mut output,&event).map_err(|e|e.to_string())?;
                writeln!(output).and_then(|_|output.flush()).map_err(|e|e.to_string())
            })?;
        }
        #[cfg(windows)]
        [cmd,rules,endpoint,channel,seconds] if cmd=="watch" => {
            let mut detector=Detector::new(load_rules(rules)?)?;
            defender_detector::ingest::windows::subscribe(endpoint,channel,seconds.parse()?,|event| {
                for alert in detector.process(event)? {
                    serde_json::to_writer(&mut output,&alert).map_err(|e|e.to_string())?;
                    writeln!(output).map_err(|e|e.to_string())?;
                }
                output.flush().map_err(|e|e.to_string())
            })?;
            eprintln!("métricas: {}",serde_json::to_string(&detector.metrics())?);
        }
        _=>return Err("utilização: defender-detector --version | demo-lab <segundos> [modelo porta-modelo] | init-signed-policy <estado.db> <âmbito> <regras> <chave> | accept-signed-policy <estado.db> <âmbito> <regras> <chave> | verify-signed-policy <estado.db> <âmbito> <regras> <chave> | evaluate-corpus <regras> <corpus.json> | replay <regras.yaml> <eventos.jsonl> | replay-store <regras.yaml> <eventos.jsonl> <journal.db> | journal-capacity <journal.db> | alerts <journal.db> | normalize-xml <endpoint> <event.xml> | capture <endpoint> <canal> <segundos> (Windows) | watch <regras> <endpoint> <canal> <segundos> (Windows) | capture-files[-context] <endpoint> <pasta> <segundos> | watch-files[-context] <regras> <endpoint> <pasta> <segundos> | serve <journal.db> <porta> | serve-operators-lab <pasta-db> <operators.json> <porta> | serve-operators-ai-lab <pasta-db> <operators.json> <porta> <modelo> <porta-modelo> | serve-review-lab <journal.db> <porta> | queue-monitor-files <endpoint> <pasta> <segundos> <fila.db> | queue-capture-files <endpoint> <pasta> <segundos> <fila.db> | queue-capture <endpoint> <canal> <segundos> <fila.db> (Windows) | queue-capture-resume <endpoint> <canal> <segundos> <fila.db> (Windows) | queue-add <fila.db> <eventos.jsonl> | queue-status <fila.db> | queue-run-local <fila.db> <porta> <segundos> | queue-run-mtls-local <fila.db> <porta> <segundos> <ca> <cert> <key> | queue-send-local <fila.db> <porta> | queue-send-mtls-local <fila.db> <porta> <ca> <cert> <key> | serve-collector-mtls-lab <pasta-db> <enrolments.json> <regras> <porta> <server-cert> <server-key> <ca> | serve-collector-lab <pasta-db> <enrolments.json> <regras> <porta> | serve-lab <journal.db> <regras> <endpoint> <porta> | investigate-demo <journal.db> <alert_id> | investigate-local <journal.db> <alert_id> <modelo> <porta> | investigate-local-structured <journal.db> <alert_id> <modelo> <porta> | investigate-agent-local <journal.db> <alert_id> <modelo> <porta>".into()),
    }
    output.flush()?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("erro: {error}");
            ExitCode::FAILURE
        }
    }
}
