mod bpf_skel {
    include!(concat!(env!("OUT_DIR"), "/bpf_skel.rs"));
}
#[allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code)]
mod bpf_intf {
    include!(concat!(env!("OUT_DIR"), "/bpf_intf.rs"));
}

use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::ptr::{addr_of, addr_of_mut};
use std::rc::Rc;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use libbpf_rs::RingBufferBuilder;
use scx_utils::{scx_ops_attach, scx_ops_load, scx_ops_open, uei_exited, uei_report};

use bpf_intf::*;
use bpf_skel::*;

const DEFAULT_SOCK: &str = "/run/scx_exp.sock";
const REASON_NAMES: [&str; exp_stop_reason_NR_REASONS as usize] = ["sleep", "expired", "preempt", "expired_keep"];

#[derive(Parser)]
#[command(about = "Round-robin sched_ext scheduler measuring one task's run time per slice")]
struct Cli {
    /// Control socket of the running scheduler.
    #[arg(long, global = true, default_value = DEFAULT_SOCK)]
    sock: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Load the scheduler and serve control commands (needs root).
    Run {
        /// Slice for every task other than the target, in us.
        #[arg(long, default_value_t = 5000)]
        default_slice_us: u64,
        /// Where samples_*.csv and summary.csv are written.
        #[arg(long, default_value = "results")]
        out_dir: PathBuf,
        /// libbpf verbose output.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Set the single target task (TID) and its slice, e.g. `set 1234 50us`.
    /// Replaces any previous target; its stats are saved first.
    Set { pid: u32, slice: String },
    /// Stop tracking; current stats are saved to summary.csv.
    Clear,
    /// Drop collected samples of the current target and start over.
    Reset,
    /// Print statistics of the current target.
    Stats,
    /// Append current statistics to summary.csv without resetting.
    Save,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { default_slice_us, out_dir, verbose } => {
            run(&cli.sock, default_slice_us * 1000, &out_dir, verbose)
        }
        Cmd::Set { pid, slice } => {
            let ns = parse_slice(&slice)?;
            client(&cli.sock, &format!("set {pid} {ns}"))
        }
        Cmd::Clear => client(&cli.sock, "clear"),
        Cmd::Reset => client(&cli.sock, "reset"),
        Cmd::Stats => client(&cli.sock, "stats"),
        Cmd::Save => client(&cli.sock, "save"),
    }
}

fn parse_slice(s: &str) -> Result<u64> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().with_context(|| format!("bad slice {s:?}"))?;
    let mul = match unit {
        "" | "ns" => 1,
        "us" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        _ => bail!("bad slice unit {unit:?} (ns/us/ms/s)"),
    };
    let ns = n.checked_mul(mul).ok_or_else(|| anyhow!("slice overflow"))?;
    if ns == 0 {
        bail!("slice must be > 0 (0 means \"keep current\" to the kernel)");
    }
    Ok(ns)
}

fn client(sock: &Path, line: &str) -> Result<()> {
    let mut stream = UnixStream::connect(sock).with_context(|| {
        format!("connect {} (is `scx_exp run` up? try sudo)", sock.display())
    })?;
    writeln!(stream, "{line}")?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut out = String::new();
    std::io::Read::read_to_string(&mut stream, &mut out)?;
    print!("{out}");
    if out.starts_with("error:") {
        std::process::exit(1);
    }
    Ok(())
}

/* ---------- scheduler side ---------- */

struct Target {
    pid: u32,
    slice_ns: u64,
    gen: u32,
    since: SystemTime,
    durs: [Vec<u64>; exp_stop_reason_NR_REASONS as usize],
    csv: BufWriter<File>,
    csv_path: PathBuf,
}

struct State {
    out_dir: PathBuf,
    owner: Option<(u32, u32)>,
    gen: u32,
    target: Option<Target>,
}

struct Stat {
    n: usize,
    mean: f64,
    sd: f64,
    min: u64,
    p50: u64,
    p90: u64,
    p99: u64,
    max: u64,
}

fn stat_of(v: &[u64]) -> Option<Stat> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort_unstable();
    let n = s.len();
    let mean = s.iter().map(|&x| x as f64).sum::<f64>() / n as f64;
    let var = s.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / n as f64;
    let pct = |p: f64| s[((n - 1) as f64 * p).round() as usize];
    Some(Stat {
        n,
        mean,
        sd: var.sqrt(),
        min: s[0],
        p50: pct(0.50),
        p90: pct(0.90),
        p99: pct(0.99),
        max: s[n - 1],
    })
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn chown_to_owner(path: &Path, owner: Option<(u32, u32)>) {
    if let Some((uid, gid)) = owner {
        let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
    }
}

impl Target {
    /// Rows for each stop reason plus `slice_end` = expired + expired_keep,
    /// i.e. every run that ended because the slice was used up.
    fn rows(&self) -> Vec<(&'static str, Option<Stat>)> {
        let mut rows: Vec<_> = REASON_NAMES
            .iter()
            .zip(self.durs.iter())
            .map(|(name, v)| (*name, stat_of(v)))
            .collect();
        let mut end = self.durs[exp_stop_reason_REASON_EXPIRED as usize].clone();
        end.extend_from_slice(&self.durs[exp_stop_reason_REASON_EXPIRED_KEEP as usize]);
        rows.push(("slice_end", stat_of(&end)));
        rows
    }
}

impl State {
    fn report(&self, bss: *const types::bss) -> String {
        let Some(t) = &self.target else {
            return "no target set\n".into();
        };
        let (samples, dropped, mismatch) = unsafe {
            (
                addr_of!((*bss).nr_samples).read_volatile(),
                addr_of!((*bss).nr_dropped).read_volatile(),
                addr_of!((*bss).nr_slice_mismatch).read_volatile(),
            )
        };
        let us = |ns: f64| ns / 1000.0;
        let mut o = format!(
            "target pid {} slice {} ns ({:.3} us), tracking {:.1}s\n\
             bpf: samples {samples} dropped {dropped} slice_mismatch {mismatch}\n\
             samples csv: {}\n\n\
             {:<13}{:>9}{:>12}{:>12}{:>12}{:>12}{:>12}{:>12}{:>12}   (us)\n",
            t.pid,
            t.slice_ns,
            us(t.slice_ns as f64),
            t.since.elapsed().unwrap_or_default().as_secs_f64(),
            t.csv_path.display(),
            "reason", "count", "mean", "stddev", "min", "p50", "p90", "p99", "max",
        );
        for (name, st) in t.rows() {
            match st {
                None => o += &format!("{name:<13}{:>9}\n", 0),
                Some(s) => {
                    o += &format!(
                        "{name:<13}{:>9}{:>12.3}{:>12.3}{:>12.3}{:>12.3}{:>12.3}{:>12.3}{:>12.3}\n",
                        s.n,
                        us(s.mean),
                        us(s.sd),
                        us(s.min as f64),
                        us(s.p50 as f64),
                        us(s.p90 as f64),
                        us(s.p99 as f64),
                        us(s.max as f64),
                    )
                }
            }
        }
        o
    }

    fn save(&mut self, bss: *const types::bss) -> Result<String> {
        let Some(t) = &mut self.target else {
            return Ok("no target set, nothing saved\n".into());
        };
        t.csv.flush()?;
        let (dropped, mismatch) = unsafe {
            (
                addr_of!((*bss).nr_dropped).read_volatile(),
                addr_of!((*bss).nr_slice_mismatch).read_volatile(),
            )
        };
        let path = self.out_dir.join("summary.csv");
        let new = !path.exists();
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        if new {
            writeln!(
                f,
                "time_unix,pid,slice_ns,reason,count,mean_ns,stddev_ns,min_ns,\
                 p50_ns,p90_ns,p99_ns,max_ns,slice_mismatch,dropped,samples_csv"
            )?;
            chown_to_owner(&path, self.owner);
        }
        let now = unix_now();
        for (name, st) in t.rows() {
            let Some(s) = st else { continue };
            writeln!(
                f,
                "{now},{},{},{name},{},{:.1},{:.1},{},{},{},{},{},{mismatch},{dropped},{}",
                t.pid,
                t.slice_ns,
                s.n,
                s.mean,
                s.sd,
                s.min,
                s.p50,
                s.p90,
                s.p99,
                s.max,
                t.csv_path.display()
            )?;
        }
        Ok(format!("saved to {}\n", path.display()))
    }

    /// Point BPF at a new target (pid 0 = none). Bumping gen makes BPF drop
    /// any run that started under the old target.
    fn retarget(&mut self, bss: *mut types::bss, pid: u32, slice_ns: u64) -> Result<()> {
        self.gen = self.gen.wrapping_add(1);
        unsafe {
            addr_of_mut!((*bss).target_pid).write_volatile(0);
            fence(Ordering::SeqCst);
            addr_of_mut!((*bss).target_gen).write_volatile(self.gen);
            addr_of_mut!((*bss).target_slice_ns).write_volatile(slice_ns);
            addr_of_mut!((*bss).nr_samples).write_volatile(0);
            addr_of_mut!((*bss).nr_dropped).write_volatile(0);
            addr_of_mut!((*bss).nr_slice_mismatch).write_volatile(0);
            fence(Ordering::SeqCst);
        }
        self.target = None;
        if pid == 0 {
            return Ok(());
        }

        let csv_path = self
            .out_dir
            .join(format!("samples_{pid}_{slice_ns}ns_{}.csv", unix_now()));
        let mut csv = BufWriter::new(File::create(&csv_path)?);
        writeln!(csv, "start_ns,dur_ns,slice_left_ns,cpu,reason")?;
        chown_to_owner(&csv_path, self.owner);
        self.target = Some(Target {
            pid,
            slice_ns,
            gen: self.gen,
            since: SystemTime::now(),
            durs: Default::default(),
            csv,
            csv_path,
        });
        unsafe {
            addr_of_mut!((*bss).target_pid).write_volatile(pid);
        }
        Ok(())
    }

    fn on_sample(&mut self, s: &exp_sample) {
        let Some(t) = &mut self.target else { return };
        if s.gen_ != t.gen || s.pid != t.pid || s.reason >= exp_stop_reason_NR_REASONS {
            return;
        }
        t.durs[s.reason as usize].push(s.dur_ns);
        let _ = writeln!(
            t.csv,
            "{},{},{},{},{}",
            s.start_ns, s.dur_ns, s.slice_left_ns, s.cpu, REASON_NAMES[s.reason as usize]
        );
    }

    fn handle(&mut self, bss: *mut types::bss, line: &str) -> Result<String> {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("set") => {
                let pid: u32 = it.next().ok_or_else(|| anyhow!("missing pid"))?.parse()?;
                let slice: u64 = it.next().ok_or_else(|| anyhow!("missing slice"))?.parse()?;
                if pid == 0 || slice == 0 {
                    bail!("pid and slice must be > 0");
                }
                // /proc/<tid> resolves for threads too, not only for tgids.
                if !Path::new(&format!("/proc/{pid}")).exists() {
                    bail!("no task with pid/tid {pid}");
                }
                let mut o = String::new();
                if self.target.is_some() {
                    o += &self.save(bss)?;
                }
                self.retarget(bss, pid, slice)?;
                o += &format!("target set: pid {pid} slice {slice} ns\n");
                Ok(o)
            }
            Some("clear") => {
                let o = self.save(bss)?;
                self.retarget(bss, 0, 0)?;
                Ok(o + "target cleared\n")
            }
            Some("reset") => {
                let Some(t) = &self.target else { bail!("no target set") };
                let (pid, slice) = (t.pid, t.slice_ns);
                self.retarget(bss, pid, slice)?;
                Ok("samples reset\n".into())
            }
            Some("stats") => {
                if let Some(t) = &mut self.target {
                    t.csv.flush()?;
                }
                Ok(self.report(bss))
            }
            Some("save") => self.save(bss),
            _ => bail!("unknown command {line:?}"),
        }
    }
}

fn serve_one(state: &RefCell<State>, bss: *mut types::bss, mut stream: UnixStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut line = String::new();
    if BufReader::new(&stream).read_line(&mut line).is_err() {
        return;
    }
    let resp = match state.borrow_mut().handle(bss, line.trim()) {
        Ok(s) => s,
        Err(e) => format!("error: {e:#}\n"),
    };
    let _ = stream.write_all(resp.as_bytes());
}

fn sudo_owner() -> Option<(u32, u32)> {
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    Some((uid, gid))
}

fn run(sock: &Path, default_slice_ns: u64, out_dir: &Path, verbose: bool) -> Result<()> {
    let owner = sudo_owner();
    fs::create_dir_all(out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    chown_to_owner(out_dir, owner);

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let shutdown = shutdown.clone();
        ctrlc::set_handler(move || shutdown.store(true, Ordering::Relaxed))?;
    }

    let mut open_object = MaybeUninit::uninit();
    let mut builder = BpfSkelBuilder::default();
    builder.obj_builder.debug(verbose);
    let mut skel = scx_ops_open!(builder, &mut open_object, exp_ops, None::<libbpf_rs::libbpf_sys::bpf_object_open_opts>)?;
    skel.maps.rodata_data.as_mut().unwrap().default_slice_ns = default_slice_ns;
    let mut skel = scx_ops_load!(skel, exp_ops, uei)?;
    let _link = scx_ops_attach!(skel, exp_ops)?;

    let bss: *mut types::bss = skel
        .maps
        .bss_data
        .as_deref_mut()
        .ok_or_else(|| anyhow!("no .bss mapping"))?;

    if sock.exists() {
        fs::remove_file(sock)?;
    }
    let listener = UnixListener::bind(sock).with_context(|| format!("bind {}", sock.display()))?;
    listener.set_nonblocking(true)?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
    chown_to_owner(sock, owner);

    let state = Rc::new(RefCell::new(State { out_dir: out_dir.into(), owner, gen: 0, target: None }));

    let mut rbb = RingBufferBuilder::new();
    {
        let state = state.clone();
        rbb.add(&skel.maps.samples, move |data: &[u8]| {
            if data.len() >= std::mem::size_of::<exp_sample>() {
                let s = unsafe { std::ptr::read_unaligned(data.as_ptr() as *const exp_sample) };
                state.borrow_mut().on_sample(&s);
            }
            0
        })?;
    }
    let rb = rbb.build()?;

    eprintln!(
        "scx_exp running (default slice {} us), control socket {}, results in {}",
        default_slice_ns / 1000,
        sock.display(),
        out_dir.display()
    );

    while !shutdown.load(Ordering::Relaxed) && !uei_exited!(&skel, uei) {
        match rb.poll(Duration::from_millis(100)) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
        loop {
            match listener.accept() {
                Ok((stream, _)) => serve_one(&state, bss, stream),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("accept: {e}");
                    break;
                }
            }
        }
    }

    // Pick up whatever is still queued before saving.
    let _ = rb.consume();
    match state.borrow_mut().save(bss) {
        Ok(msg) => eprint!("{msg}"),
        Err(e) => eprintln!("save failed: {e:#}"),
    }
    let _ = fs::remove_file(sock);
    drop(rb);
    drop(_link);
    uei_report!(&skel, uei)?;
    Ok(())
}
