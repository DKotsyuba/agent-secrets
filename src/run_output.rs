//! Byte-oriented masking and process supervision for the trusted CLI runner.

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group};
use std::{
    collections::VecDeque,
    fs::File,
    future::Future,
    io::{self, IsTerminal, Write},
    os::{fd::AsFd, unix::process::ExitStatusExt},
    process::{ExitCode, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    signal::unix::{Signal as SignalStream, SignalKind, signal},
    sync::{mpsc, oneshot, watch},
    time::{Instant, sleep_until, timeout},
};
use zeroize::Zeroizing;

const CHUNK: usize = 8192;
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
const STOP_LIMIT: Duration = Duration::from_secs(1);

/// One nonempty value and its KMP prefix table, shared between streams.
struct Pattern<'a> {
    bytes: &'a [u8],
    fallback: Vec<usize>,
}

impl<'a> Pattern<'a> {
    /// Build a table for an exact match, omitting empty values.
    fn new(bytes: &'a [u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut fallback = vec![0; bytes.len()];
        let mut prefix = 0;
        for i in 1..bytes.len() {
            prefix = Self::advance(bytes, &fallback, prefix, bytes[i]);
            fallback[i] = prefix;
        }
        Some(Self { bytes, fallback })
    }

    /// Advance from a proper prefix, including any overlapping suffix.
    fn advance(bytes: &[u8], fallback: &[usize], mut prefix: usize, byte: u8) -> usize {
        while prefix > 0 && bytes[prefix] != byte {
            prefix = fallback[prefix - 1];
        }
        prefix + usize::from(bytes[prefix] == byte)
    }
}

/// A byte whose match coverage can still change, and the longest match starting there.
struct Pending {
    byte: Zeroizing<u8>,
    matched: usize,
}

/// Whether inserting the marker can create a secret within it or across an edge.
fn marker_conflicts(marker: &[u8], secret: &[u8]) -> bool {
    marker.windows(secret.len()).any(|part| part == secret)
        || secret.windows(marker.len()).any(|part| part == marker)
        || (1..=marker.len().min(secret.len())).any(|len| {
            marker.starts_with(&secret[secret.len() - len..]) || marker.ends_with(&secret[..len])
        })
}

/// Per-stream matching state. The pending queue is bounded by the longest value.
struct Masker<'a> {
    patterns: &'a [Pattern<'a>],
    marker: &'static [u8],
    prefixes: Vec<usize>,
    pending: VecDeque<Pending>,
    covered: usize,
}

impl<'a> Masker<'a> {
    /// Start a stream independently of any other stream using these same values.
    fn new(patterns: &'a [Pattern<'a>]) -> Self {
        let marker = [b"[REDACTED]".as_slice(), b"[MASKED]"]
            .into_iter()
            .find(|marker| {
                patterns
                    .iter()
                    .all(|pattern| !marker_conflicts(marker, pattern.bytes))
            })
            // Trusted values cannot contain control characters.
            .unwrap_or(b"\t");
        Self {
            patterns,
            marker,
            prefixes: vec![0; patterns.len()],
            pending: VecDeque::new(),
            covered: 0,
        }
    }

    /// Append safe output and keep only positions that could start a future match.
    fn push(&mut self, input: &[u8], output: &mut Vec<u8>) {
        for &byte in input {
            let mut matched = 0;
            let mut held = 0;
            for (pattern, prefix) in self.patterns.iter().zip(&mut self.prefixes) {
                *prefix = Pattern::advance(pattern.bytes, &pattern.fallback, *prefix, byte);
                if *prefix == pattern.bytes.len() {
                    matched = matched.max(*prefix);
                    *prefix = pattern.fallback[*prefix - 1];
                }
                held = held.max(*prefix);
            }
            self.pending.push_back(Pending {
                byte: Zeroizing::new(byte),
                matched: 0,
            });
            if matched > 0 {
                // Shorter matches ending here are already covered by this one.
                let start = self.pending.len() - matched;
                self.pending[start].matched = matched;
            }
            self.release(held, output);
        }
    }

    /// Emit resolved positions, using one marker for each run of overlapping matches.
    /// A hold of zero is valid on clean EOF, when no further matches can extend it.
    fn release(&mut self, held: usize, output: &mut Vec<u8>) {
        for _ in held..self.pending.len() {
            let Some(entry) = self.pending.pop_front() else {
                break;
            };
            if self.covered == 0 {
                if entry.matched == 0 {
                    output.push(*entry.byte);
                } else {
                    output.extend_from_slice(self.marker);
                }
            }
            self.covered = self.covered.max(entry.matched).saturating_sub(1);
        }
    }
}

/// Track each stream's cumulative post-exit read budget independently of writes.
struct ReadWindow<'a> {
    leader_exited: watch::Receiver<bool>,
    expired: &'a watch::Sender<bool>,
    remaining: Duration,
}

impl<'a> ReadWindow<'a> {
    /// Give one pipe its own read budget and share the supervision notices.
    fn new(leader_exited: watch::Receiver<bool>, expired: &'a watch::Sender<bool>) -> Self {
        Self {
            leader_exited,
            expired,
            remaining: DRAIN_LIMIT,
        }
    }

    /// Read live until leader exit, then charge only time spent in reads.
    /// A timeout discards any unresolved prefix and notifies the supervisor.
    async fn read(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        buffer: &mut [u8],
    ) -> io::Result<Option<usize>> {
        if !*self.leader_exited.borrow_and_update() {
            tokio::select! {
                biased;
                n = input.read(buffer) => return n.map(Some),
                changed = self.leader_exited.changed() => changed.map_err(|_| io::ErrorKind::Other)?,
            }
        }
        if !self.remaining.is_zero() {
            let started = Instant::now();
            if let Ok(result) = timeout(self.remaining, input.read(buffer)).await {
                self.remaining = self.remaining.saturating_sub(started.elapsed());
                return result.map(Some);
            }
        }
        self.expired.send_replace(true);
        Ok(None)
    }
}

/// Filter a child pipe into a bounded queue. EOF resolves incomplete prefixes.
async fn filter(
    mut input: impl AsyncRead + Unpin,
    patterns: &[Pattern<'_>],
    output: mpsc::Sender<Vec<u8>>,
    mut window: ReadWindow<'_>,
) -> io::Result<()> {
    let mut masker = Masker::new(patterns);
    let mut buffer = Zeroizing::new([0; CHUNK]);
    loop {
        let Some(n) = window.read(&mut input, &mut *buffer).await? else {
            return Ok(());
        };
        let mut safe = Vec::new();
        if n == 0 {
            masker.release(0, &mut safe);
        } else {
            masker.push(&buffer[..n], &mut safe);
        }
        if !safe.is_empty() && output.send(safe).await.is_err() {
            // The writer's completion channel carries the actual I/O result.
            return Ok(());
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// The bounded input queue and completion result for one destination writer.
struct OutputWriter {
    send: mpsc::Sender<Vec<u8>>,
    result: oneshot::Receiver<io::Result<()>>,
}

/// Copy only filtered chunks to an inherited descriptor. A blocked destination
/// cannot tie up Tokio or delay CLI process teardown after cancellation.
fn writer(destination: impl AsFd) -> io::Result<OutputWriter> {
    let mut file = File::from(rustix::io::fcntl_dupfd_cloexec(destination, 3)?);
    let (send, mut receive) = mpsc::channel::<Vec<u8>>(1);
    let (done, result) = oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let outcome = (|| {
            while let Some(bytes) = receive.blocking_recv() {
                file.write_all(&bytes)?;
            }
            Ok(())
        })();
        let _ = done.send(outcome);
    })?;
    Ok(OutputWriter { send, result })
}

/// Drain one stream, reporting a destination error even if the child has stopped writing.
async fn drain(
    input: impl AsyncRead + Unpin,
    patterns: &[Pattern<'_>],
    OutputWriter { send, mut result }: OutputWriter,
    window: ReadWindow<'_>,
) -> io::Result<()> {
    tokio::select! {
        biased;
        outcome = &mut result => outcome.map_err(|_| io::ErrorKind::Other)?,
        outcome = filter(input, patterns, send, window) => {
            outcome?;
            result.await.map_err(|_| io::ErrorKind::Other)?
        }
    }
}

/// An isolated process group is safe to signal only while its leader remains unreaped.
struct ProcessGroup(Option<Pid>);

impl ProcessGroup {
    /// Release ownership of the group after a normal exit and complete drain.
    fn leave_running(&mut self) {
        self.0 = None;
    }

    /// Kill remaining members before allowing the leader to be reaped.
    fn stop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }

    /// Forward cancellation to the group, or just the direct child in terminal mode.
    fn forward(&self, pid: Pid, sig: Signal) {
        let _ = if self.0.is_some() {
            kill_process_group(pid, sig)
        } else {
            kill_process(pid, sig)
        };
    }
}

impl Drop for ProcessGroup {
    /// Stop the isolated group even if supervision is cancelled before cleanup.
    fn drop(&mut self) {
        self.stop();
    }
}

/// Observe exit without reaping, so group cleanup still owns the group ID.
async fn exited(pid: Pid, changes: &mut SignalStream) -> io::Result<()> {
    loop {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match rustix::process::waitid(WaitId::Pid(pid), options) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
        changes.recv().await.ok_or(io::ErrorKind::Other)?;
    }
}

/// Subscribe before spawning so cancellation cannot strand an already-started child.
struct Interrupts {
    hup: SignalStream,
    int: SignalStream,
    quit: SignalStream,
    term: SignalStream,
}

impl Interrupts {
    /// Register the signals supported by the CLI cancellation path.
    fn new() -> io::Result<Self> {
        Ok(Self {
            hup: signal(SignalKind::hangup())?,
            int: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            term: signal(SignalKind::terminate())?,
        })
    }

    /// Wait for a cancellation signal independently of pipe backpressure.
    async fn recv(&mut self) -> Signal {
        tokio::select! {
            _ = self.hup.recv() => Signal::HUP,
            _ = self.int.recv() => Signal::INT,
            _ = self.quit.recv() => Signal::QUIT,
            _ = self.term.recv() => Signal::TERM,
        }
    }
}

/// Translate a child or forwarded signal using the shell convention.
fn exit_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

/// Inject the given environment, preserving inherited stdin and masking both
/// output pipes. I/O failures after startup never trigger raw output replay.
pub(super) async fn run(
    mut command: Command,
    secrets: &[(String, Zeroizing<String>)],
) -> io::Result<ExitCode> {
    let patterns: Vec<_> = secrets
        .iter()
        .filter_map(|(_, value)| Pattern::new(value.as_bytes()))
        .collect();
    let changes = signal(SignalKind::child())?;
    let mut interrupts = Interrupts::new()?;
    let stdout = writer(io::stdout())?;
    let stderr = writer(io::stderr())?;
    let isolated =
        !io::stdin().is_terminal() && !io::stdout().is_terminal() && !io::stderr().is_terminal();
    if isolated {
        command.process_group(0);
    }
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command.envs(secrets.iter().map(|(name, value)| (name, value.as_str())));
    let child = command.spawn()?;
    drop(command);
    supervise(
        child,
        isolated,
        &patterns,
        [stdout, stderr],
        changes,
        interrupts.recv(),
    )
    .await
}

/// Keep the leader waitable until cleanup decisions are complete and continue
/// pumping output during cancellation grace without blocking on either sink.
async fn supervise(
    mut child: Child,
    isolated: bool,
    patterns: &[Pattern<'_>],
    [stdout, stderr]: [OutputWriter; 2],
    mut changes: SignalStream,
    interrupt: impl Future<Output = Signal>,
) -> io::Result<ExitCode> {
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw)
        .ok_or(io::ErrorKind::Other)?;
    let mut group = ProcessGroup(isolated.then_some(pid));

    let outcome: io::Result<ExitCode> = async {
        let stdout_pipe = child.stdout.take().ok_or(io::ErrorKind::Other)?;
        let stderr_pipe = child.stderr.take().ok_or(io::ErrorKind::Other)?;
        let (exit_notice, exit_state) = watch::channel(false);
        let (expired, mut expired_notice) = watch::channel(false);
        let outputs = async {
            tokio::try_join!(
                drain(
                    stdout_pipe,
                    patterns,
                    stdout,
                    ReadWindow::new(exit_state.clone(), &expired)
                ),
                drain(
                    stderr_pipe,
                    patterns,
                    stderr,
                    ReadWindow::new(exit_state.clone(), &expired)
                )
            )
        };
        let mut outputs = std::pin::pin!(outputs);
        let mut interrupt = std::pin::pin!(interrupt);
        let mut grace = std::pin::pin!(sleep_until(Instant::now()));
        let mut cancelled = None;
        let mut leader_exited = false;
        let mut lingering = false;
        let mut drained = false;
        while !leader_exited || !drained {
            tokio::select! {
                biased;
                sig = &mut interrupt, if cancelled.is_none() => {
                    group.forward(pid, sig);
                    cancelled = Some(exit_code(128 + sig.as_raw()));
                    grace.as_mut().reset(Instant::now() + STOP_LIMIT);
                }
                () = &mut grace, if cancelled.is_some() => break,
                _ = expired_notice.changed(), if !lingering => {
                    lingering = true;
                    group.stop();
                }
                status = exited(pid, &mut changes), if !leader_exited => {
                    status?;
                    leader_exited = true;
                    exit_notice.send_replace(true);
                }
                result = &mut outputs, if !drained => {
                    if let Err(error) = result {
                        return Ok(cancelled.unwrap_or_else(|| output_failure(error)));
                    }
                    drained = true;
                }
            }
        }
        if let Some(code) = cancelled {
            return Ok(code);
        }
        if *expired.borrow() {
            return Ok(ExitCode::FAILURE);
        }
        group.leave_running();
        let status = child.wait().await?;
        Ok(exit_code(
            status
                .code()
                .or_else(|| status.signal().map(|sig| 128 + sig))
                .unwrap_or(1),
        ))
    }
    .await;
    group.stop();
    if child.id().is_some() {
        let _ = child.start_kill();
        let _ = timeout(STOP_LIMIT, child.wait()).await;
    }
    // The destination may itself be blocked or closed. Report a supervision
    // failure by status alone once the child and output pumps have started.
    Ok(outcome.unwrap_or(ExitCode::FAILURE))
}

/// A closed downstream pipe uses the conventional SIGPIPE status.
fn output_failure(error: io::Error) -> ExitCode {
    if error.kind() == io::ErrorKind::BrokenPipe {
        exit_code(128 + Signal::PIPE.as_raw())
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Run the filter with an explicit split between successive reads.
    fn masked(input: &[u8], values: &[&[u8]], split: usize) -> Vec<u8> {
        let patterns: Vec<_> = values
            .iter()
            .filter_map(|value| Pattern::new(value))
            .collect();
        let mut masker = Masker::new(&patterns);
        let mut output = Vec::new();
        masker.push(&input[..split], &mut output);
        masker.push(&input[split..], &mut output);
        masker.release(0, &mut output);
        output
    }

    /// Check every split of byte streams with overlap, repeated values and a partial EOF.
    #[test]
    fn exact_bytes_across_every_split() {
        let input = b"\xffabababc!xyzxyz/\xc3\xa9/ab";
        let values: &[&[u8]] = &[b"", b"abab", b"bab", b"abc", b"xyz", b"xyz", b"\xc3\xa9"];
        for split in 0..=input.len() {
            assert_eq!(
                masked(input, values, split),
                b"\xff[REDACTED]![REDACTED][REDACTED]/[REDACTED]/ab"
            );
        }
    }

    /// A long candidate can cover several completed matches before it is resolved.
    #[test]
    fn overlapping_candidates_and_shared_prefixes() {
        let input = b"abcdef!abXf!abc123";
        let values: &[&[u8]] = &[b"abcdef", b"ab", b"bc", b"f", b"abc1234", b"abc1235"];
        for split in 0..=input.len() {
            assert_eq!(
                masked(input, values, split),
                b"[REDACTED]![REDACTED]X[REDACTED]![REDACTED]123"
            );
        }
    }

    /// Generated markers cannot reconstruct an injected value at either edge.
    #[test]
    fn marker_avoids_injected_literals() {
        assert_eq!(masked(b"REDACTED", &[b"REDACTED"], 3), b"[MASKED]");
        assert_eq!(masked(b"R/M/[", &[b"R", b"M", b"["], 3), b"\t/\t/\t");
        assert_eq!(
            masked(b"[REDACTED]suffixsuffix", &[b"[REDACTED]suffix"], 6),
            b"[MASKED]suffix"
        );
        assert_eq!(
            masked(b"prefixprefix[REDACTED]", &[b"prefix[REDACTED]"], 8),
            b"prefix[MASKED]"
        );
        assert_eq!(masked(b"]endend", &[b"]end"], 4), b"\tend");
        assert_eq!(masked(b"prefixprefix[", &[b"prefix["], 5), b"prefix\t");
    }

    /// Safe bytes leave a live stream before EOF, and prefixes stay local to it.
    #[tokio::test]
    async fn live_independent_streams() -> io::Result<()> {
        let patterns: Vec<_> = Pattern::new(b"abc").into_iter().collect();
        let (mut child, reader) = tokio::io::duplex(16);
        let (send, mut receive) = mpsc::channel(1);
        let (_exit_notice, leader_exited) = watch::channel(false);
        let (expired, _) = watch::channel(false);
        let consumer = async {
            child.write_all(b"safe:ab").await?;
            assert_eq!(receive.recv().await.as_deref(), Some(b"safe:".as_slice()));
            assert_eq!(masked(b"c", &[b"abc"], 0), b"c");
            child.write_all(b"c!").await?;
            drop(child);
            assert_eq!(
                receive.recv().await.as_deref(),
                Some(b"[REDACTED]!".as_slice())
            );
            assert_eq!(receive.recv().await, None);
            Ok(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(
                filter(
                    reader,
                    &patterns,
                    send,
                    ReadWindow::new(leader_exited, &expired)
                ),
                consumer
            )
        })
        .await??;
        Ok(())
    }

    /// An idle inherited pipe is bounded even when its writer outlives the leader.
    #[tokio::test]
    async fn stops_group_with_lingering_pipe() -> io::Result<()> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 30 & exit 42"]);
        let status = timeout(DRAIN_LIMIT + STOP_LIMIT, run(command, &[])).await??;
        assert_eq!(status, ExitCode::FAILURE);
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "kill -TERM $$"]);
        let status = timeout(Duration::from_secs(1), run(command, &[])).await??;
        assert_eq!(status, ExitCode::from(143));
        Ok(())
    }

    /// A helper that releases both pipes can receive work after the runner exits.
    #[tokio::test]
    async fn leaves_background_helper_after_clean_eof() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut command = Command::new("/bin/sh");
        command.current_dir(dir.path()).args([
            "-c",
            "
            (
                i=0
                while [ ! -f go ] && [ \"$i\" -lt 100 ]; do
                    sleep 0.02
                    i=$((i + 1))
                done
                if [ -f go ]; then : > ack; fi
            ) </dev/null >/dev/null 2>&1 &
            exit 42
        ",
        ]);
        let status = timeout(STOP_LIMIT, run(command, &[])).await??;
        assert_eq!(status, ExitCode::from(42));
        File::create(dir.path().join("go"))?;
        timeout(STOP_LIMIT, async {
            while !dir.path().join("ack").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }

    /// An in-memory destination whose completion is controlled by the test.
    type Capture = (
        OutputWriter,
        mpsc::Receiver<Vec<u8>>,
        oneshot::Sender<io::Result<()>>,
    );

    /// Return the writer and its test-side queue and completion handle.
    fn capture() -> Capture {
        let (send, bytes) = mpsc::channel(1);
        let (done, result) = oneshot::channel();
        (OutputWriter { send, result }, bytes, done)
    }

    /// Periodic writes cannot reset an orphan pipe's cumulative read budget.
    #[tokio::test]
    async fn stops_group_with_periodic_output_after_exit() -> io::Result<()> {
        let changes = signal(SignalKind::child())?;
        let child = Command::new("/bin/sh")
            .args(["-c", "(while :; do printf x; sleep 0.025; done) & exit 42"])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let (stdout, mut bytes, done) = capture();
        let supervision = supervise(
            child,
            true,
            &[],
            [stdout, writer(io::stderr())?],
            changes,
            std::future::pending(),
        );
        let destination = async {
            let mut received = 0;
            while let Some(chunk) = bytes.recv().await {
                assert!(chunk.iter().all(|&byte| byte == b'x'));
                received += chunk.len();
            }
            assert!(received > 1);
            assert!(done.send(Ok(())).is_ok());
        };
        let (status, ()) = timeout(DRAIN_LIMIT + STOP_LIMIT, async {
            tokio::join!(supervision, destination)
        })
        .await?;
        assert_eq!(status?, ExitCode::FAILURE);
        Ok(())
    }

    /// Even a read that is immediately ready cannot proceed on an exhausted budget.
    #[tokio::test]
    async fn exhausted_budget_stops_ready_read() -> io::Result<()> {
        let (_exit_notice, leader_exited) = watch::channel(true);
        let (expired, _) = watch::channel(false);
        let mut window = ReadWindow::new(leader_exited, &expired);
        window.remaining = Duration::ZERO;
        let mut ready = b"x".as_slice();
        assert_eq!(window.read(&mut ready, &mut [0]).await?, None);
        assert_eq!(ready, b"x");
        assert!(*expired.borrow());
        Ok(())
    }

    /// Hold destination acknowledgment past the pipe limit after observed leader exit.
    #[tokio::test]
    async fn preserves_exit_under_downstream_backpressure() -> io::Result<()> {
        let changes = signal(SignalKind::child())?;
        let mut observer = signal(SignalKind::child())?;
        let child = Command::new("/bin/sh")
            .args(["-c", "printf payload; exit 42"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let pid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
            .ok_or(io::ErrorKind::Other)?;
        let (stdout, mut bytes, done) = capture();
        let supervision = supervise(
            child,
            false,
            &[],
            [stdout, writer(io::stderr())?],
            changes,
            std::future::pending(),
        );
        let destination = async {
            exited(pid, &mut observer).await?;
            tokio::time::sleep(DRAIN_LIMIT + Duration::from_millis(50)).await;
            assert_eq!(bytes.recv().await.as_deref(), Some(b"payload".as_slice()));
            assert_eq!(bytes.recv().await, None);
            assert!(done.send(Ok(())).is_ok());
            Ok(())
        };
        let (status, ()) = timeout(DRAIN_LIMIT + STOP_LIMIT, async {
            tokio::try_join!(supervision, destination)
        })
        .await??;
        assert_eq!(status, ExitCode::from(42));
        Ok(())
    }

    /// Deliver TERM only after the trap is armed and observe both masked outputs.
    #[tokio::test]
    async fn drains_both_streams_during_signal_grace() -> io::Result<()> {
        let changes = signal(SignalKind::child())?;
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "trap 'printf abc; printf abc >&2; exit 0' TERM; printf ready; while :; do :; done",
            ])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let (stdout, mut out, out_done) = capture();
        let (stderr, mut err, err_done) = capture();
        let (cancel, interrupted) = oneshot::channel();
        let patterns: Vec<_> = Pattern::new(b"abc").into_iter().collect();
        let supervision = supervise(child, true, &patterns, [stdout, stderr], changes, async {
            let _ = interrupted.await;
            Signal::TERM
        });
        let stdout_reader = async {
            assert_eq!(out.recv().await.as_deref(), Some(b"ready".as_slice()));
            assert!(cancel.send(()).is_ok());
            assert_eq!(out.recv().await.as_deref(), Some(b"[REDACTED]".as_slice()));
            assert_eq!(out.recv().await, None);
            assert!(out_done.send(Ok(())).is_ok());
        };
        let stderr_reader = async {
            assert_eq!(err.recv().await.as_deref(), Some(b"[REDACTED]".as_slice()));
            assert_eq!(err.recv().await, None);
            assert!(err_done.send(Ok(())).is_ok());
        };
        let (status, (), ()) = timeout(STOP_LIMIT + STOP_LIMIT, async {
            tokio::join!(supervision, stdout_reader, stderr_reader)
        })
        .await?;
        assert_eq!(status?, ExitCode::from(143));
        Ok(())
    }
}
