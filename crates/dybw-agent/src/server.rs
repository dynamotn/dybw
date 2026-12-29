//! The accept loop and one connection: peer check, one request under a read timeout, one reply.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use dybw_proto::{AgentError, MAX_FRAME, Op, Reply, Request, Response, decode_request, encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::agent::{Agent, TICK};
use crate::caller::Resolved;
use crate::ssh_agent::SshAgent;

/// Serve until `shutdown` resolves (or fails) or a `StopAgent` reply has been delivered, ticking the idle and sleep
/// checks; with `ssh`, also serve the SSH agent on its listener. Connections in flight are given `drain_timeout` to
/// finish, then cancelled; SSH connections, which stay open between requests, are cut at once. Then every worker is
/// stopped and its keys wiped before this returns.
pub async fn serve(
    agent: Arc<Agent>,
    listener: std::os::unix::net::UnixListener,
    ssh: Option<(std::os::unix::net::UnixListener, Arc<SshAgent>)>,
    shutdown: impl Future<Output = std::io::Result<()>>,
) -> std::io::Result<()> {
    let listener = UnixListener::from_std(listener)?;
    let ssh = match ssh {
        Some((listener, state)) => Some((UnixListener::from_std(listener)?, state)),
        None => None,
    };
    let ticker = tokio::spawn(ticker(agent.clone()));
    // pam_bwss's handover of the login password (ADR 0006).
    #[cfg(target_os = "linux")]
    let watch = tokio::spawn(crate::handover::watch(agent.clone(), Arc::new(crate::handover::UserKeyring)));
    let (mut handlers, mut ssh_handlers) = (JoinSet::new(), JoinSet::new());
    let mut accept = || -> Accepting<'_> { Box::pin(async { listener.accept().await.map(|(stream, _)| stream) }) };
    let on = |stream| -> Handling {
        let agent = agent.clone();
        Box::pin(async move {
            if handle(agent.clone(), stream).await {
                agent.stop.notify_one();
            }
        })
    };
    let ssh_loop = async {
        let Some((listener, state)) = &ssh else { return std::future::pending().await };
        let mut accept = || -> Accepting<'_> { Box::pin(async { listener.accept().await.map(|(stream, _)| stream) }) };
        let on = |stream| -> Handling { Box::pin(crate::ssh_agent::handle(state.clone(), stream)) };
        // Its handler has a cap of its own, which closes a surplus connection at once.
        let uncapped = Arc::new(Semaphore::new(Semaphore::MAX_PERMITS));
        accept_loop(&mut accept, &on, &uncapped, &mut ssh_handlers).await
    };
    let out = tokio::select! {
        out = shutdown => out,
        () = agent.stop.notified() => Ok(()),
        out = accept_loop(&mut accept, &on, &agent.slots, &mut handlers) => out,
        out = ssh_loop => out,
    };
    ticker.abort();
    #[cfg(target_os = "linux")]
    watch.abort();
    ssh_handlers.shutdown().await;
    wind_down(&agent, handlers).await;
    out
}

/// A request may wait on a pinentry for minutes: finish what is quick, cancel the rest, then lock and end every
/// worker. Not generic, so the agent's real `serve` and the tests' share one body.
async fn wind_down(agent: &Agent, mut handlers: JoinSet<()>) {
    if tokio::time::timeout(agent.drain_timeout, drain(&mut handlers)).await.is_err() {
        tracing::warn!("cancelling requests still waiting at shutdown");
        handlers.shutdown().await;
    }
    agent.shutdown().await;
}

async fn drain(handlers: &mut JoinSet<()>) {
    while handlers.join_next().await.is_some() {}
}

async fn ticker(agent: Arc<Agent>) {
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        agent.tick().await;
    }
}

type Accepting<'a> = Pin<Box<dyn Future<Output = std::io::Result<UnixStream>> + Send + 'a>>;
type Accept<'a> = dyn FnMut() -> Accepting<'a> + Send + 'a;
type Handling = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type On<'a> = dyn Fn(UnixStream) -> Handling + Sync + 'a;

/// How long the accept loop waits after a transient accept error before it tries again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// An accept error that passes: out of descriptors or memory, a connection aborted before it was taken.
fn transient(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    let transient = [Errno::MFILE, Errno::NFILE, Errno::CONNABORTED, Errno::NOBUFS, Errno::NOMEM, Errno::INTR];
    e.raw_os_error().is_some_and(|n| transient.iter().any(|t| t.raw_os_error() == n))
}

/// Ends only on an accept error that does not pass (a dead socket): better to stop than to spin. A transient one
/// (out of descriptors, ...) is logged and retried after [`ACCEPT_BACKOFF`]. Each connection is served by `on` in a
/// task of `handlers` that holds one of `slots`, taken before the accept. Trait objects, not generics, so both sockets
/// and the test share one body.
async fn accept_loop(
    accept: &mut Accept<'_>,
    on: &On<'_>,
    slots: &Arc<Semaphore>,
    handlers: &mut JoinSet<()>,
) -> std::io::Result<()> {
    loop {
        while handlers.try_join_next().is_some() {}
        // Never closed, so never an error.
        let slot = slots.clone().acquire_owned().await;
        match accept().await {
            Ok(stream) => {
                let served = on(stream);
                handlers.spawn(async move {
                    served.await;
                    drop(slot);
                });
            }
            Err(e) if transient(&e) => {
                tracing::warn!(%e, "accept failed, trying again shortly");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// The caller on a new connection, worked out while the peer is still what it was at connect. A peer that cannot
/// be identified, or is another user, is refused: `None`. `client`: the peer is an SSH client, itself the caller.
pub(crate) async fn identify(agent: &Agent, stream: &UnixStream, client: bool) -> Option<Resolved> {
    let peer = dybw_peer::peer_of_stream(stream).ok().filter(|p| p.uid == agent.uid);
    let Some(peer) = peer else {
        tracing::warn!("refused a connection from another user or an unidentifiable peer");
        return None;
    };
    let resolver = agent.resolver.clone();
    let resolve =
        async { if client { resolver.resolve_client_async(peer).await } else { resolver.resolve_async(peer).await } };
    // The resolver bounds the wait for files itself. Past this it has not even walked the process table: whether an AI
    // agent asks is not known, so the connection is refused rather than given any class.
    let resolved = tokio::time::timeout(agent.read_timeout, resolve).await;
    resolved.inspect_err(|_| tracing::warn!("refused a connection whose peer took too long to identify")).ok()
}

/// One connection. A peer of another uid, a slow or oversize or malformed or wrong-version request is dropped
/// without a reply and before any worker is touched. Returns true when the request was `StopAgent`, whose `Done`
/// has by then been written and the connection closed: only then may the agent stop.
pub async fn handle(agent: Arc<Agent>, mut stream: UnixStream) -> bool {
    // The peer is captured before anything is read, while its pid still names it; the policy re-checks it before a
    // reply.
    let Some(who) = identify(&agent, &stream, false).await else { return false };
    let Some(request) = read_request(&mut stream, agent.request_timeout).await else { return false };
    let stop = request.op == Op::StopAgent;
    // A `lock` and a stop are served however many requests wait on the user: they are what ends the wait. So is a
    // status, which waits for no one: a plain `dybw lock` asks for it first, to learn the default profile.
    let turn = agent.requests.try_acquire();
    let reply = if turn.is_ok() || matches!(request.op, Op::Lock { .. } | Op::StopAgent | Op::Status { .. }) {
        agent.dispatch_for(request.op, &who).await
    } else {
        tracing::warn!("too many requests at once: refused one");
        Reply::Error { error: AgentError::Busy }
    };
    // A refused stop (an AI-class caller) stops nothing.
    let stop = stop && reply == Reply::Done;
    respond(&mut stream, reply, agent.read_timeout).await;
    stop
}

/// Write the reply and close, within `limit`: a client that never reads cannot hold the connection open.
async fn respond(stream: &mut UnixStream, reply: Reply, limit: Duration) {
    let write = async {
        let _ = stream.write_all(&reply_frame(reply)).await;
        let _ = stream.shutdown().await;
    };
    if tokio::time::timeout(limit, write).await.is_err() {
        tracing::warn!("a client did not take its reply in time");
    }
}

/// A reply too large for a frame is an agent fault, answered as `Internal`, never dropped silently.
fn reply_frame(reply: Reply) -> Zeroizing<Vec<u8>> {
    encode(&Response::new(reply)).unwrap_or_else(|_| {
        let internal = Response::new(Reply::Error { error: AgentError::Internal });
        // Fixed and tiny: it always fits.
        encode(&internal).unwrap_or_default()
    })
}

/// The request on `stream`, or `None` on timeout, EOF, a read error, or a frame `decode_request` refuses.
async fn read_request(stream: &mut UnixStream, limit: Duration) -> Option<Request> {
    let frame = tokio::time::timeout(limit, read_frame(stream)).await.ok().flatten()?;
    // The error names a position or a version, never frame text.
    let request = decode_request(&frame).inspect_err(|e| tracing::warn!(%e, "refused a request frame"));
    request.ok().flatten().map(|(request, _)| request)
}

/// One whole frame, or only its header when that asks for more than [`MAX_FRAME`], for `decode_request` to refuse.
/// The buffer is allocated once at the frame's size, so no unwiped copy is left behind, and wiped on drop.
async fn read_frame(stream: &mut UnixStream) -> Option<Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.ok()?;
    let len = u32::from_be_bytes(header) as usize;
    let len = if len > MAX_FRAME { 0 } else { len };
    let mut frame = Zeroizing::new(vec![0; 4 + len]);
    let (head, body) = frame.split_at_mut(4);
    head.copy_from_slice(&header);
    stream.read_exact(body).await.ok()?;
    Some(frame)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::agent::testing::{agent, me};
    use dybw_proto::{Secret, decode_response};
    use tokio::net::UnixStream as Tokio;
    use tokio::task::JoinHandle;

    fn frame(json: &str) -> Vec<u8> {
        let mut out = (json.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(json.as_bytes());
        out
    }

    /// Send `bytes` over a connected pair, close the write side, and return what the agent answers.
    async fn answer(agent: &Arc<Agent>, bytes: &[u8], close: bool) -> Option<Reply> {
        let (mut client, server) = Tokio::pair().unwrap();
        let task = tokio::spawn(handle(agent.clone(), server));
        client.write_all(bytes).await.unwrap();
        if close {
            client.shutdown().await.unwrap();
        }
        let mut out = Vec::new();
        // A dropped peer with unread input is reset on Linux and closed cleanly on macOS: both mean no reply.
        let _ = client.read_to_end(&mut out).await;
        task.await.unwrap();
        decode_response(&out).unwrap().map(|(r, _)| r.reply)
    }

    fn status() -> Vec<u8> {
        frame(r#"{"version":1,"op":"status","profile":null}"#)
    }

    #[tokio::test]
    async fn the_accept_loop_serves_each_connection_and_ends_with_the_accept_error() {
        let mut first = Some(Tokio::pair().unwrap().0);
        let mut accept = || -> Accepting<'_> {
            let next = first.take().ok_or_else(|| std::io::Error::other("out of descriptors"));
            Box::pin(async { next })
        };
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let on = |_| -> Handling {
            let served = served.clone();
            Box::pin(async move {
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
        };
        let mut handlers = JoinSet::new();
        let e = accept_loop(&mut accept, &on, &slots(8), &mut handlers).await.unwrap_err();
        assert_eq!(e.to_string(), "out of descriptors");
        while handlers.join_next().await.is_some() {}
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    fn slots(n: usize) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(n))
    }

    #[tokio::test]
    async fn past_the_slots_a_client_is_not_even_accepted_until_one_is_done() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (accepted, done) = (Arc::new(AtomicUsize::new(0)), slots(0));
        let looped = tokio::spawn({
            let (accepted, done) = (accepted.clone(), done.clone());
            async move {
                let mut accept = || -> Accepting<'_> {
                    let nth = accepted.fetch_add(1, Ordering::SeqCst) + 1;
                    let next = if nth < 6 { Ok(Tokio::pair().unwrap().0) } else { Err(std::io::Error::other("sixth")) };
                    Box::pin(async { next })
                };
                let on = |_| -> Handling {
                    let done = done.clone();
                    Box::pin(async move { done.acquire().await.unwrap().forget() })
                };
                accept_loop(&mut accept, &on, &slots(3), &mut JoinSet::new()).await
            }
        });
        for (finished, expected) in [(0, 3), (2, 5)] {
            done.add_permits(finished);
            // Time enough for one accept too many to show.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(accepted.load(Ordering::SeqCst), expected);
        }
        done.add_permits(1);
        assert_eq!(looped.await.unwrap().unwrap_err().to_string(), "sixth");
    }

    #[tokio::test]
    async fn a_good_request_is_answered_once() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _) = agent(dir.path());
        let reply = answer(&agent, &status(), false).await.unwrap();
        assert!(matches!(reply, Reply::Status { .. }));
    }

    #[tokio::test]
    async fn a_peer_of_another_uid_is_dropped_before_any_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (mut agent, _) = agent(dir.path());
        Arc::get_mut(&mut agent).unwrap().uid = me() + 1;
        assert_eq!(answer(&agent, &status(), false).await, None);
        assert_eq!(agent.worker_count(), 0);
    }

    #[tokio::test]
    async fn bad_frames_are_dropped_before_any_vault_work() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _) = agent(dir.path());
        let oversize = ((dybw_proto::MAX_FRAME + 1) as u32).to_be_bytes();
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            ("oversize", oversize.to_vec(), false),
            ("unknown version", frame(r#"{"version":9,"op":"status","profile":null}"#), false),
            ("unknown op", frame(r#"{"version":1,"op":"decrypt"}"#), false),
            ("not json", frame("not json"), false),
            ("eof mid frame", status().get(..10).unwrap().to_vec(), true),
            ("nothing", vec![], true),
        ];
        for (name, bytes, close) in cases {
            assert_eq!(answer(&agent, &bytes, close).await, None, "{name}");
        }
        assert_eq!(agent.worker_count(), 0, "no worker started for any of them");
    }

    #[tokio::test]
    async fn a_request_takes_a_buffer_of_its_own_size_and_an_oversize_one_none() {
        let (mut client, mut server) = Tokio::pair().unwrap();
        client.write_all(&status()).await.unwrap();
        let got = read_frame(&mut server).await.unwrap();
        assert_eq!((got.capacity(), &got[..]), (status().len(), &status()[..]));
        let header = (MAX_FRAME as u32 + 1).to_be_bytes();
        client.write_all(&header).await.unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap().capacity(), 4);
        // The largest request is read whole.
        let largest = [&(MAX_FRAME as u32).to_be_bytes()[..], &vec![b' '; MAX_FRAME][..]].concat();
        let write = tokio::spawn(async move { client.write_all(&largest).await });
        assert_eq!(read_frame(&mut server).await.unwrap().capacity(), 4 + MAX_FRAME);
        write.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_silent_client_is_cut_off_after_the_read_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (mut agent, _) = agent(dir.path());
        assert!(agent.request_timeout <= Duration::from_secs(2), "it holds a connection a lock may need");
        Arc::get_mut(&mut agent).unwrap().request_timeout = Duration::from_millis(50);
        // The client sends half a header and then waits; the agent closes on it, well before the reply's time is up.
        let cut = answer(&agent, &[0, 0], false);
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), cut).await.unwrap(), None);
        assert_eq!(agent.worker_count(), 0);
    }

    #[test]
    fn a_reply_too_large_for_a_frame_becomes_internal() {
        let huge = Reply::Value { value: Secret::new("x".repeat(dybw_proto::MAX_REPLY + 1)) };
        let (r, _) = decode_response(&reply_frame(huge)).unwrap().unwrap();
        assert_eq!(r.reply, Reply::Error { error: AgentError::Internal });
        let (r, _) = decode_response(&reply_frame(Reply::Done)).unwrap().unwrap();
        assert_eq!(r.reply, Reply::Done);
    }

    fn ask(path: &std::path::Path, op: Op) -> Reply {
        use std::io::{Read, Write};
        let mut s = std::os::unix::net::UnixStream::connect(path).unwrap();
        s.write_all(&encode(&dybw_proto::Request::new(op)).unwrap()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        decode_response(&buf).unwrap().unwrap().0.reply
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_agent_is_refused_while_the_first_answers_and_stop_ends_serve() {
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (agent, _) = agent(dir.path());
        let sock_dir = dir.path().join("run");
        let (listener, _lock) = crate::socket::bind(&sock_dir, me()).unwrap();
        let served = tokio::spawn(serve(agent.clone(), listener, None, std::future::pending::<std::io::Result<()>>()));
        let path = sock_dir.join("agent.sock");

        assert!(crate::socket::bind(&sock_dir, me()).is_err(), "the live socket is not replaced");
        let first = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || ask(&path, Op::Status { profile: None })).await.unwrap()
        };
        assert!(matches!(first, Reply::Status { .. }), "the first agent still answers");

        let stopped = tokio::task::spawn_blocking(move || ask(&path, Op::StopAgent)).await.unwrap();
        assert_eq!(stopped, Reply::Done);
        served.await.unwrap().unwrap();
        assert_eq!(agent.worker_count(), 0, "workers are stopped on the way out");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serve_also_ends_on_its_shutdown_signal() {
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (agent, _) = agent(dir.path());
        let (listener, _lock) = crate::socket::bind(&dir.path().join("run"), me()).unwrap();
        serve(agent, listener, None, async { Ok(()) }).await.unwrap();
    }

    #[tokio::test]
    async fn a_transient_accept_error_is_retried_after_a_pause() {
        use rustix::io::Errno;
        let mut script: Vec<std::io::Result<Tokio>> = vec![
            Err(std::io::Error::other("dead socket")),
            Ok(Tokio::pair().unwrap().0),
            Err(Errno::CONNABORTED.into()),
            Err(Errno::MFILE.into()),
        ];
        let mut accept = || -> Accepting<'_> {
            let next = script.pop().unwrap();
            Box::pin(async { next })
        };
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let on = |_| -> Handling {
            let served = served.clone();
            Box::pin(async move {
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
        };
        let (mut handlers, started) = (JoinSet::new(), std::time::Instant::now());
        // One slot: a failed accept gives it back.
        let e = accept_loop(&mut accept, &on, &slots(1), &mut handlers).await.unwrap_err();
        assert_eq!(e.to_string(), "dead socket", "out of descriptors and an aborted connection pass");
        assert!(started.elapsed() >= 2 * ACCEPT_BACKOFF, "each after a pause");
        while handlers.join_next().await.is_some() {}
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!transient(&std::io::Error::other("x")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_accept_error_on_the_ssh_socket_ends_serve_too() {
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (agent, _) = agent(dir.path());
        let (listener, _lock) = crate::socket::bind(&dir.path().join("run"), me()).unwrap();
        // A connected stream posing as a listener: once readable, accept(2) on it fails.
        let (fake, mut other) = std::os::unix::net::UnixStream::pair().unwrap();
        fake.set_nonblocking(true).unwrap();
        std::io::Write::write_all(&mut other, b"x").unwrap();
        let ssh_listener = std::os::unix::net::UnixListener::from(std::os::fd::OwnedFd::from(fake));
        let ssh =
            Arc::new(crate::ssh_agent::SshAgent::new(agent.clone(), vec![], Arc::new(crate::ssh_agent::RefuseAll)));
        let served = serve(agent, listener, Some((ssh_listener, ssh)), std::future::pending::<std::io::Result<()>>());
        assert!(tokio::time::timeout(Duration::from_secs(5), served).await.unwrap().is_err());
    }

    #[tokio::test]
    async fn only_a_delivered_stop_agent_asks_the_agent_to_stop() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _) = agent(dir.path());
        for (op, stops) in [("status", false), ("stop_agent", true)] {
            let (mut client, server) = Tokio::pair().unwrap();
            let task = tokio::spawn(handle(agent.clone(), server));
            let json = if op == "status" {
                r#"{"version":1,"op":"status","profile":null}"#
            } else {
                r#"{"version":1,"op":"stop_agent"}"#
            };
            client.write_all(&frame(json)).await.unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            // The reply and the close come first; the flag is what tells `serve` to stop afterwards.
            assert_eq!(task.await.unwrap(), stops, "{op}");
            assert!(!out.is_empty());
        }
    }

    #[tokio::test]
    async fn a_client_that_never_reads_cannot_hold_the_reply_open() {
        let (_client, mut server) = Tokio::pair().unwrap();
        let big = Reply::Value { value: Secret::new("x".repeat(MAX_FRAME - 100)) };
        // Far more than a socket buffer holds, and nobody reads it.
        let done = tokio::time::timeout(Duration::from_secs(10), respond(&mut server, big, Duration::from_millis(50)));
        assert!(done.await.is_ok(), "the write must give up at the timeout");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serve_answers_connections_in_flight_before_it_stops_the_workers() {
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (mut agent, _) = agent(dir.path());
        Arc::get_mut(&mut agent).unwrap().request_timeout = Duration::from_secs(5);
        let (listener, _lock) = crate::socket::bind(&dir.path().join("run"), me()).unwrap();
        let path = dir.path().join("run/agent.sock");
        let served = tokio::spawn(serve(agent.clone(), listener, None, std::future::pending::<std::io::Result<()>>()));
        // A connects first and is slow; B stops the agent meanwhile.
        let slow = {
            let (path, ready) = (path.clone(), tokio::sync::oneshot::channel::<()>());
            let (tx, rx) = ready;
            let reply = tokio::task::spawn_blocking(move || {
                use std::io::{Read, Write};
                let mut s = std::os::unix::net::UnixStream::connect(&path).unwrap();
                tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(400));
                s.write_all(&encode(&dybw_proto::Request::new(Op::Status { profile: None })).unwrap()).unwrap();
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).unwrap();
                decode_response(&buf).unwrap().unwrap().0.reply
            });
            rx.await.unwrap();
            reply
        };
        let stopped = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || ask(&path, Op::StopAgent)).await.unwrap()
        };
        assert_eq!(stopped, Reply::Done);
        assert!(matches!(slow.await.unwrap(), Reply::Status { .. }), "the connection in flight was served, not cut");
        served.await.unwrap().unwrap();
    }

    /// `op` over the real socket of [`crowded`].
    fn asked(dir: &tempfile::TempDir, op: Op) -> JoinHandle<Reply> {
        let path = dir.path().join("run/agent.sock");
        tokio::task::spawn_blocking(move || ask(&path, op))
    }

    /// A `serve` with room for two requests, both unlocks waiting on a pinentry nobody answers.
    async fn crowded() -> (tempfile::TempDir, Arc<Agent>, JoinHandle<std::io::Result<()>>, Vec<JoinHandle<Reply>>) {
        use crate::agent::testing::{agent_world, seed_credentials};
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (agent, _, host) = agent_world(dir.path());
        let agent = Arc::new(Arc::into_inner(agent).unwrap().with_requests(2));
        seed_credentials(&agent, "work");
        host.answer(crate::host::fake::Answer::Hang);
        let (listener, lock) = crate::socket::bind(&dir.path().join("run"), me()).unwrap();
        let served = tokio::spawn({
            let agent = agent.clone();
            async move {
                let _lock = lock;
                serve(agent, listener, None, std::future::pending::<std::io::Result<()>>()).await
            }
        });
        let waiting = (0..2).map(|_| asked(&dir, Op::Unlock { profile: None })).collect();
        let full = || agent.requests.available_permits() == 0 && !host.world().asked.is_empty();
        crate::read_tests::until(full).await;
        (dir, agent, served, waiting)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lock_gets_through_while_every_request_waits_on_a_question() {
        let (dir, agent, served, waiting) = crowded().await;
        // More requests than there are spare connections: each is refused at once and waits for nothing.
        let more = 2 * crate::agent::SPARE_CONNECTIONS;
        let list = || Op::List { profile: None, fields: vec![], folder: None };
        let more: Vec<_> = (0..more).map(|_| asked(&dir, list())).collect();
        for refused in more {
            assert_eq!(refused.await.unwrap(), Reply::Error { error: AgentError::Busy });
        }
        // What a plain `dybw lock` and `rbw lock` send: a status for the name of the default profile, then the lock.
        let soon = Duration::from_secs(5);
        let status = tokio::time::timeout(soon, asked(&dir, Op::Status { profile: None })).await.unwrap().unwrap();
        let Reply::Status { mut profiles, .. } = status else { panic!("{status:?}") };
        let target = dybw_proto::Target::Profile(profiles.remove(0).profile);
        let lock = asked(&dir, Op::Lock { target });
        assert_eq!(tokio::time::timeout(soon, lock).await.unwrap().unwrap(), Reply::Done);
        // It ended the wait, and the places are free again.
        for w in waiting {
            assert_eq!(w.await.unwrap(), Reply::Error { error: AgentError::Locked });
        }
        crate::read_tests::until(|| agent.requests.available_permits() == 2).await;
        assert!(matches!(asked(&dir, Op::Status { profile: None }).await.unwrap(), Reply::Status { .. }));
        agent.stop.notify_one();
        served.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_gets_through_while_every_request_waits_on_a_question() {
        let (dir, agent, served, _waiting) = crowded().await;
        let stop = asked(&dir, Op::StopAgent);
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), stop).await.unwrap().unwrap(), Reply::Done);
        // A lock ends the two unlocks, so nothing is left to drain.
        assert_eq!(agent.dispatch(Op::Lock { target: dybw_proto::Target::All }).await, Reply::Done);
        served.await.unwrap().unwrap();
        assert_eq!(agent.worker_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_waiting_on_the_user_does_not_hold_the_shutdown_for_ever() {
        use crate::agent::testing::{agent_world, seed_credentials};
        use crate::host::fake::Answer;
        let dir = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
        let (mut agent, _, host) = agent_world(dir.path());
        Arc::get_mut(&mut agent).unwrap().drain_timeout = Duration::from_millis(100);
        seed_credentials(&agent, "work");
        host.answer(Answer::Hang);
        let (listener, _lock) = crate::socket::bind(&dir.path().join("run"), me()).unwrap();
        let path = dir.path().join("run/agent.sock");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served =
            tokio::spawn(serve(
                agent.clone(),
                listener,
                None,
                async move { stopped.await.map_err(std::io::Error::other) },
            ));
        // An unlock that waits on a pinentry nobody answers.
        let waiting = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut s = std::os::unix::net::UnixStream::connect(&path).unwrap();
            s.write_all(&encode(&dybw_proto::Request::new(Op::Unlock { profile: None })).unwrap()).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            buf
        });
        while host.world().asked.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), served).await;
        assert!(ended.unwrap().unwrap().is_ok());
        assert!(waiting.await.unwrap().is_empty(), "the cancelled request got no reply");
        assert_eq!(agent.worker_count(), 0, "and the workers are stopped");
    }
}
