//! A WebSocket session after an accepted handshake. Messages are reassembled, so
//! that a fragment cannot hide a marker or a value, and checked one by one.

use super::{
    PAUSE, Relay, Reserved, locked,
    text::{Encoding, Masker, Progress, STEP, Secrets, find, replace},
};
use hyper::{
    StatusCode,
    upgrade::{OnUpgrade, Upgraded},
};
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::watch,
    task::yield_now,
    time::timeout,
};
use tokio_tungstenite::tungstenite::{
    Error,
    protocol::frame::{
        FrameHeader, FrameSocket,
        coding::{Control, Data, OpCode},
    },
};
use zeroize::Zeroizing;

const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// Limit of every control frame, including the code of a close frame.
const MAX_CONTROL: usize = 125;
/// How long one side may take to answer a close.
const CLOSING: Duration = Duration::from_secs(10);

type Io = TokioIo<Upgraded>;

/// Why the proxy ends a session itself. Without a code the peer just disconnected.
struct End(Option<(u16, String)>);

impl End {
    fn new(code: u16, reason: impl Into<String>) -> Self {
        Self(Some((code, reason.into())))
    }

    fn protocol() -> Self {
        Self::new(1002, "protocol error")
    }

    fn too_large() -> Self {
        Self::new(1009, "message exceeds 16 MiB")
    }
}

/// Both upgraded connections and the values that must not reach the client.
pub(super) struct Session {
    client: OnUpgrade,
    upstream: OnUpgrade,
    secrets: Mutex<Arc<Secrets>>,
    locks: watch::Receiver<()>,
}

/// One complete data message or control frame.
struct Message {
    opcode: OpCode,
    payload: Zeroizing<Vec<u8>>,
    /// Share of the buffer budget, returned when the message has been handled.
    _reserved: Option<Reserved>,
}

/// Reassembles messages from one side.
struct Reader<'a> {
    relay: &'a Relay,
    io: ReadHalf<Io>,
    frames: FrameSocket<VecDeque<u8>>,
    /// Frames of a client are masked, frames of a server are not.
    masked: bool,
    partial: Option<(OpCode, Zeroizing<Vec<u8>>)>,
    reserved: Option<Reserved>,
}

impl<'a> Reader<'a> {
    fn new(relay: &'a Relay, io: ReadHalf<Io>, masked: bool) -> Self {
        Self {
            relay,
            io,
            frames: FrameSocket::new(VecDeque::new()),
            masked,
            partial: None,
            reserved: None,
        }
    }

    async fn next(&mut self) -> Result<Message, End> {
        let mut buffer = Zeroizing::new([0; 16 * 1024]);
        loop {
            let frame = match self.frames.read(Some(MAX_MESSAGE)) {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    let read = self.io.read(&mut *buffer);
                    let read = if self.reserved.is_some() {
                        let stalled = |_| End::new(1008, "a message stopped arriving");
                        timeout(PAUSE, read).await.map_err(stalled)?
                    } else {
                        read.await
                    };
                    let n = read.map_err(|_| End(None))?;
                    if n == 0 {
                        return Err(End(None));
                    }
                    if !self.relay.reserve(&mut self.reserved, n) {
                        return Err(End::new(1013, "too many large messages, try again later"));
                    }
                    self.frames.get_mut().extend(&buffer[..n]);
                    continue;
                }
                Err(Error::Capacity(_)) => return Err(End::too_large()),
                Err(_) => return Err(End::protocol()),
            };
            let header = frame.header().clone();
            if header.rsv1 || header.rsv2 || header.rsv3 || header.mask.is_some() != self.masked {
                return Err(End::protocol());
            }
            let mut payload = Zeroizing::new(frame.payload().to_vec());
            apply(header.mask, &mut payload);
            match header.opcode {
                OpCode::Control(Control::Close | Control::Ping | Control::Pong)
                    if header.is_final && payload.len() <= MAX_CONTROL =>
                {
                    if self.partial.is_none() {
                        self.reserved = None;
                    }
                    return Ok(Message {
                        opcode: header.opcode,
                        payload,
                        _reserved: None,
                    });
                }
                OpCode::Data(Data::Text | Data::Binary) if self.partial.is_none() => {
                    self.partial = Some((header.opcode, payload));
                }
                OpCode::Data(Data::Continue) => {
                    let (_, partial) = self.partial.as_mut().ok_or_else(End::protocol)?;
                    let size = partial.len() + payload.len();
                    if size > MAX_MESSAGE {
                        return Err(End::too_large());
                    }
                    if size > partial.capacity() {
                        // Grow into a new buffer so that the old one is wiped.
                        let mut larger =
                            Zeroizing::new(Vec::with_capacity((2 * size).min(MAX_MESSAGE)));
                        larger.extend_from_slice(partial);
                        *partial = larger;
                    }
                    partial.extend_from_slice(&payload);
                }
                _ => return Err(End::protocol()),
            }
            if header.is_final
                && let Some((opcode, payload)) = self.partial.take()
            {
                return Ok(Message {
                    opcode,
                    payload,
                    _reserved: self.reserved.take(),
                });
            }
        }
    }
}

/// XOR with the frame mask, which works in both directions.
fn apply(mask: Option<[u8; 4]>, payload: &mut [u8]) {
    if let Some(mask) = mask {
        for (byte, key) in payload.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= key;
        }
    }
}

/// Writes whole frames to one side.
struct Writer {
    io: WriteHalf<Io>,
    masked: bool,
    /// Set while a frame is incomplete, after which nothing else may follow.
    broken: bool,
}

impl Writer {
    async fn send(&mut self, opcode: OpCode, payload: &[u8]) -> Result<(), End> {
        if self.broken {
            return Err(End(None));
        }
        let mask = if self.masked {
            let mut mask = [0; 4];
            SystemRandom::new().fill(&mut mask).map_err(|_| End(None))?;
            Some(mask)
        } else {
            None
        };
        let header = FrameHeader {
            opcode,
            mask,
            ..FrameHeader::default()
        };
        let length = payload.len() as u64;
        let mut frame = Zeroizing::new(Vec::with_capacity(header.len(length) + payload.len()));
        header.format(length, &mut *frame).map_err(|_| End(None))?;
        let start = frame.len();
        frame.extend_from_slice(payload);
        apply(mask, &mut frame[start..]);
        self.broken = true;
        self.io.write_all(&frame).await.map_err(|_| End(None))?;
        self.io.flush().await.map_err(|_| End(None))?;
        self.broken = false;
        Ok(())
    }

    /// Announce the end if a frame boundary allows it.
    async fn close(&mut self, (code, reason): &(u16, String)) {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(reason.as_bytes());
        shorten(&mut payload);
        let _ = self.send(OpCode::Control(Control::Close), &payload).await;
    }
}

/// Mask one complete text in small steps, so that other tasks can run in between.
async fn append_masked(secrets: &Arc<Secrets>, text: &[u8], out: &mut Vec<u8>) -> Result<(), End> {
    let mut masker = Masker::new(Arc::clone(secrets));
    for part in text.chunks(STEP) {
        masker.feed(part);
        settle(&mut masker, out).await?;
    }
    masker.end();
    settle(&mut masker, out).await
}

async fn settle(masker: &mut Masker, out: &mut Vec<u8>) -> Result<(), End> {
    loop {
        match masker.step(out, MAX_MESSAGE) {
            Progress::More => yield_now().await,
            Progress::Done => {
                yield_now().await;
                return Ok(());
            }
            Progress::Full => return Err(End::too_large()),
        }
    }
}

/// Fit a control payload without cutting a UTF-8 character.
fn shorten(payload: &mut Vec<u8>) {
    if payload.len() > MAX_CONTROL {
        let mut end = MAX_CONTROL;
        while payload[end] & 0xc0 == 0x80 && end > 0 {
            end -= 1;
        }
        payload.truncate(end);
    }
}

impl Session {
    pub(super) fn new(
        client: OnUpgrade,
        upstream: OnUpgrade,
        secrets: Arc<Secrets>,
        locks: watch::Receiver<()>,
    ) -> Self {
        Self {
            client,
            upstream,
            secrets: Mutex::new(secrets),
            locks,
        }
    }

    /// Relay until one side closes, a message is refused or the vault locks. The
    /// caller ends the session together with its run.
    pub(super) async fn run(mut self, relay: &Relay) {
        let Ok((client, upstream)) = tokio::try_join!(&mut self.client, &mut self.upstream) else {
            return;
        };
        let (client_read, client_write) = split(TokioIo::new(client));
        let (upstream_read, upstream_write) = split(TokioIo::new(upstream));
        let mut client_read = Reader::new(relay, client_read, true);
        let mut upstream_read = Reader::new(relay, upstream_read, false);
        let mut client_write = Writer {
            io: client_write,
            masked: false,
            broken: false,
        };
        let mut upstream_write = Writer {
            io: upstream_write,
            masked: true,
            broken: false,
        };
        let end = {
            let up = self.to_upstream(relay, &mut client_read, &mut upstream_write);
            let down = self.to_client(&mut upstream_read, &mut client_write);
            let (mut up, mut down) = (std::pin::pin!(up), std::pin::pin!(down));
            let mut locks = self.locks.clone();
            let both = async {
                // After a forwarded close the other side gets time to answer it.
                tokio::select! {
                    end = &mut up => match end {
                        Ok(()) => timeout(CLOSING, down).await.unwrap_or(Ok(())),
                        end => end,
                    },
                    end = &mut down => match end {
                        Ok(()) => timeout(CLOSING, up).await.unwrap_or(Ok(())),
                        end => end,
                    },
                }
            };
            tokio::select! {
                biased;
                _ = locks.changed() => Err(End::new(1008, "the vault was locked")),
                end = both => end,
            }
        };
        if let Err(End(Some(close))) = &end {
            let _ = timeout(CLOSING, async {
                tokio::join!(client_write.close(close), upstream_write.close(close))
            })
            .await;
        }
        let _ = timeout(CLOSING, async {
            let _ = tokio::join!(client_write.io.shutdown(), upstream_write.io.shutdown());
            // Unread input would reset the connection and lose the close frame.
            if end.is_err() {
                while client_read.next().await.is_ok() {}
            }
        })
        .await;
    }

    /// Replace markers. Every message that contains one is a new decision.
    async fn to_upstream(
        &self,
        relay: &Relay,
        from: &mut Reader<'_>,
        to: &mut Writer,
    ) -> Result<(), End> {
        loop {
            let Message {
                opcode,
                payload,
                _reserved,
            } = from.next().await?;
            if let OpCode::Control(control) = opcode {
                to.send(opcode, &payload).await?;
                if control == Control::Close {
                    return Ok(());
                }
                continue;
            }
            let hits = find(&payload, &relay.run.markers);
            if hits.is_empty() {
                to.send(opcode, &payload).await?;
                continue;
            }
            let used: BTreeMap<_, _> = hits.iter().map(|hit| (hit.key, true)).collect();
            let run = Arc::clone(&relay.run);
            let (filled, values) = relay
                .release(used, move |values: super::Values| {
                    let json = serde_json::from_slice::<serde::de::IgnoredAny>(&payload).is_ok();
                    let encoding = if json { Encoding::Json } else { Encoding::Raw };
                    match replace(&payload, &hits, &values, encoding, MAX_MESSAGE) {
                        Some(filled) => Ok((filled, values)),
                        None => Err(crate::vault::Refusal {
                            name: run.names[hits[0].key].clone(),
                            reason: "too_large",
                        }),
                    }
                })
                .await
                .map_err(|failure| match failure.status {
                    StatusCode::PAYLOAD_TOO_LARGE => End::new(1009, failure.reason),
                    _ => End::new(1008, failure.reason),
                })?;
            // A key rotated since the handshake has a value that is not masked yet.
            for (value, marker) in values.into_iter().zip(&relay.run.markers) {
                if let Some(value) = value {
                    let mut secrets = locked(&self.secrets);
                    if !secrets.contains(&value) {
                        *secrets = Arc::new(secrets.with(value, marker.clone()));
                    }
                }
            }
            to.send(opcode, &filled).await?;
        }
    }

    /// Mask values in messages and in the text of control frames.
    async fn to_client(&self, from: &mut Reader<'_>, to: &mut Writer) -> Result<(), End> {
        loop {
            let Message {
                opcode,
                payload,
                _reserved,
            } = from.next().await?;
            let secrets = Arc::clone(&locked(&self.secrets));
            let closing = opcode == OpCode::Control(Control::Close);
            let (code, text) = payload.split_at(if closing { payload.len().min(2) } else { 0 });
            let mut masked = Vec::with_capacity(payload.len());
            masked.extend_from_slice(code);
            append_masked(&secrets, text, &mut masked).await?;
            if matches!(opcode, OpCode::Control(_)) {
                shorten(&mut masked);
            }
            to.send(opcode, &masked).await?;
            if closing {
                return Ok(());
            }
        }
    }
}
