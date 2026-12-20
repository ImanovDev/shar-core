use crate::{client, server, GrowthBudget, ReceiveAutotune, RecvStream};

use bytes::Bytes;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

const INITIAL: usize = 65_535;
const CHUNK: usize = 16 * 1024;
const MIB: usize = 1 << 20;

type Frames = Arc<Mutex<Vec<(u8, u8, u32, Vec<u8>)>>>;

#[derive(Clone)]
struct OneWay(Arc<AtomicU64>);

impl OneWay {
    fn new(delay: Duration) -> Self {
        OneWay(Arc::new(AtomicU64::new(delay.as_micros() as u64)))
    }

    fn get(&self) -> Duration {
        Duration::from_micros(self.0.load(Ordering::Relaxed))
    }

    fn set(&self, delay: Duration) {
        self.0.store(delay.as_micros() as u64, Ordering::Relaxed);
    }
}

fn direction<R, W>(mut from: R, mut to: W, bytes_per_ms: usize, delay: OneWay, tap: Frames)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut free_at = Instant::now();
        let mut parse = Vec::new();
        loop {
            let mut buf = vec![0; CHUNK];
            let n = match from.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.truncate(n);
            parse.extend_from_slice(&buf);
            parse_frames(&mut parse, &tap);
            let wire = Duration::from_micros((n * 1000 / bytes_per_ms) as u64);
            free_at = free_at.max(Instant::now()) + wire;
            if tx.send((free_at + delay.get(), buf)).is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        while let Some((at, buf)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&buf).await.is_err() {
                return;
            }
        }
    });
}

fn parse_frames(buf: &mut Vec<u8>, tap: &Frames) {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if buf.starts_with(PREFACE) {
        buf.drain(..PREFACE.len());
    }
    while buf.len() >= 9 {
        let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
        if buf.len() < 9 + len {
            return;
        }
        let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
        let frame = (buf[3], buf[4], stream, buf[9..9 + len].to_vec());
        tap.lock().unwrap().push(frame);
        buf.drain(..9 + len);
    }
}

struct Link {
    client: DuplexStream,
    server: DuplexStream,
    from_client: Frames,
    from_server: Frames,
    one_way: OneWay,
}

fn link(bytes_per_ms: usize, one_way: Duration) -> Link {
    asymmetric_link(bytes_per_ms, bytes_per_ms, one_way)
}

fn asymmetric_link(down_per_ms: usize, up_per_ms: usize, one_way: Duration) -> Link {
    let (client, client_relay) = tokio::io::duplex(CHUNK);
    let (server, server_relay) = tokio::io::duplex(CHUNK);
    let (client_read, client_write) = tokio::io::split(client_relay);
    let (server_read, server_write) = tokio::io::split(server_relay);
    let from_client = Frames::default();
    let from_server = Frames::default();
    let one_way = OneWay::new(one_way);
    direction(
        client_read,
        server_write,
        up_per_ms,
        one_way.clone(),
        from_client.clone(),
    );
    direction(
        server_read,
        client_write,
        down_per_ms,
        one_way.clone(),
        from_server.clone(),
    );
    Link {
        client,
        server,
        from_client,
        from_server,
        one_way,
    }
}

fn request() -> http::Request<()> {
    http::Request::builder()
        .uri("http://example.test/")
        .body(())
        .unwrap()
}

async fn send_body(mut send: crate::SendStream<Bytes>, mut left: usize) {
    while left > 0 {
        send.reserve_capacity(left.min(4 * CHUNK));
        let Some(Ok(capacity)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
            return;
        };
        let n = capacity.min(left);
        if send.send_data(Bytes::from(vec![7; n]), false).is_err() {
            return;
        }
        left -= n;
    }
    std::future::pending::<()>().await;
}

fn serve_downloads(io: DuplexStream, body: usize) {
    tokio::spawn(async move {
        let mut server = server::handshake(io).await.unwrap();
        while let Some(Ok((_, mut respond))) = server.accept().await {
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(send_body(send, body));
        }
    });
}

async fn autotuned_client(
    io: DuplexStream,
    autotune: ReceiveAutotune,
) -> (client::SendRequest<Bytes>, crate::PingPong) {
    let (sender, mut connection) = client::Builder::new()
        .connection_window_on_receive(true)
        .receive_autotune(autotune)
        .handshake(io)
        .await
        .unwrap();
    let ping = connection.ping_pong().unwrap();
    tokio::spawn(connection);
    (sender, ping)
}

async fn open(sender: &client::SendRequest<Bytes>) -> RecvStream {
    let (response, _) = sender
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(request(), true)
        .unwrap();
    response.await.unwrap().into_body()
}

async fn read(body: &mut RecvStream, n: usize) -> usize {
    let mut read = 0;
    while read < n {
        let next = tokio::time::timeout(Duration::from_secs(30), body.data());
        let chunk = next.await.expect("DATA stalled").unwrap().unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        read += chunk.len();
    }
    read
}

async fn ping_rtt(ping: &mut crate::PingPong) -> Duration {
    let start = Instant::now();
    ping.ping(crate::Ping::opaque()).await.unwrap();
    start.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_download_grows_its_window_to_carry_the_link_and_no_further() {
    const RATE: usize = 64 * 1024;
    const ONE_WAY: Duration = Duration::from_millis(10);
    const BDP: usize = RATE * 20;
    const BODY: usize = 64 * MIB;
    let link = link(RATE, ONE_WAY);
    serve_downloads(link.server, BODY);
    let budget = GrowthBudget::new(16 * MIB);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, budget.clone());
    let (sender, mut ping) = autotuned_client(link.client, autotune).await;
    let mut body = open(&sender).await;
    let start = Instant::now();
    let first = read(&mut body, BODY / 2).await;
    let half = start.elapsed();
    let ideal = Duration::from_millis((BODY / 2 / RATE) as u64);
    assert!(half < ideal * 5 / 4, "{half:?} for {ideal:?} of link time");
    let growth = 16 * MIB - budget.available();
    assert!(growth + INITIAL >= BDP, "{growth} bytes of growth");
    assert!(growth + INITIAL <= 4 * BDP, "{growth} bytes of growth");
    let rtt = ping_rtt(&mut ping).await;
    assert!(rtt <= ONE_WAY * 2 * 2, "{rtt:?} with the download running");
    read(&mut body, BODY - first).await;
    let settled = 16 * MIB - budget.available();
    assert!(
        settled + INITIAL <= 2 * BDP,
        "{settled} bytes of growth at the end"
    );

    let frames = link.from_client.lock().unwrap();
    let settings: Vec<_> = frames.iter().filter(|f| f.0 == 4 && f.1 == 0).collect();
    assert_eq!(settings.len(), 1, "a SETTINGS beyond the first");
    assert!(!settings[0].3.chunks(6).any(|s| s[..2] == [0, 4]));
    let stream_credit: usize = frames
        .iter()
        .filter(|f| f.0 == 8 && f.2 == 1)
        .map(|f| u32::from_be_bytes(f.3[..4].try_into().unwrap()) as usize)
        .sum();
    assert!(stream_credit >= BODY - INITIAL);
    let pings = frames.iter().filter(|f| f.0 == 6 && f.1 == 0).count();
    let seconds = start.elapsed().as_secs() as usize;
    assert!(pings <= seconds + 3, "{pings} PINGs in {seconds} s");
    drop(frames);
    drop(body);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(budget.available(), 16 * MIB);
}

#[tokio::test(start_paused = true)]
async fn parallel_downloads_share_the_link_without_a_connection_bottleneck() {
    const RATE: usize = 64 * 1024;
    const BODY: usize = 8 * MIB;
    let link = link(RATE, Duration::from_millis(10));
    serve_downloads(link.server, BODY);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(16 * MIB));
    let (sender, _ping) = autotuned_client(link.client, autotune).await;
    let start = Instant::now();
    let mut readers = Vec::new();
    for _ in 0..8 {
        let mut body = open(&sender).await;
        readers.push(tokio::spawn(async move { read(&mut body, BODY).await }));
    }
    for reader in readers {
        reader.await.unwrap();
    }
    let ideal = Duration::from_millis((8 * BODY / RATE) as u64);
    assert!(start.elapsed() < ideal * 5 / 4, "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn stalled_and_slow_readers_never_grow() {
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_downloads(link.server, 64 * MIB);
    let budget = GrowthBudget::new(16 * MIB);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, budget.clone());
    let (sender, _ping) = autotuned_client(link.client, autotune).await;
    let mut stalled = open(&sender).await;
    let mut slow = open(&sender).await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        read(&mut slow, 1).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(budget.available(), 16 * MIB);
    assert_eq!(stalled.flow_control().used_capacity(), INITIAL);
    assert!(slow.flow_control().used_capacity() <= INITIAL);
    read(&mut stalled, INITIAL).await;
}

#[tokio::test(start_paused = true)]
async fn a_server_holds_no_more_than_initial_windows_and_its_budget() {
    const STREAMS: usize = 40;
    const BUDGET: usize = MIB;
    let link = link(64 * 1024, Duration::from_millis(5));
    let budget = GrowthBudget::new(BUDGET);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, budget.clone());
    let (bodies_tx, mut bodies) = mpsc::unbounded_channel::<RecvStream>();
    let io = link.server;
    tokio::spawn(async move {
        let mut server = server::Builder::new()
            .connection_window_on_receive(true)
            .receive_autotune(autotune)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        let mut responds = Vec::new();
        while let Some(Ok((request, respond))) = server.accept().await {
            bodies_tx.send(request.into_body()).unwrap();
            responds.push(respond);
        }
    });
    let (mut sender, connection) = client::handshake(link.client).await.unwrap();
    tokio::spawn(connection);
    for _ in 0..STREAMS {
        sender = sender.ready().await.unwrap();
        let (_, send) = sender.send_request(request(), false).unwrap();
        tokio::spawn(send_body(send, usize::MAX));
    }
    let mut held = Vec::new();
    for i in 0..STREAMS {
        let mut body = bodies.recv().await.unwrap();
        if i < 4 {
            read(&mut body, 4 * MIB).await;
        }
        held.push(body);
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let unread: usize = held
        .iter_mut()
        .map(|b| b.flow_control().used_capacity())
        .sum();
    assert!(budget.available() < BUDGET / 2, "the readers did not grow");
    assert!(unread >= STREAMS * INITIAL, "{unread} unread bytes");
    assert!(
        unread <= STREAMS * INITIAL + BUDGET,
        "{unread} unread bytes past {} streams' windows and the budget",
        STREAMS
    );
}

#[tokio::test(start_paused = true)]
async fn connections_sharing_a_budget_grow_within_it_and_return_it() {
    const SHARED: usize = 512 * 1024;
    let budget = GrowthBudget::new(SHARED);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, budget.clone());
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let link = link(64 * 1024, Duration::from_millis(10));
        serve_downloads(link.server, 64 * MIB);
        let (sender, _ping) = autotuned_client(link.client, autotune.clone()).await;
        tasks.push(tokio::spawn(async move {
            let mut body = open(&sender).await;
            read(&mut body, 8 * MIB).await;
            (sender, body)
        }));
    }
    let mut held = Vec::new();
    for task in tasks {
        held.push(task.await.unwrap());
    }
    assert!(budget.available() < SHARED / 4);
    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(budget.available(), SHARED);
}

#[tokio::test(start_paused = true)]
async fn the_rtt_ping_carries_its_payload_and_waits_for_its_gate() {
    const PAYLOAD: [u8; 8] = [9, 8, 7, 6, 5, 4, 3, 2];
    let link = link(64 * 1024, Duration::from_millis(10));
    let gate = Arc::new(AtomicBool::new(false));
    let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(MIB))
        .rtt_ping_payload(PAYLOAD)
        .rtt_ping_after(gate.clone());
    let io = link.server;
    tokio::spawn(async move {
        let mut server = server::Builder::new()
            .receive_autotune(autotune)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        let mut held = Vec::new();
        while let Some(Ok((request, respond))) = server.accept().await {
            let mut body = request.into_body();
            tokio::spawn(async move {
                while let Some(Ok(chunk)) = body.data().await {
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
            });
            held.push(respond);
        }
    });
    let (sender, connection) = client::handshake(link.client).await.unwrap();
    tokio::spawn(connection);
    let (_, send) = sender
        .ready()
        .await
        .unwrap()
        .send_request(request(), false)
        .unwrap();
    tokio::spawn(send_body(send, usize::MAX));
    let pings = |frames: &Frames| -> Vec<Vec<u8>> {
        let frames = frames.lock().unwrap();
        frames
            .iter()
            .filter(|f| f.0 == 6 && f.1 & 1 == 0)
            .map(|f| f.3.clone())
            .collect()
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(pings(&link.from_server).is_empty());
    gate.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent = pings(&link.from_server);
    assert!(sent.len() >= 3, "{} PINGs", sent.len());
    assert!(sent.len() <= 6, "{} PINGs", sent.len());
    assert!(sent.iter().all(|payload| payload[..] == PAYLOAD));
}

const FLOOR: u32 = 256 * 1024;

fn serve_capped_downloads(io: DuplexStream, body: usize) {
    tokio::spawn(async move {
        let mut server = server::Builder::new()
            .send_cap(FLOOR, None)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((_, mut respond))) = server.accept().await {
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(send_body(send, body));
        }
    });
}

async fn xnet_client(io: DuplexStream) -> client::SendRequest<Bytes> {
    let (sender, connection) = client::Builder::new()
        .initial_window_size(4 * MIB as u32)
        .initial_connection_window_size(64 * MIB as u32)
        .eager_window_updates(true)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();
    tokio::spawn(connection);
    sender
}

#[tokio::test(start_paused = true)]
async fn capped_downloads_whose_readers_stop_or_crawl_hold_the_floor() {
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_capped_downloads(link.server, 64 * MIB);
    let sender = xnet_client(link.client).await;
    let mut stopped = Vec::new();
    for _ in 0..8 {
        stopped.push(open(&sender).await);
    }
    let mut slow = open(&sender).await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        read(&mut slow, 1).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    for body in &mut stopped {
        assert_eq!(body.flow_control().used_capacity(), FLOOR as usize);
    }
    assert!(slow.flow_control().used_capacity() <= FLOOR as usize);
}

#[tokio::test(start_paused = true)]
async fn a_capped_download_grows_its_cap_to_fill_the_link() {
    const RATE: usize = 64 * 1024;
    const BODY: usize = 32 * MIB;
    let link = link(RATE, Duration::from_millis(10));
    serve_capped_downloads(link.server, BODY);
    let sender = xnet_client(link.client).await;
    let mut body = open(&sender).await;
    let start = Instant::now();
    read(&mut body, BODY).await;
    let ideal = Duration::from_millis((BODY / RATE) as u64);
    assert!(start.elapsed() < ideal * 5 / 4, "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn an_autotuned_reader_that_withholds_credit_never_stalls_a_capped_download() {
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_capped_downloads(link.server, 64 * MIB);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(16 * MIB));
    let (sender, _ping) = autotuned_client(link.client, autotune).await;
    let mut body = open(&sender).await;
    for _ in 0..3 {
        read(&mut body, 8 * MIB).await;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            read(&mut body, 1).await;
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    read(&mut body, 8 * MIB).await;
}

async fn browser_client(io: DuplexStream, header_table: Option<u32>) -> client::SendRequest<Bytes> {
    let browser = crate::BrowserReceive {
        credit: crate::BrowserCredit::Chrome,
        stream_boost: 0,
        header_list: Some(256 << 10),
    };
    let mut builder = crate::with_browser_receive(browser, client::Builder::new);
    builder
        .initial_window_size(6 * MIB as u32)
        .initial_connection_window_size(15 * MIB as u32);
    if let Some(size) = header_table {
        builder.header_table_size(size);
    }
    let (sender, connection) = builder.handshake::<_, Bytes>(io).await.unwrap();
    tokio::spawn(connection);
    sender
}

#[tokio::test(start_paused = true)]
async fn a_reader_crediting_at_half_its_window_is_not_capped_when_its_settings_say_a_header_table()
{
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_capped_downloads(link.server, 64 * MIB);
    let sender = browser_client(link.client, Some(65536)).await;
    let mut body = open(&sender).await;
    read(&mut body, 16 * MIB).await;
}

#[tokio::test(start_paused = true)]
async fn a_cap_stalls_a_reader_crediting_at_half_its_window_that_says_no_header_table() {
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_capped_downloads(link.server, 64 * MIB);
    let sender = browser_client(link.client, None).await;
    let mut body = open(&sender).await;
    let mut read = 0;
    while let Ok(chunk) = tokio::time::timeout(Duration::from_secs(60), body.data()).await {
        let chunk = chunk.unwrap().unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        read += chunk.len();
    }
    assert_eq!(read, FLOOR as usize);
}

#[tokio::test(start_paused = true)]
async fn a_capped_download_whose_credit_queues_behind_an_upload_still_grows_its_cap() {
    const BODY: usize = 8 * MIB;
    let link = asymmetric_link(16 * 1024, 2560, Duration::from_millis(10));
    let io = link.server;
    tokio::spawn(async move {
        let mut server = server::Builder::new()
            .send_cap(FLOOR, None)
            .initial_window_size(256 * 1024)
            .initial_connection_window_size(MIB as u32)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((request, mut respond))) = server.accept().await {
            let mut body = request.into_body();
            tokio::spawn(async move {
                while let Some(Ok(chunk)) = body.data().await {
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
            });
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(send_body(send, BODY));
        }
    });
    let sender = xnet_client(link.client).await;
    let mut download = open(&sender).await;
    let (_, upload) = sender
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(request(), false)
        .unwrap();
    tokio::spawn(send_body(upload, usize::MAX));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = Instant::now();
    read(&mut download, BODY).await;
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

async fn read_for(body: &mut RecvStream, period: Duration) -> usize {
    let start = Instant::now();
    let mut read = 0;
    while start.elapsed() < period {
        let next = tokio::time::timeout(Duration::from_secs(30), body.data());
        let chunk = next.await.expect("DATA stalled").unwrap().unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        read += chunk.len();
    }
    read
}

const STEP_RATE: usize = 16 * 1024;
const STEP_FROM: Duration = Duration::from_millis(10);
const STEP_TO: Duration = Duration::from_millis(50);

async fn rate_after_the_round_trip_rises(one_way: &OneWay, body: &mut RecvStream) -> usize {
    read(body, 16 * MIB).await;
    one_way.set(STEP_TO);
    read_for(body, Duration::from_secs(15)).await;
    let period = Duration::from_secs(5);
    read_for(body, period).await / period.as_millis() as usize
}

#[tokio::test(start_paused = true)]
async fn an_autotuned_download_fills_the_link_again_after_its_round_trip_rises() {
    let link = link(STEP_RATE, STEP_FROM);
    serve_downloads(link.server, usize::MAX);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(16 * MIB));
    let (sender, _ping) = autotuned_client(link.client, autotune).await;
    let mut body = open(&sender).await;
    let rate = rate_after_the_round_trip_rises(&link.one_way, &mut body).await;
    assert!(rate >= STEP_RATE * 9 / 10, "{rate} bytes/ms of {STEP_RATE}");
}

#[tokio::test(start_paused = true)]
async fn a_capped_download_fills_the_link_again_after_its_round_trip_rises() {
    let link = link(STEP_RATE, STEP_FROM);
    let io = link.server;
    tokio::spawn(async move {
        let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(16 * MIB));
        let mut server = server::Builder::new()
            .send_cap(FLOOR, None)
            .receive_autotune(autotune)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((_, mut respond))) = server.accept().await {
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(send_body(send, usize::MAX));
        }
    });
    let sender = xnet_client(link.client).await;
    let mut body = open(&sender).await;
    let rate = rate_after_the_round_trip_rises(&link.one_way, &mut body).await;
    assert!(rate >= STEP_RATE * 9 / 10, "{rate} bytes/ms of {STEP_RATE}");
}

#[tokio::test(start_paused = true)]
async fn a_long_download_keeps_its_queue_within_half_a_round_trip() {
    const RATE: usize = 1024;
    const ONE_WAY: Duration = Duration::from_millis(100);
    const PERIOD: Duration = Duration::from_secs(1200);
    let link = link(RATE, ONE_WAY);
    serve_downloads(link.server, usize::MAX);
    let budget = GrowthBudget::new(16 * MIB);
    let autotune = ReceiveAutotune::new(16 * MIB as u32, budget.clone());
    let (sender, mut ping) = autotuned_client(link.client, autotune).await;
    let mut body = open(&sender).await;
    let reader = tokio::spawn(async move { read_for(&mut body, PERIOD).await });
    tokio::time::sleep(PERIOD - Duration::from_secs(10)).await;
    let rtt = ping_rtt(&mut ping).await;
    let growth = 16 * MIB - budget.available();
    assert!(
        rtt <= ONE_WAY * 2 * 3 / 2,
        "{rtt:?} with the download running, {growth} bytes of growth"
    );
    let rate = reader.await.unwrap() / PERIOD.as_millis() as usize;
    assert!(rate >= RATE * 9 / 10, "{rate} bytes/ms of {RATE}");
}

async fn send_whole_body(mut send: crate::SendStream<Bytes>, mut left: usize) {
    while left > 0 {
        send.reserve_capacity(left.min(4 * CHUNK));
        let Some(Ok(capacity)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
            return;
        };
        let n = capacity.min(left);
        left -= n;
        if send.send_data(Bytes::from(vec![7; n]), left == 0).is_err() {
            return;
        }
    }
}

fn serve_budgeted_downloads(io: DuplexStream, growth: usize, body: usize) {
    tokio::spawn(async move {
        let mut server = server::Builder::new()
            .send_cap(FLOOR, Some(growth as u32))
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((_, mut respond))) = server.accept().await {
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(send_whole_body(send, body));
        }
    });
}

#[tokio::test(start_paused = true)]
async fn capped_downloads_that_stop_hold_their_floors_and_the_growth_budget() {
    const STREAMS: usize = 8;
    const GROWTH: usize = 256 * 1024;
    let link = link(64 * 1024, Duration::from_millis(10));
    serve_budgeted_downloads(link.server, GROWTH, usize::MAX);
    let sender = xnet_client(link.client).await;
    let mut readers = Vec::new();
    for _ in 0..STREAMS {
        let mut body = open(&sender).await;
        readers.push(tokio::spawn(async move {
            read(&mut body, 8 * MIB).await;
            body
        }));
    }
    let mut stopped = Vec::new();
    for reader in readers {
        stopped.push(reader.await.unwrap());
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let held: usize = stopped
        .iter_mut()
        .map(|body| body.flow_control().used_capacity())
        .sum();
    assert!(held >= STREAMS * FLOOR as usize, "{held} bytes held");
    assert!(
        held <= STREAMS * FLOOR as usize + GROWTH,
        "{held} bytes held past {STREAMS} floors and the budget"
    );
}

#[tokio::test(start_paused = true)]
async fn a_capped_download_that_ended_returns_its_growth_to_the_next() {
    const RATE: usize = 64 * 1024;
    const BODY: usize = 32 * MIB;
    let link = link(RATE, Duration::from_millis(10));
    serve_budgeted_downloads(link.server, 2 * MIB, BODY);
    let sender = xnet_client(link.client).await;
    for _ in 0..3 {
        let mut body = open(&sender).await;
        let start = Instant::now();
        read(&mut body, BODY).await;
        let ideal = Duration::from_millis((BODY / RATE) as u64);
        assert!(start.elapsed() < ideal * 5 / 4, "{:?}", start.elapsed());
        let end = tokio::time::timeout(Duration::from_secs(5), body.data());
        assert!(end.await.expect("no END_STREAM").is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn a_capped_download_the_client_cancels_returns_its_growth_to_the_next() {
    const RATE: usize = 64 * 1024;
    const BODY: usize = 32 * MIB;
    let link = link(RATE, Duration::from_millis(10));
    serve_budgeted_downloads(link.server, 2 * MIB, usize::MAX);
    let sender = xnet_client(link.client).await;
    for _ in 0..3 {
        let mut body = open(&sender).await;
        let start = Instant::now();
        read(&mut body, BODY).await;
        let ideal = Duration::from_millis((BODY / RATE) as u64);
        assert!(start.elapsed() < ideal * 5 / 4, "{:?}", start.elapsed());
    }
}

#[tokio::test(start_paused = true)]
async fn an_eager_autotuned_server_credits_8_kib_or_more_and_the_connection_beside_a_stream_or_32_kib(
) {
    let link = link(64 * 1024, Duration::from_millis(10));
    let io = link.server;
    let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = read.clone();
    tokio::spawn(async move {
        let autotune = ReceiveAutotune::new(16 * MIB as u32, GrowthBudget::new(16 * MIB));
        let mut server = server::Builder::new()
            .eager_window_updates(true)
            .receive_autotune(autotune)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((request, _respond))) = server.accept().await {
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut body = request.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    counted.fetch_add(chunk.len(), Ordering::Relaxed);
                }
            });
        }
    });
    let (sender, connection) = client::handshake(link.client).await.unwrap();
    tokio::spawn(connection);
    let (_response, send) = sender
        .ready()
        .await
        .unwrap()
        .send_request(request(), false)
        .unwrap();
    tokio::spawn(send_body(send, 8 * MIB));
    while read.load(Ordering::Relaxed) < 8 * MIB {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let frames = link.from_server.lock().unwrap();
    let updates: Vec<(u32, u32)> = frames
        .iter()
        .filter(|(kind, ..)| *kind == 0x8)
        .map(|(_, _, stream, payload)| {
            let incr = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            (*stream, incr & 0x7fff_ffff)
        })
        .collect();
    let streams = updates.iter().filter(|(stream, _)| *stream != 0).count();
    assert!(
        streams > 0 && streams <= 8 * MIB / (8 << 10),
        "{streams} stream WINDOW_UPDATEs"
    );
    for (i, (stream, incr)) in updates.iter().enumerate() {
        match *stream {
            0 => assert!(
                (i > 0 && updates[i - 1].0 != 0) || *incr >= 32 << 10,
                "{incr} bytes of connection credit alone at {i}"
            ),
            _ => assert!(*incr >= 8 << 10, "{incr} bytes of stream credit at {i}"),
        }
    }
}
