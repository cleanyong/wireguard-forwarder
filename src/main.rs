use aes_gcm::{Aes256Gcm, Key, Nonce}; // Or `Aes128Gcm`
use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use std::fs;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::time::{Duration, Instant};

const VERSION: u8 = 1;
const HEADER_LEN: usize = 16;
const SESSION_ID_LEN: usize = 16;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Peer {
    addr: SocketAddr,
    last_seen: Instant,
}

#[derive(Debug, Default)]
struct Room {
    a: Option<Peer>,
    b: Option<Peer>,
}

impl Room {
    fn register(&mut self, src: SocketAddr) {
        let now = Instant::now();
        if self.a.map(|p| p.addr) == Some(src) {
            self.a.as_mut().unwrap().last_seen = now;
        } else if self.b.map(|p| p.addr) == Some(src) {
            self.b.as_mut().unwrap().last_seen = now;
        } else if self.a.is_none() {
            self.a = Some(Peer { addr: src, last_seen: now });
            println!("[room] register A = {}", src);
        } else if self.b.is_none() {
            self.b = Some(Peer { addr: src, last_seen: now });
            println!("[room] register B = {}", src);
        } else {
            // 已经有两个人了，这里简单忽略第三个
            println!("[room] extra peer {} ignored", src);
        }
    }

    fn other_peer(&self, src: SocketAddr) -> Option<Peer> {
        if self.a.map(|p| p.addr) == Some(src) {
            self.b
        } else if self.b.map(|p| p.addr) == Some(src) {
            self.a
        } else {
            None
        }
    }

    fn gc(&mut self, timeout: Duration) {
        let now = Instant::now();
        if let Some(p) = &self.a {
            if now.duration_since(p.last_seen) > timeout {
                println!("[room] A {} timeout, remove", p.addr);
                self.a = None;
            }
        }
        if let Some(p) = &self.b {
            if now.duration_since(p.last_seen) > timeout {
                println!("[room] B {} timeout, remove", p.addr);
                self.b = None;
            }
        }
    }
}

/// 解密一个来自客户端的 UDP 包，返回 (plaintext, session_id)
fn decrypt_packet(cipher: &Aes256Gcm, buf: &[u8]) -> Result<(Vec<u8>, [u8; SESSION_ID_LEN])> {
    if buf.len() < HEADER_LEN + TAG_LEN + SESSION_ID_LEN {
        return Err(anyhow!("packet too short"));
    }

    let header = &buf[..HEADER_LEN];
    let version = header[0];
    if version != VERSION {
        return Err(anyhow!("version mismatch: {}", version));
    }

    let nonce_bytes = &header[4..16]; // 12 bytes
    let nonce = Nonce::from_slice(nonce_bytes);

    let aad = &header[..4]; // version + flags + reserved
    let ciphertext_and_tag = &buf[HEADER_LEN..];

    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ciphertext_and_tag, aad })
        .map_err(|e| anyhow!("decrypt failed: {:?}", e))?;

    if plaintext.len() < SESSION_ID_LEN {
        return Err(anyhow!("plaintext too short for session id"));
    }

    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id.copy_from_slice(&plaintext[..SESSION_ID_LEN]);

    Ok((plaintext, session_id))
}

/// 把 plaintext（已经是 session_id || wg_payload）按我们的格式再加密成一个新的 UDP 包
fn encrypt_plaintext(cipher: &Aes256Gcm, plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() < SESSION_ID_LEN {
        return Err(anyhow!("plaintext too short"));
    }

    // 构造 header
    let mut header = [0u8; HEADER_LEN];
    header[0] = VERSION;
    header[1] = 0; // flags
    header[2] = 0;
    header[3] = 0;

    // 生成 12-byte nonce
    let mut nonce_bytes = [0u8; 12];
    // Thread-local RNG is sufficient for nonce generation.
    let mut rng = rand::rng();
    rng.fill_bytes(&mut nonce_bytes);
    header[4..16].copy_from_slice(&nonce_bytes);

    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = &header[..4];

    let mut ciphertext_and_tag = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| anyhow!("encrypt failed: {:?}", e))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext_and_tag.len());
    out.extend_from_slice(&header);
    out.append(&mut ciphertext_and_tag);
    Ok(out)
}

#[derive(Debug)]
struct Config {
    listen_addr: String,
    shared_key: [u8; 32],
    shared_session_id: [u8; SESSION_ID_LEN],
}

fn parse_hex_array<const N: usize>(s: &str, name: &str) -> Result<[u8; N]> {
    let clean = s.trim();
    if clean.len() != N * 2 {
        return Err(anyhow!(
            "{} should be {} hex chars (got {})",
            name,
            N * 2,
            clean.len()
        ));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let start = i * 2;
        let byte_str = &clean[start..start + 2];
        out[i] = u8::from_str_radix(byte_str, 16)
            .with_context(|| format!("{}: invalid hex at byte {}", name, i))?;
    }
    Ok(out)
}

fn load_config() -> Result<Config> {
    let content = fs::read_to_string("config.toml")
        .context("failed to read config.toml in current directory")?;

    let mut listen_addr: Option<String> = None;
    let mut key_hex: Option<String> = None;
    let mut session_hex: Option<String> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid line {} in config.toml", idx + 1))?;
        let key = k.trim();
        let mut val = v.trim();

        // 去掉可选引号
        if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
            val = &val[1..val.len() - 1];
        }

        match key {
            "listen_addr" => listen_addr = Some(val.to_string()),
            "aes_key" => key_hex = Some(val.to_string()),
            "session_id" => session_hex = Some(val.to_string()),
            _ => {
                return Err(anyhow!(
                    "unknown key '{}' at line {} in config.toml",
                    key,
                    idx + 1
                ))
            }
        }
    }

    let listen_addr =
        listen_addr.ok_or_else(|| anyhow!("missing listen_addr in config.toml"))?;
    let key_hex =
        key_hex.ok_or_else(|| anyhow!("missing aes_key in config.toml"))?;
    let session_hex =
        session_hex.ok_or_else(|| anyhow!("missing session_id in config.toml"))?;

    let shared_key: [u8; 32] = parse_hex_array(&key_hex, "aes_key")?;
    let shared_session_id: [u8; SESSION_ID_LEN] =
        parse_hex_array(&session_hex, "session_id")?;

    Ok(Config {
        listen_addr,
        shared_key,
        shared_session_id,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = load_config()?;

    let socket = UdpSocket::bind(&cfg.listen_addr).await?;
    println!("[relay] listening on {}", cfg.listen_addr);

    let key = Key::<Aes256Gcm>::from_slice(&cfg.shared_key);
    let cipher = Aes256Gcm::new(key);

    let mut room = Room::default();

    let mut buf = vec![0u8; 65535];
    let gc_interval = Duration::from_secs(60);
    let mut last_gc = Instant::now();

    loop {
        let (len, src) = socket.recv_from(&mut buf).await?;
        let packet = &buf[..len];

        // 定期清理超时 peer
        if last_gc.elapsed() > gc_interval {
            room.gc(Duration::from_secs(300));
            last_gc = Instant::now();
        }

        // 尝试解密
        let (plaintext, session_id) = match decrypt_packet(&cipher, packet) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[relay] drop packet from {}: {}", src, e);
                continue;
            }
        };

        // 检查 session
        if session_id != cfg.shared_session_id {
            eprintln!("[relay] invalid session id from {}, drop", src);
            continue;
        }

        // 注册 / 更新 peer
        room.register(src);

        // 找到对端
        let dst_peer = match room.other_peer(src) {
            Some(p) => p,
            None => {
                // 对端还没连上，先缓存不了，这里简单丢弃
                // 你也可以在这里做「暂存队列」之类的
                continue;
            }
        };

        // 用同样的明文重新加密，发给对端
        let out_packet = match encrypt_plaintext(&cipher, &plaintext) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[relay] encrypt to {} failed: {}", dst_peer.addr, e);
                continue;
            }
        };

        if let Err(e) = socket.send_to(&out_packet, dst_peer.addr).await {
            eprintln!("[relay] send_to {} failed: {}", dst_peer.addr, e);
        }
    }
}
