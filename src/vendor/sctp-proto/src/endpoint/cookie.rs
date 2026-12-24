//! The State Cookie of the server side (RFC 9260 sections 5.1.3 to 5.1.5), nextgcore patch
//! (#2674). It holds what the association needs, so that an INIT leaves nothing behind.
use bytes::{Buf, BufMut, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Valid.Cookie.Life (section 16).
pub(crate) const COOKIE_LIFE: Duration = Duration::from_secs(60);
/// How long a key makes new cookies. The one before it still checks them.
const KEY_LIFE: Duration = Duration::from_secs(3600);

const BODY_LEN: usize = 45;
const MAC_LEN: usize = 32;

/// What the INIT asked for and the INIT ACK answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cookie {
    pub(crate) local_tag: u32,
    pub(crate) peer_tag: u32,
    pub(crate) local_tsn: u32,
    pub(crate) peer_tsn: u32,
    /// The peer's advertised receiver window credit.
    pub(crate) peer_window: u32,
    pub(crate) outbound_streams: u16,
    pub(crate) inbound_streams: u16,
    pub(crate) local_port: u16,
    pub(crate) peer_port: u16,
    pub(crate) forward_tsn: bool,
    /// The Tie-Tag of the association that existed with this peer at the INIT, 0 for none
    /// (section 5.2.2). One random value stands for the pair of the RFC.
    pub(crate) tie_tag: u64,
}

/// Why a cookie is not accepted.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Not made here for this peer, or changed.
    Forged,
    /// Made here, and older than [`COOKIE_LIFE`] by this much.
    Stale(Cookie, Duration),
}

/// Makes and checks cookies. The keys never leave it.
pub(crate) struct CookieJar {
    /// Cookie times count from here.
    start: Instant,
    key: [u8; 32],
    key_since: Instant,
    previous_key: Option<[u8; 32]>,
}

impl CookieJar {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            start: now,
            key: rand::random(),
            key_since: now,
            previous_key: None,
        }
    }

    pub(crate) fn seal(&mut self, now: Instant, peer: SocketAddr, cookie: &Cookie) -> Bytes {
        if now.saturating_duration_since(self.key_since) >= KEY_LIFE {
            self.previous_key = Some(std::mem::replace(&mut self.key, rand::random()));
            self.key_since = now;
        }
        let mut out = BytesMut::with_capacity(BODY_LEN + MAC_LEN);
        out.put_u64(self.millis(now));
        out.put_u32(cookie.local_tag);
        out.put_u32(cookie.peer_tag);
        out.put_u32(cookie.local_tsn);
        out.put_u32(cookie.peer_tsn);
        out.put_u32(cookie.peer_window);
        out.put_u16(cookie.outbound_streams);
        out.put_u16(cookie.inbound_streams);
        out.put_u16(cookie.local_port);
        out.put_u16(cookie.peer_port);
        out.put_u8(cookie.forward_tsn.into());
        out.put_u64(cookie.tie_tag);
        let mac = mac(&self.key, peer, &out).finalize().into_bytes();
        out.extend_from_slice(&mac);
        out.freeze()
    }

    pub(crate) fn open(
        &self,
        now: Instant,
        peer: SocketAddr,
        sealed: &Bytes,
    ) -> Result<Cookie, Refused> {
        if sealed.len() != BODY_LEN + MAC_LEN {
            return Err(Refused::Forged);
        }
        let (body, tag) = sealed.split_at(BODY_LEN);
        let made_with = |key: &[u8; 32]| mac(key, peer, body).verify_slice(tag).is_ok();
        if !made_with(&self.key) && !self.previous_key.as_ref().is_some_and(made_with) {
            return Err(Refused::Forged);
        }
        let mut body = body;
        let made = body.get_u64();
        let cookie = Cookie {
            local_tag: body.get_u32(),
            peer_tag: body.get_u32(),
            local_tsn: body.get_u32(),
            peer_tsn: body.get_u32(),
            peer_window: body.get_u32(),
            outbound_streams: body.get_u16(),
            inbound_streams: body.get_u16(),
            local_port: body.get_u16(),
            peer_port: body.get_u16(),
            forward_tsn: body.get_u8() != 0,
            tie_tag: body.get_u64(),
        };
        let age = Duration::from_millis(self.millis(now).saturating_sub(made));
        match age.checked_sub(COOKIE_LIFE) {
            Some(over) if !over.is_zero() => Err(Refused::Stale(cookie, over)),
            _ => Ok(cookie),
        }
    }

    fn millis(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start).as_millis() as u64
    }
}

/// Over the cookie and the address it is for: another host cannot use it.
fn mac(key: &[u8; 32], peer: SocketAddr, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(body);
    match peer {
        SocketAddr::V4(a) => mac.update(&a.ip().octets()),
        SocketAddr::V6(a) => mac.update(&a.ip().octets()),
    }
    mac.update(&peer.port().to_be_bytes());
    mac
}

#[cfg(test)]
mod test {
    use super::*;

    fn cookie() -> Cookie {
        Cookie {
            local_tag: 1,
            peer_tag: 2,
            local_tsn: 3,
            peer_tsn: 4,
            peer_window: 5,
            outbound_streams: 6,
            inbound_streams: 7,
            local_port: 8,
            peer_port: 9,
            forward_tsn: true,
            tie_tag: 10,
        }
    }

    #[test]
    fn a_cookie_opens_only_unchanged_and_for_its_peer() {
        let now = Instant::now();
        let peer: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let mut jar = CookieJar::new(now);
        let sealed = jar.seal(now, peer, &cookie());
        assert_eq!(jar.open(now, peer, &sealed), Ok(cookie()));
        for i in 0..sealed.len() {
            let mut changed = sealed.to_vec();
            changed[i] ^= 1;
            assert_eq!(jar.open(now, peer, &changed.into()), Err(Refused::Forged));
            assert_eq!(
                jar.open(now, peer, &sealed.slice(..i)),
                Err(Refused::Forged)
            );
        }
        for other in ["192.0.2.2:5000", "192.0.2.1:5001", "[2001:db8::1]:5000"] {
            let other = other.parse().unwrap();
            assert_eq!(jar.open(now, other, &sealed), Err(Refused::Forged));
        }
        let elsewhere = CookieJar::new(now);
        assert_eq!(elsewhere.open(now, peer, &sealed), Err(Refused::Forged));
    }

    #[test]
    fn a_cookie_lives_for_its_time_also_over_a_change_of_the_key() {
        let start = Instant::now();
        let peer: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let mut jar = CookieJar::new(start);
        let made = start + KEY_LIFE - Duration::from_secs(1);
        let sealed = jar.seal(made, peer, &cookie());
        let first_key = jar.key;
        jar.seal(made + Duration::from_secs(2), peer, &cookie());
        assert_ne!(jar.key, first_key);
        let end = made + COOKIE_LIFE;
        assert_eq!(jar.open(end, peer, &sealed), Ok(cookie()));
        let late = Duration::from_millis(1);
        assert_eq!(
            jar.open(end + late, peer, &sealed),
            Err(Refused::Stale(cookie(), late))
        );
        // Two keys later nothing vouches for it any more.
        jar.seal(made + KEY_LIFE * 2, peer, &cookie());
        assert_eq!(
            jar.open(made + KEY_LIFE * 2, peer, &sealed),
            Err(Refused::Forged)
        );
    }
}
