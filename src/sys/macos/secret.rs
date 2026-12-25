//! Passwords in the profile are encrypted with a random key that is kept in the Keychain.
use anyhow::{Context, Result, anyhow};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::sync::Mutex;

/// Marks a password encrypted by [`seal`].
pub(crate) const SEALED: &str = "keychain:";
const NONCE: usize = 12;

type RawKey = [u8; 32];

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|e| anyhow!("no random numbers: {e}"))?;
    Ok(b)
}

/// The key, or None when there is none and `create` is off.
#[cfg(not(test))]
fn load_key(create: bool) -> Result<Option<RawKey>> {
    use security_framework::passwords::{get_generic_password, set_generic_password};
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound
    let (service, account) = ("hproxee", "profile passwords");
    match get_generic_password(service, account) {
        Ok(k) => Ok(Some(k.try_into().map_err(|_| anyhow!("the Keychain holds a bad key"))?)),
        Err(e) if e.code() == NOT_FOUND && create => {
            let k = random()?;
            set_generic_password(service, account, &k).context("cannot write to the Keychain")?;
            Ok(Some(k))
        }
        Err(e) if e.code() == NOT_FOUND => Ok(None),
        // Not the same as a missing key: the passwords are fine and must not be thrown away.
        Err(e) => Err(e).context("cannot read the Keychain, which protects the proxy passwords"),
    }
}
/// Every new test program would make macOS ask for permission.
#[cfg(test)]
fn load_key(_: bool) -> Result<Option<RawKey>> {
    Ok(Some([7; 32]))
}

fn cipher(create: bool) -> Result<Option<ChaCha20Poly1305>> {
    static KEY: Mutex<Option<RawKey>> = Mutex::new(None);
    let mut key = KEY.lock().unwrap();
    if key.is_none() {
        *key = load_key(create)?;
    }
    Ok(key.map(|k| ChaCha20Poly1305::new(&Key::from(k))))
}

pub(crate) fn seal(data: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher(true)?.context("no key for the passwords")?;
    let nonce: [u8; NONCE] = random()?;
    let sealed = cipher.encrypt(&Nonce::from(nonce), data);
    let sealed = sealed.map_err(|_| anyhow!("could not encrypt the password"))?;
    Ok([&nonce[..], &sealed].concat())
}

/// None when the data belongs to another user or Mac.
pub(crate) fn unseal(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some((nonce, sealed)) = data.split_first_chunk::<NONCE>() else { return Ok(None) };
    Ok(cipher(false)?.and_then(|c| c.decrypt(&Nonce::from(*nonce), sealed).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_data_opens_and_damage_is_noticed() {
        let mut b = seal(b"s3cret").unwrap();
        assert_ne!(b, seal(b"s3cret").unwrap());
        assert_eq!(unseal(&b).unwrap().unwrap(), b"s3cret");
        *b.last_mut().unwrap() ^= 1;
        assert!(unseal(&b).unwrap().is_none());
        assert!(unseal(b"short").unwrap().is_none());
    }
}
