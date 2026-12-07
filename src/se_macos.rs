//! Secure Enclave P-256 key exchange through raw Security.framework / CoreFoundation calls.
//! No plugin process, no wrapper crate. The frameworks are loaded on first use (`api`). Mirrors CryptoKit's
//! `SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:)`: the key blob is
//! loaded with `SecKeyCreateWithData` and the token object id attribute ("toid").
//! The P-256 step of a read with a post-quantum chip key (`chip_macos.rs`) calls it.

use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::p256tag::Ecdh;

type CFTypeRef = *const c_void;
type CFIndex = isize;

#[repr(C)]
pub struct Opaque {
    _p: [u8; 0],
}

/// The Security.framework and CoreFoundation calls this module makes. Two builds fill it:
/// with feature `prelink-frameworks` (default) from launch-time linked symbols; without it
/// by `dlopen` on first use of a Secure Enclave key, so a read with a software key never
/// loads the frameworks (on an Apple silicon Mac that load is 1 to 2 ms of a
/// 4 to 5 ms read). Same libraries, same calls, same absolute system paths; the
/// dynamic loader resolves both from the system's shared cache either way.
#[allow(non_snake_case)]
struct Api {
    CFDataCreate: unsafe extern "C" fn(CFTypeRef, *const u8, CFIndex) -> CFTypeRef,
    CFDataGetLength: unsafe extern "C" fn(CFTypeRef) -> CFIndex,
    CFDataGetBytePtr: unsafe extern "C" fn(CFTypeRef) -> *const u8,
    CFDictionaryCreate:
        unsafe extern "C" fn(CFTypeRef, *const CFTypeRef, *const CFTypeRef, CFIndex, *const Opaque, *const Opaque) -> CFTypeRef,
    CFStringCreateWithBytes: unsafe extern "C" fn(CFTypeRef, *const u8, CFIndex, u32, u8) -> CFTypeRef,
    CFRelease: unsafe extern "C" fn(CFTypeRef),
    kCFTypeDictionaryKeyCallBacks: *const Opaque,
    kCFTypeDictionaryValueCallBacks: *const Opaque,
    SecKeyCreateWithData: unsafe extern "C" fn(CFTypeRef, CFTypeRef, *mut CFTypeRef) -> CFTypeRef,
    SecKeyCopyPublicKey: unsafe extern "C" fn(CFTypeRef) -> CFTypeRef,
    SecKeyCopyExternalRepresentation: unsafe extern "C" fn(CFTypeRef, *mut CFTypeRef) -> CFTypeRef,
    SecKeyCopyKeyExchangeResult: unsafe extern "C" fn(CFTypeRef, CFTypeRef, CFTypeRef, CFTypeRef, *mut CFTypeRef) -> CFTypeRef,
    kSecAttrKeyType: CFTypeRef,
    kSecAttrKeyTypeECSECPrimeRandom: CFTypeRef,
    kSecAttrKeyClass: CFTypeRef,
    kSecAttrKeyClassPrivate: CFTypeRef,
    kSecAttrKeyClassPublic: CFTypeRef,
    kSecAttrTokenID: CFTypeRef,
    kSecAttrTokenIDSecureEnclave: CFTypeRef,
    kSecKeyAlgorithmECDHKeyExchangeStandard: CFTypeRef,
}

// Feature `prelink-frameworks` (default): the two libraries are launch-time dependencies
// and the calls are bound by the linker, as in every earlier version. Launch-time loading is
// faster than `dlopen` for a Secure Enclave read; a software-key read then pays for
// libraries it never calls.
#[cfg(feature = "prelink-frameworks")]
mod linked {
    use super::{CFIndex, CFTypeRef, Opaque};

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        pub fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: CFIndex) -> CFTypeRef;
        pub fn CFDataGetLength(d: CFTypeRef) -> CFIndex;
        pub fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
        pub fn CFDictionaryCreate(
            alloc: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            n: CFIndex,
            key_cb: *const Opaque,
            value_cb: *const Opaque,
        ) -> CFTypeRef;
        pub fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            n: CFIndex,
            encoding: u32,
            external: u8,
        ) -> CFTypeRef;
        pub fn CFRelease(cf: CFTypeRef);
        pub static kCFTypeDictionaryKeyCallBacks: Opaque;
        pub static kCFTypeDictionaryValueCallBacks: Opaque;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        pub fn SecKeyCreateWithData(data: CFTypeRef, attrs: CFTypeRef, err: *mut CFTypeRef) -> CFTypeRef;
        pub fn SecKeyCopyPublicKey(key: CFTypeRef) -> CFTypeRef;
        pub fn SecKeyCopyExternalRepresentation(key: CFTypeRef, err: *mut CFTypeRef) -> CFTypeRef;
        pub fn SecKeyCopyKeyExchangeResult(
            key: CFTypeRef,
            alg: CFTypeRef,
            public: CFTypeRef,
            params: CFTypeRef,
            err: *mut CFTypeRef,
        ) -> CFTypeRef;
        pub static kSecAttrKeyType: CFTypeRef;
        pub static kSecAttrKeyTypeECSECPrimeRandom: CFTypeRef;
        pub static kSecAttrKeyClass: CFTypeRef;
        pub static kSecAttrKeyClassPrivate: CFTypeRef;
        pub static kSecAttrKeyClassPublic: CFTypeRef;
        pub static kSecAttrTokenID: CFTypeRef;
        pub static kSecAttrTokenIDSecureEnclave: CFTypeRef;
        pub static kSecKeyAlgorithmECDHKeyExchangeStandard: CFTypeRef;
    }
}

#[cfg(feature = "prelink-frameworks")]
unsafe fn load_api() -> Option<Api> {
    use linked::*;
    Some(Api {
        CFDataCreate,
        CFDataGetLength,
        CFDataGetBytePtr,
        CFDictionaryCreate,
        CFStringCreateWithBytes,
        CFRelease,
        kCFTypeDictionaryKeyCallBacks: &kCFTypeDictionaryKeyCallBacks,
        kCFTypeDictionaryValueCallBacks: &kCFTypeDictionaryValueCallBacks,
        SecKeyCreateWithData,
        SecKeyCopyPublicKey,
        SecKeyCopyExternalRepresentation,
        SecKeyCopyKeyExchangeResult,
        kSecAttrKeyType,
        kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass,
        kSecAttrKeyClassPrivate,
        kSecAttrKeyClassPublic,
        kSecAttrTokenID,
        kSecAttrTokenIDSecureEnclave,
        kSecKeyAlgorithmECDHKeyExchangeStandard,
    })
}

// SAFETY: function addresses and immortal framework constants; nothing is mutated.
unsafe impl Sync for Api {}
unsafe impl Send for Api {}

#[cfg(not(feature = "prelink-frameworks"))]
const CF_PATH: &std::ffi::CStr = c"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation";
#[cfg(not(feature = "prelink-frameworks"))]
const SEC_PATH: &std::ffi::CStr = c"/System/Library/Frameworks/Security.framework/Versions/A/Security";

static API: OnceLock<Option<Api>> = OnceLock::new();

/// The frameworks, loaded once. None when a library or a symbol is missing: the caller
/// fails closed.
fn api() -> Result<&'static Api, String> {
    API.get_or_init(|| {
        // SAFETY: linked symbols, or dlopen/dlsym with constant NUL-terminated names where
        // every symbol is checked for null and has the C signature declared in `Api`.
        let a = unsafe { load_api() };
        crate::trace::mark("Security framework ready");
        a
    })
    .as_ref()
    .ok_or_else(|| "cannot load Security.framework".to_string())
}

/// CoreFoundation starts 0.7 to 1.0 ms slower without `__CF_USER_TEXT_ENCODING` (measured
/// on an Apple silicon Mac; the cause was not traced). It then sets the variable itself, to
/// `0x<uid>:0x0:0x0` when the user has no other setting. Setting that default first
/// avoids the slow start. Nothing here depends on the text encoding: every
/// string this tool makes is created as UTF-8. `run` never passes the variable on
/// (it hands the command the caller's own entry or none, lib.rs CF_ENCODING_AT_EXEC).
#[cfg(not(feature = "prelink-frameworks"))]
unsafe fn preset_cf_encoding() {
    let v = format!("0x{:X}:0x0:0x0\0", libc::getuid());
    libc::setenv(c"__CF_USER_TEXT_ENCODING".as_ptr(), v.as_ptr().cast(), 0);
}

#[cfg(not(feature = "prelink-frameworks"))]
unsafe fn load_api() -> Option<Api> {
    preset_cf_encoding();
    let cf = libc::dlopen(CF_PATH.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
    let sec = libc::dlopen(SEC_PATH.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
    if cf.is_null() || sec.is_null() {
        return None;
    }
    let sym = |lib: *mut c_void, name: &std::ffi::CStr| -> Option<*mut c_void> {
        let p = libc::dlsym(lib, name.as_ptr());
        (!p.is_null()).then_some(p)
    };
    // A data symbol holding a CFStringRef: read the pointer it holds.
    let konst = |name: &std::ffi::CStr| -> Option<CFTypeRef> {
        let v = *(sym(sec, name)? as *const CFTypeRef);
        (!v.is_null()).then_some(v)
    };
    macro_rules! f {
        ($lib:expr, $name:literal) => {
            std::mem::transmute::<*mut c_void, _>(sym($lib, $name)?)
        };
    }
    Some(Api {
        CFDataCreate: f!(cf, c"CFDataCreate"),
        CFDataGetLength: f!(cf, c"CFDataGetLength"),
        CFDataGetBytePtr: f!(cf, c"CFDataGetBytePtr"),
        CFDictionaryCreate: f!(cf, c"CFDictionaryCreate"),
        CFStringCreateWithBytes: f!(cf, c"CFStringCreateWithBytes"),
        CFRelease: f!(cf, c"CFRelease"),
        kCFTypeDictionaryKeyCallBacks: sym(cf, c"kCFTypeDictionaryKeyCallBacks")? as *const Opaque,
        kCFTypeDictionaryValueCallBacks: sym(cf, c"kCFTypeDictionaryValueCallBacks")? as *const Opaque,
        SecKeyCreateWithData: f!(sec, c"SecKeyCreateWithData"),
        SecKeyCopyPublicKey: f!(sec, c"SecKeyCopyPublicKey"),
        SecKeyCopyExternalRepresentation: f!(sec, c"SecKeyCopyExternalRepresentation"),
        SecKeyCopyKeyExchangeResult: f!(sec, c"SecKeyCopyKeyExchangeResult"),
        kSecAttrKeyType: konst(c"kSecAttrKeyType")?,
        kSecAttrKeyTypeECSECPrimeRandom: konst(c"kSecAttrKeyTypeECSECPrimeRandom")?,
        kSecAttrKeyClass: konst(c"kSecAttrKeyClass")?,
        kSecAttrKeyClassPrivate: konst(c"kSecAttrKeyClassPrivate")?,
        kSecAttrKeyClassPublic: konst(c"kSecAttrKeyClassPublic")?,
        kSecAttrTokenID: konst(c"kSecAttrTokenID")?,
        kSecAttrTokenIDSecureEnclave: konst(c"kSecAttrTokenIDSecureEnclave")?,
        kSecKeyAlgorithmECDHKeyExchangeStandard: konst(c"kSecKeyAlgorithmECDHKeyExchangeStandard")?,
    })
}

const UTF8: u32 = 0x0800_0100;

/// An owned CF object, released on drop. One exists only after `api()` succeeded.
struct Cf(CFTypeRef);

impl Cf {
    fn new(p: CFTypeRef) -> Option<Cf> {
        // `then`, not `then_some`: an eager Cf(null) would be dropped and CFRelease(NULL) traps.
        (!p.is_null()).then(|| Cf(p))
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        if let Ok(a) = api() {
            // SAFETY: non-null, owned (+1) reference from a Create/Copy call.
            unsafe { (a.CFRelease)(self.0) }
        }
    }
}

fn data(a: &Api, b: &[u8]) -> Option<Cf> {
    // SAFETY: valid slice; CFDataCreate copies it.
    Cf::new(unsafe { (a.CFDataCreate)(ptr::null(), b.as_ptr(), b.len() as CFIndex) })
}

fn dict(a: &Api, keys: &[CFTypeRef], values: &[CFTypeRef]) -> Option<Cf> {
    // SAFETY: equal-length arrays of valid CF objects; the callbacks retain them.
    Cf::new(unsafe {
        (a.CFDictionaryCreate)(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            keys.len() as CFIndex,
            a.kCFTypeDictionaryKeyCallBacks,
            a.kCFTypeDictionaryValueCallBacks,
        )
    })
}

/// Takes ownership of a CFErrorRef out-parameter so it is released.
fn drop_err(e: CFTypeRef) {
    drop(Cf::new(e));
}

fn bytes_of<'c>(a: &Api, d: &'c Cf) -> &'c [u8] {
    // SAFETY: d is a CFData; the slice lives as long as d.
    unsafe {
        let n = (a.CFDataGetLength)(d.0);
        if n <= 0 {
            return &[];
        }
        std::slice::from_raw_parts((a.CFDataGetBytePtr)(d.0), n as usize)
    }
}

pub struct SeKey {
    key: Cf,
}

impl SeKey {
    /// `SecKeyCreateWithData(handle, {EC, private, tokenID SecureEnclave, "toid": handle})`.
    pub fn load(handle: &[u8]) -> Result<SeKey, String> {
        let a = api()?;
        let h = data(a, handle).ok_or("CFDataCreate failed")?;
        // SAFETY: constant byte string.
        let toid = Cf::new(unsafe { (a.CFStringCreateWithBytes)(ptr::null(), b"toid".as_ptr(), 4, UTF8, 0) })
            .ok_or("CFString failed")?;
        let attrs = dict(
            a,
            &[a.kSecAttrKeyType, a.kSecAttrKeyClass, a.kSecAttrTokenID, toid.0],
            &[a.kSecAttrKeyTypeECSECPrimeRandom, a.kSecAttrKeyClassPrivate, a.kSecAttrTokenIDSecureEnclave, h.0],
        )
        .ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid CFData and CFDictionary; err is an out-parameter.
        let k = unsafe { (a.SecKeyCreateWithData)(h.0, attrs.0, &mut err) };
        drop_err(err);
        Ok(SeKey { key: Cf::new(k).ok_or("SecKeyCreateWithData failed")? })
    }

    /// The test-keys build only: a software P-256 key in its x9.63 private form (what the
    /// test-keys helper makes), through the same calls with no chip token, for machines
    /// with no Secure Enclave. Never in a packaged build (scripts/package.sh).
    #[cfg(feature = "insecure-test-keys-never-ship")]
    pub fn load_software_test_key(x963_private: &[u8]) -> Result<SeKey, String> {
        let a = api()?;
        let d = data(a, x963_private).ok_or("CFDataCreate failed")?;
        let attrs = dict(a, &[a.kSecAttrKeyType, a.kSecAttrKeyClass], &[a.kSecAttrKeyTypeECSECPrimeRandom, a.kSecAttrKeyClassPrivate])
            .ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid CFData and CFDictionary; err is an out-parameter.
        let k = unsafe { (a.SecKeyCreateWithData)(d.0, attrs.0, &mut err) };
        drop_err(err);
        Ok(SeKey { key: Cf::new(k).ok_or("SecKeyCreateWithData failed")? })
    }
}

impl Ecdh for SeKey {
    fn public_x963(&self) -> Result<[u8; 65], String> {
        let a = api()?;
        // SAFETY: valid SecKeyRef.
        let p = Cf::new(unsafe { (a.SecKeyCopyPublicKey)(self.key.0) }).ok_or("SecKeyCopyPublicKey failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid public SecKeyRef.
        let d = unsafe { (a.SecKeyCopyExternalRepresentation)(p.0, &mut err) };
        drop_err(err);
        let d = Cf::new(d).ok_or("SecKeyCopyExternalRepresentation failed")?;
        bytes_of(a, &d).try_into().map_err(|_| "public key is not 65 bytes".to_string())
    }

    fn ecdh(&self, peer_x963: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, String> {
        let a = api()?;
        let pd = data(a, peer_x963).ok_or("CFDataCreate failed")?;
        let attrs = dict(a, &[a.kSecAttrKeyType, a.kSecAttrKeyClass], &[a.kSecAttrKeyTypeECSECPrimeRandom, a.kSecAttrKeyClassPublic])
            .ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: as above. Importing checks that the share is a point on P-256, but it
        // also accepts the hybrid (06/07) encoding: a caller must pass only a share that
        // p256tag::share_point took (04 only).
        let peer = unsafe { (a.SecKeyCreateWithData)(pd.0, attrs.0, &mut err) };
        drop_err(err);
        let peer = Cf::new(peer).ok_or("invalid peer point")?;
        crate::trace::mark("SE peer point imported");
        let params = dict(a, &[], &[]).ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid private key, algorithm constant, public key and params.
        let r = unsafe {
            (a.SecKeyCopyKeyExchangeResult)(self.key.0, a.kSecKeyAlgorithmECDHKeyExchangeStandard, peer.0, params.0, &mut err)
        };
        drop_err(err);
        let r = Cf::new(r).ok_or("SecKeyCopyKeyExchangeResult failed")?;
        let b = bytes_of(a, &r);
        if b.len() != 32 {
            return Err("key exchange result is not 32 bytes".into());
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(b);
        Ok(out)
    }
}
