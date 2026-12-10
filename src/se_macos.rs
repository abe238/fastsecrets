//! Secure Enclave P-256 key exchange through raw Security.framework / CoreFoundation calls.
//! No plugin process, no wrapper crate. The frameworks are loaded on first use (`api`). Mirrors CryptoKit's
//! `SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:)`: the key blob is
//! loaded with `SecKeyCreateWithData` and the token object id attribute ("toid").
//! The P-256 step of a read with a post-quantum chip key (`chip_macos.rs`) calls it.

use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::p256tag::{Ecdh, EcdhError};

type CFTypeRef = *const c_void;
type CFIndex = isize;

#[repr(C)]
pub struct Opaque {
    _p: [u8; 0],
}

/// The Security.framework and CoreFoundation calls this module makes. Two builds fill it:
/// with feature `prelink-frameworks` (not the default since 1.0.0) from launch-time linked
/// symbols; without it (the default) by `dlopen` on first use of a Secure Enclave key, so a read with a software key never
/// loads the frameworks (on an Apple M5 Pro that load was about 1 ms of a 2.9 ms key-file
/// read, plan T16, docs/pqc/evidence/t16-rc/). Same libraries, same calls, same absolute system paths; the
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
    CFEqual: unsafe extern "C" fn(CFTypeRef, CFTypeRef) -> u8,
    CFErrorGetDomain: unsafe extern "C" fn(CFTypeRef) -> CFTypeRef,
    CFErrorGetCode: unsafe extern "C" fn(CFTypeRef) -> CFIndex,
    kCFErrorDomainOSStatus: CFTypeRef,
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
    kSecUseAuthenticationContext: CFTypeRef,
}

// Feature `prelink-frameworks` (off by default since 1.0.0): the two libraries are launch-time
// dependencies and the calls are bound by the linker, as in 0.6.0 and earlier. Plan T16
// measured it no faster for a Secure Enclave read back to back (docs/pqc/evidence/t16-rc/;
// after 2 s of rest it was 0.69 ms faster there), and a software-key read pays for libraries
// it never calls.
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
        pub fn CFEqual(a: CFTypeRef, b: CFTypeRef) -> u8;
        pub fn CFErrorGetDomain(e: CFTypeRef) -> CFTypeRef;
        pub fn CFErrorGetCode(e: CFTypeRef) -> CFIndex;
        pub static kCFErrorDomainOSStatus: CFTypeRef;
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
        pub static kSecUseAuthenticationContext: CFTypeRef;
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
        CFEqual,
        CFErrorGetDomain,
        CFErrorGetCode,
        kCFErrorDomainOSStatus,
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
        kSecUseAuthenticationContext,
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

/// CoreFoundation starts 0.85 to 1.17 ms slower without `__CF_USER_TEXT_ENCODING` (medians in
/// the 1.0.0 release timing run on an Apple M5 Pro, `docs/pqc/evidence/t16-rc/`; the cause was
/// not traced). It then sets the variable itself, to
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
    let konst_in = |lib: *mut c_void, name: &std::ffi::CStr| -> Option<CFTypeRef> {
        let v = *(sym(lib, name)? as *const CFTypeRef);
        (!v.is_null()).then_some(v)
    };
    let konst = |name: &std::ffi::CStr| konst_in(sec, name);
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
        CFEqual: f!(cf, c"CFEqual"),
        CFErrorGetDomain: f!(cf, c"CFErrorGetDomain"),
        CFErrorGetCode: f!(cf, c"CFErrorGetCode"),
        kCFErrorDomainOSStatus: konst_in(cf, c"kCFErrorDomainOSStatus")?,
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
        kSecUseAuthenticationContext: konst(c"kSecUseAuthenticationContext")?,
    })
}

/// What keeps the chip's P-256 step from ever showing a prompt (plan 5.2 item 4): an
/// `LAContext` with `interactionNotAllowed` set, passed as `kSecUseAuthenticationContext` in
/// the dictionary of `SecKeyCreateWithData`. Apple's Security source (Security-61901,
/// SecKey.m `SecKeyCreateWithData` and SecCTKKey.m `initWithAttributes`) hands a key with a
/// token id that dictionary as is, and the token session it makes takes its `LAContext` from
/// `kSecUseAuthenticationContext`; every later operation of the key (the key exchange
/// included) runs in that session with `authenticateWhenNeeded`. `kSecUseAuthenticationUI`
/// is read only by `SecKeySetParameter`, never at creation, so it is not used here.
/// Loaded by `dlopen` in both builds (no framework is linked for it); any piece missing
/// fails the load, never a load without it.
struct Auth {
    /// `objc_msgSend`, once per signature used.
    msg_id: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void,
    msg_set_bool: unsafe extern "C" fn(*mut c_void, *const c_void, i8),
    msg_get_bool: unsafe extern "C" fn(*mut c_void, *const c_void) -> i8,
    msg_responds: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void) -> i8,
    la_context: *mut c_void,
    alloc: *const c_void,
    init: *const c_void,
    responds: *const c_void,
    set_not_interactive: *const c_void,
    not_interactive: *const c_void,
    la_error_domain: CFTypeRef,
    tk_error_domain: CFTypeRef,
}

// SAFETY: a class, selectors, function addresses and immortal constants; nothing is mutated.
unsafe impl Sync for Auth {}
unsafe impl Send for Auth {}

static AUTH: OnceLock<Option<Auth>> = OnceLock::new();

/// The codes that mean "this key needs a prompt, and none may be shown". From the SDK
/// headers: SecBase.h `errSecInteractionNotAllowed`, LAPublicDefines.h
/// `kLAErrorNotInteractive`, TKError.h `TKErrorCodeAuthenticationNeeded`. Security's own
/// mapping turns the second into the first (SecItem.m
/// `osstatus_for_localauthentication_error`); the key exchange of a token key passes the
/// token's error on as it is (SecCTKKey.m `SecCTKKeyCopyOperationResult`), so all three are
/// read.
const ERR_SEC_INTERACTION_NOT_ALLOWED: CFIndex = -25308;
const LA_ERROR_NOT_INTERACTIVE: CFIndex = -1004;
const TK_ERROR_AUTHENTICATION_NEEDED: CFIndex = -9;

const OBJC_PATH: &std::ffi::CStr = c"/usr/lib/libobjc.A.dylib";
const LA_PATH: &std::ffi::CStr = c"/System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication";
const TK_PATH: &std::ffi::CStr = c"/System/Library/Frameworks/CryptoTokenKit.framework/Versions/A/CryptoTokenKit";

fn auth() -> Result<&'static Auth, String> {
    AUTH.get_or_init(|| {
        // SAFETY: dlopen/dlsym with constant NUL-terminated names; every symbol is checked
        // for null and called only with the C signature declared in `Auth`.
        let a = unsafe { load_auth() };
        crate::trace::mark("LocalAuthentication ready");
        a
    })
    .as_ref()
    .ok_or_else(|| "cannot load LocalAuthentication".to_string())
}

unsafe fn load_auth() -> Option<Auth> {
    let open = |p: &std::ffi::CStr| {
        let h = libc::dlopen(p.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        (!h.is_null()).then_some(h)
    };
    let (objc, la, tk) = (open(OBJC_PATH)?, open(LA_PATH)?, open(TK_PATH)?);
    let sym = |lib: *mut c_void, name: &std::ffi::CStr| -> Option<*mut c_void> {
        let p = libc::dlsym(lib, name.as_ptr());
        (!p.is_null()).then_some(p)
    };
    let konst = |lib: *mut c_void, name: &std::ffi::CStr| -> Option<CFTypeRef> {
        let v = *(sym(lib, name)? as *const CFTypeRef);
        (!v.is_null()).then_some(v)
    };
    let send = sym(objc, c"objc_msgSend")?;
    let get_class: unsafe extern "C" fn(*const libc::c_char) -> *mut c_void =
        std::mem::transmute::<*mut c_void, _>(sym(objc, c"objc_getClass")?);
    let sel_register: unsafe extern "C" fn(*const libc::c_char) -> *const c_void =
        std::mem::transmute::<*mut c_void, _>(sym(objc, c"sel_registerName")?);
    let sel = |n: &std::ffi::CStr| {
        let s = sel_register(n.as_ptr());
        (!s.is_null()).then_some(s)
    };
    let la_context = get_class(c"LAContext".as_ptr());
    if la_context.is_null() {
        return None;
    }
    Some(Auth {
        msg_id: std::mem::transmute::<*mut c_void, _>(send),
        msg_set_bool: std::mem::transmute::<*mut c_void, _>(send),
        msg_get_bool: std::mem::transmute::<*mut c_void, _>(send),
        msg_responds: std::mem::transmute::<*mut c_void, _>(send),
        la_context,
        alloc: sel(c"alloc")?,
        init: sel(c"init")?,
        responds: sel(c"respondsToSelector:")?,
        set_not_interactive: sel(c"setInteractionNotAllowed:")?,
        not_interactive: sel(c"interactionNotAllowed")?,
        la_error_domain: konst(la, c"LAErrorDomain")?,
        tk_error_domain: konst(tk, c"TKErrorDomain")?,
    })
}

/// A new `LAContext` with `interactionNotAllowed` set and read back. None when any step
/// fails: the caller then does not load the key.
fn no_prompt_context(au: &Auth) -> Option<Cf> {
    // SAFETY: messages to the LAContext class and to the object it made, each with the
    // signature of its method; the object is owned (+1 from alloc/init) by the Cf, whose
    // CFRelease also releases an Objective-C object.
    unsafe {
        let o = (au.msg_id)(au.la_context, au.alloc);
        if o.is_null() {
            return None;
        }
        let ctx = Cf::new((au.msg_id)(o, au.init) as CFTypeRef)?;
        let o = ctx.0 as *mut c_void;
        if (au.msg_responds)(o, au.responds, au.set_not_interactive) == 0 || (au.msg_responds)(o, au.responds, au.not_interactive) == 0 {
            return None;
        }
        (au.msg_set_bool)(o, au.set_not_interactive, 1);
        ((au.msg_get_bool)(o, au.not_interactive) != 0).then_some(ctx)
    }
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

/// The cause of a failed call, from its CFErrorRef out-parameter (then released): a key
/// that needs a prompt, or `what`. Only the error's domain and code are read; no text of
/// it ever reaches a message.
fn cause(a: &Api, e: CFTypeRef, what: &str) -> EcdhError {
    let Some(e) = Cf::new(e) else { return what.into() };
    // SAFETY: a CFErrorRef owned by `e`.
    let (domain, code) = unsafe { ((a.CFErrorGetDomain)(e.0), (a.CFErrorGetCode)(e.0)) };
    // SAFETY: two CF objects (CFEqual is called only with both non-null).
    let is = |d: CFTypeRef| !domain.is_null() && !d.is_null() && unsafe { (a.CFEqual)(domain, d) } != 0;
    let needs_prompt = (is(a.kCFErrorDomainOSStatus) && code == ERR_SEC_INTERACTION_NOT_ALLOWED)
        || auth().is_ok_and(|au| {
            (is(au.la_error_domain) && code == LA_ERROR_NOT_INTERACTIVE)
                || (is(au.tk_error_domain) && code == TK_ERROR_AUTHENTICATION_NEEDED)
        });
    if needs_prompt {
        EcdhError::NeedsPrompt
    } else {
        what.into()
    }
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
    /// The context that forbids prompts, held as long as the key (its token session holds
    /// it too). None for a software test key, which cannot prompt.
    _no_prompt: Option<Cf>,
}

impl SeKey {
    /// `SecKeyCreateWithData(handle, {EC, private, tokenID SecureEnclave, "toid": handle,
    /// kSecUseAuthenticationContext: a context that forbids prompts})` (`Auth`).
    pub fn load(handle: &[u8]) -> Result<SeKey, EcdhError> {
        let a = api()?;
        let ctx = no_prompt_context(auth()?).ok_or("cannot make a context that forbids prompts")?;
        let h = data(a, handle).ok_or("CFDataCreate failed")?;
        // SAFETY: constant byte string.
        let toid = Cf::new(unsafe { (a.CFStringCreateWithBytes)(ptr::null(), b"toid".as_ptr(), 4, UTF8, 0) })
            .ok_or("CFString failed")?;
        let attrs = dict(
            a,
            &[a.kSecAttrKeyType, a.kSecAttrKeyClass, a.kSecAttrTokenID, toid.0, a.kSecUseAuthenticationContext],
            &[a.kSecAttrKeyTypeECSECPrimeRandom, a.kSecAttrKeyClassPrivate, a.kSecAttrTokenIDSecureEnclave, h.0, ctx.0],
        )
        .ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid CFData and CFDictionary; err is an out-parameter.
        let k = unsafe { (a.SecKeyCreateWithData)(h.0, attrs.0, &mut err) };
        let Some(key) = Cf::new(k) else { return Err(cause(a, err, "SecKeyCreateWithData failed")) };
        drop_err(err);
        Ok(SeKey { key, _no_prompt: Some(ctx) })
    }

    /// The test-keys build only: a software P-256 key in its x9.63 private form (what the
    /// test-keys helper makes), through the same calls with no chip token, for machines
    /// with no Secure Enclave. Never in a packaged build (scripts/package.sh).
    #[cfg(feature = "insecure-test-keys-never-ship")]
    pub fn load_software_test_key(x963_private: &[u8]) -> Result<SeKey, EcdhError> {
        let a = api()?;
        let d = data(a, x963_private).ok_or("CFDataCreate failed")?;
        let attrs = dict(a, &[a.kSecAttrKeyType, a.kSecAttrKeyClass], &[a.kSecAttrKeyTypeECSECPrimeRandom, a.kSecAttrKeyClassPrivate])
            .ok_or("CFDictionaryCreate failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid CFData and CFDictionary; err is an out-parameter.
        let k = unsafe { (a.SecKeyCreateWithData)(d.0, attrs.0, &mut err) };
        drop_err(err);
        Ok(SeKey { key: Cf::new(k).ok_or("SecKeyCreateWithData failed")?, _no_prompt: None })
    }
}

impl Ecdh for SeKey {
    fn public_x963(&self) -> Result<[u8; 65], EcdhError> {
        let a = api()?;
        // SAFETY: valid SecKeyRef.
        let p = Cf::new(unsafe { (a.SecKeyCopyPublicKey)(self.key.0) }).ok_or("SecKeyCopyPublicKey failed")?;
        let mut err: CFTypeRef = ptr::null();
        // SAFETY: valid public SecKeyRef.
        let d = unsafe { (a.SecKeyCopyExternalRepresentation)(p.0, &mut err) };
        let Some(d) = Cf::new(d) else { return Err(cause(a, err, "SecKeyCopyExternalRepresentation failed")) };
        drop_err(err);
        bytes_of(a, &d).try_into().map_err(|_| "public key is not 65 bytes".into())
    }

    fn ecdh(&self, peer_x963: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, EcdhError> {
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
        let Some(r) = Cf::new(r) else { return Err(cause(a, err, "SecKeyCopyKeyExchangeResult failed")) };
        drop_err(err);
        let b = bytes_of(a, &r);
        if b.len() != 32 {
            return Err("key exchange result is not 32 bytes".into());
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(b);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pieces of the no-prompt mechanism load, and a context with interaction not
    /// allowed is made and read back. Touches no chip and no key.
    #[test]
    fn a_context_that_forbids_prompts_is_made() {
        let au = auth().expect("LocalAuthentication, CryptoTokenKit and the Objective-C runtime load");
        assert!(no_prompt_context(au).is_some());
        assert!(api().is_ok());
    }
}
