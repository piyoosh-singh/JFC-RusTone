//! Runs pjsua with two accounts, the line and the phone, and carries out
//! what [`Bridge`] decides. pjsua's callbacks only queue what happened; the
//! main thread does the rest.

use std::ffi::{CStr, CString, c_char, c_int, c_uint};
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use pjsua_sys::*;
use rustone_core::account::Account;

use crate::bridge::{Action, Bridge, CallId, Happened, Side, dialable, masked, sip_user};

pub struct Config {
    pub account: Account,
    /// This computer's address on the router's network.
    pub line_address: Ipv4Addr,
    pub router_ip: Ipv4Addr,
    pub phone_address: Ipv4Addr,
    pub phone_port: u16,
    pub phone_password: String,
    pub sip_log: Option<PathBuf>,
}

/// Line first; the phone's codecs after it.
const CODECS: [&CStr; 5] = [c"AMR-WB/16000/1", c"AMR/8000/1", c"G722/16000/1", c"PCMA/8000/1", c"PCMU/8000/1"];

/// Declares `$var`, zero-initialises it and runs pjsua's `*_default`
/// function on it **in place**: some of these structs hold pointers to
/// themselves, so they must never be moved afterwards.
macro_rules! pj_default {
    ($var:ident : $ty:ty = $init:path) => {
        let mut $var: $ty = std::mem::zeroed();
        $init(&mut $var);
    };
}

enum Message {
    Call(Happened),
    Line { code: c_int, reason: String, expires: c_uint },
    Phone { address: String, port: c_int, tcp: bool, expires: c_uint },
}

static QUEUE: Mutex<Option<Sender<Message>>> = Mutex::new(None);
static LINE_ACCOUNT: AtomicI32 = AtomicI32::new(PJSUA_INVALID_ID);
static PHONE_ACCOUNT: AtomicI32 = AtomicI32::new(PJSUA_INVALID_ID);

fn queue(message: Message) {
    if let Some(tx) = QUEUE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(message);
    }
}

/// The signed-in phone.
struct Phone {
    address: String,
    port: c_int,
    tcp: bool,
    until: Instant,
}

pub fn run(config: &Config, stop: &AtomicBool) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    *QUEUE.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    let mut arena = Arena::default();
    // SAFETY: this thread creates, uses and destroys pjsua; the arena's
    // strings outlive it.
    unsafe {
        check(pjsua_create(), "starting the SIP stack")?;
        let result = start(config, &mut arena).and_then(|()| serve(config, stop, &rx));
        pjsua_call_hangup_all();
        shim::jf_relay_remove();
        // Also unregisters from the line.
        pjsua_destroy();
        result
    }
}

unsafe fn start(config: &Config, arena: &mut Arena) -> Result<()> {
    unsafe {
        pj_default!(ua: pjsua_config = pjsua_config_default);
        ua.user_agent = arena.pj(&format!("RusTone/{}", env!("CARGO_PKG_VERSION")));
        ua.srtp_secure_signaling = 0;
        ua.max_calls = 8;
        ua.cb.on_acc_find_for_incoming = Some(on_acc_find_for_incoming);
        ua.cb.on_reg_state2 = Some(on_reg_state2);
        ua.cb.on_incoming_call = Some(on_incoming_call);
        ua.cb.on_call_state = Some(on_call_state);
        ua.cb.on_call_media_state = Some(on_call_media_state);
        ua.cb.on_call_sdp_created = Some(on_call_sdp_created);
        ua.cb.on_dtmf_digit = Some(on_dtmf_digit);

        pj_default!(log: pjsua_logging_config = pjsua_logging_config_default);
        log.console_level = 2;
        log.level = 2;
        log.cb = Some(on_log);
        if let Some(path) = &config.sip_log {
            log.level = 5;
            log.console_level = 5;
            log.msg_logging = PJ_TRUE;
            log.log_filename = arena.pj(&path.to_string_lossy());
        }

        pj_default!(media: pjsua_media_config = pjsua_media_config_default);
        media.no_vad = PJ_TRUE;
        // No microphone or speaker, so no echo.
        media.ec_tail_len = 0;
        media.enable_ice = PJ_FALSE;
        media.clock_rate = 16000;
        media.channel_count = 1;
        check(pjsua_init(&ua, &log, &media), "setting up the SIP stack")?;

        let phone_address = config.phone_address.to_string();
        for (kind, name) in [(PJSIP_TRANSPORT_UDP, "UDP"), (PJSIP_TRANSPORT_TCP, "TCP")] {
            transport(kind, &phone_address, config.phone_port, arena)
                .map_err(|e| e.context(format!("cannot listen on {phone_address}:{} ({name})", config.phone_port)))?;
        }
        transport(PJSIP_TRANSPORT_TLS, &config.line_address.to_string(), 0, arena)?;

        let line = arena.pj(&config.router_ip.to_string());
        let password = arena.pj(&config.phone_password);
        check(shim::jf_relay_install(config.phone_port.into(), line.ptr, password.ptr, on_phone), "starting the phone's sign-in")?;

        check(pjsua_start(), "starting the SIP stack")?;
        check(pjsua_set_null_snd_dev(), "running without a sound device")?;
        set_codecs();
        add_phone_account(config, arena)?;
        add_line_account(config, arena)
    }
}

unsafe fn transport(kind: pjsip_transport_type_e, address: &str, port: u16, arena: &mut Arena) -> Result<()> {
    unsafe {
        pj_default!(tc: pjsua_transport_config = pjsua_transport_config_default);
        tc.port = port.into();
        tc.bound_addr = arena.pj(address);
        check(pjsua_transport_create(kind, &tc, ptr::null_mut()), "opening a SIP port")
    }
}

unsafe fn set_codecs() {
    unsafe {
        let mut infos: [pjsua_codec_info; 64] = std::mem::zeroed();
        let mut count = infos.len() as c_uint;
        if pjsua_enum_codecs(infos.as_mut_ptr(), &mut count) == PJ_SUCCESS {
            for info in &infos[..count as usize] {
                pjsua_codec_set_priority(&info.codec_id, 0);
            }
        }
        for (codec, priority) in CODECS.iter().zip((1..=128u8).rev()) {
            let id = pj_str(codec.as_ptr().cast_mut());
            if pjsua_codec_set_priority(&id, priority) != PJ_SUCCESS {
                eprintln!("codec {} is missing from this build", codec.to_string_lossy());
            }
        }
    }
}

unsafe fn add_phone_account(config: &Config, arena: &mut Arena) -> Result<()> {
    unsafe {
        pj_default!(ac: pjsua_acc_config = pjsua_acc_config_default);
        ac.id = arena.pj(&format!("<sip:line@{}:{}>", config.phone_address, config.phone_port));
        ac.register_on_acc_add = PJ_FALSE;
        ac.rtp_cfg.bound_addr = arena.pj(&config.phone_address.to_string());
        let mut id = PJSUA_INVALID_ID;
        check(pjsua_acc_add(&ac, PJ_FALSE, &mut id), "adding the phone's side")?;
        PHONE_ACCOUNT.store(id, Ordering::SeqCst);
        Ok(())
    }
}

/// The line, as RusTone's own account from a router registers it.
unsafe fn add_line_account(config: &Config, arena: &mut Arena) -> Result<()> {
    let a = &config.account;
    unsafe {
        pj_default!(ac: pjsua_acc_config = pjsua_acc_config_default);
        ac.id = arena.pj(&format!("<{};transport=tls>", a.sip_uri()));
        ac.reg_uri = arena.pj(&format!("sip:{};transport=tls", a.server));
        ac.proxy[0] = arena.pj(&format!("sip:{};transport=tls;lr", a.proxy));
        ac.proxy_cnt = 1;
        ac.reg_timeout = a.register_refresh;
        ac.ka_interval = a.keep_alive;
        ac.use_srtp = PJMEDIA_SRTP_DISABLED;
        ac.allow_via_rewrite = PJ_FALSE;
        ac.allow_sdp_nat_rewrite = PJ_FALSE;
        ac.allow_contact_rewrite = 0;
        ac.rtp_cfg.bound_addr = arena.pj(&config.line_address.to_string());
        ac.cred_count = 1;
        let cred = &mut ac.cred_info[0];
        cred.username = arena.pj(&a.auth_id);
        cred.realm = arena.pj("*");
        cred.scheme = arena.pj("Digest");
        cred.data_type = PJSIP_CRED_DATA_PLAIN_PASSWD as c_int;
        cred.data = arena.pj(&a.password);
        let mut id = PJSUA_INVALID_ID;
        check(pjsua_acc_add(&ac, PJ_TRUE, &mut id), "adding the line")?;
        LINE_ACCOUNT.store(id, Ordering::SeqCst);
        Ok(())
    }
}

/// Until Ctrl+C.
unsafe fn serve(config: &Config, stop: &AtomicBool, rx: &mpsc::Receiver<Message>) -> Result<()> {
    println!();
    println!("On the phone, add a SIP account with:");
    println!("  Username:  phone");
    println!("  Password:  {}", config.phone_password);
    println!("  Domain:    {}:{}", config.phone_address, config.phone_port);
    println!("  Transport: TCP");
    println!("Leave this window open. Press Ctrl+C to stop.\n");

    let mut bridge = Bridge::default();
    let mut phone: Option<Phone> = None;
    let mut line_ready = None;
    while !stop.load(Ordering::Relaxed) {
        let message = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => {
                if phone.as_ref().is_some_and(|p| p.until <= Instant::now()) {
                    phone = None;
                    println!("[phone] gone (it stopped refreshing its sign-in)");
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => bail!("the SIP stack stopped"),
        };
        match message {
            Message::Line { code, reason, expires } => {
                let ready = code / 100 == 2 && expires > 0;
                if line_ready != Some(ready) {
                    if ready { println!("[line]  registered") } else { println!("[line]  NOT registered: {code} {reason}") }
                    if matches!(code, 401 | 403 | 407) {
                        println!("[line]  the router turned the credentials down; close RusTone if it's open, then start the relay again");
                    }
                }
                line_ready = Some(ready);
            }
            Message::Phone { address, port, tcp, expires } => {
                if expires == 0 {
                    println!("[phone] signed out");
                    phone = None;
                } else {
                    if phone.as_ref().is_none_or(|p| p.address != address) {
                        println!("[phone] signed in from {address}");
                    }
                    let until = Instant::now() + Duration::from_secs(u64::from(expires) + 10);
                    phone = Some(Phone { address, port, tcp, until });
                }
            }
            Message::Call(happened) => {
                describe(&happened, phone.is_some());
                let mut todo = std::collections::VecDeque::from(bridge.on(happened, phone.is_some()));
                while let Some(action) = todo.pop_front() {
                    // SAFETY: pjsua runs, on this thread.
                    if let Some(result) = unsafe { perform(config, phone.as_ref(), action) } {
                        todo.extend(bridge.on(result, phone.is_some()));
                    }
                }
            }
        }
    }
    println!("Stopping...");
    Ok(())
}

fn describe(happened: &Happened, phone_ready: bool) {
    match happened {
        Happened::Incoming { side: Side::Line, call, number } => {
            println!("[call {call}] from the line: {}{}", masked(number), if phone_ready { "" } else { " (no phone signed in)" });
        }
        Happened::Incoming { side: Side::Phone, call, number } => println!("[call {call}] from the phone, to {}", masked(number)),
        Happened::Ringing(call) => println!("[call {call}] ringing"),
        Happened::Audio(call) => println!("[call {call}] audio up"),
        Happened::Answered(call) => println!("[call {call}] answered"),
        Happened::Ended { call, code } => println!("[call {call}] ended ({code})"),
        Happened::Placed { .. } | Happened::Digit { .. } => {}
    }
}

unsafe fn perform(config: &Config, phone: Option<&Phone>, action: Action) -> Option<Happened> {
    unsafe {
        match action {
            Action::Call { side, number, for_call } => {
                let call = place(config, phone, side, &number);
                if let Some(call) = call {
                    println!("[call {for_call}] continues as call {call} to the {}", if side == Side::Line { "line" } else { "phone" });
                }
                return Some(Happened::Placed { for_call, call });
            }
            Action::Answer { call, code } => {
                pj_default!(setting: pjsua_call_setting = pjsua_call_setting_default);
                setting.vid_cnt = 0;
                report(pjsua_call_answer2(call, &setting, code as c_uint, ptr::null(), ptr::null()), "answering");
            }
            Action::Hangup { call, code } => {
                report(pjsua_call_hangup(call, code as c_uint, ptr::null(), ptr::null()), "hanging up");
            }
            Action::Join(a, b) => {
                let slot = |call| call_info(call, |i| i.conf_slot).filter(|&slot| slot != PJSUA_INVALID_ID);
                if let (Some(a_slot), Some(b_slot)) = (slot(a), slot(b)) {
                    report(pjsua_conf_connect(a_slot, b_slot), "joining the audio");
                    report(pjsua_conf_connect(b_slot, a_slot), "joining the audio");
                    println!("[call {a}] joined with call {b}");
                }
            }
            Action::Digit { call, digit } => {
                let digits = CString::new(digit.to_string()).unwrap_or_default();
                let digits = pj_str(digits.as_ptr().cast_mut());
                report(pjsua_call_dial_dtmf(call, &digits), "sending a digit");
            }
        }
    }
    None
}

/// Places a call to the line's `number`, or to the phone showing `number`
/// as the caller.
unsafe fn place(config: &Config, phone: Option<&Phone>, side: Side, number: &str) -> Option<CallId> {
    let mut strings = Arena::default();
    let (account, target) = match side {
        Side::Line => (LINE_ACCOUNT.load(Ordering::SeqCst), format!("<sip:{number}@{};transport=tls>", config.account.domain)),
        Side::Phone => {
            let phone = phone?;
            let transport = if phone.tcp { ";transport=tcp" } else { "" };
            (PHONE_ACCOUNT.load(Ordering::SeqCst), format!("<sip:phone@{}:{}{transport}>", phone.address, phone.port))
        }
    };
    unsafe {
        pj_default!(setting: pjsua_call_setting = pjsua_call_setting_default);
        setting.vid_cnt = 0;
        pj_default!(message: pjsua_msg_data = pjsua_msg_data_init);
        if side == Side::Phone {
            let caller = dialable(number);
            let caller = if caller.is_empty() { "unknown" } else { &caller };
            message.local_uri = strings.pj(&format!("\"{caller}\" <sip:{caller}@{}:{}>", config.phone_address, config.phone_port));
        }
        let target = strings.pj(&target);
        let mut call = PJSUA_INVALID_ID;
        let status = pjsua_call_make_call(account, &target, &setting, ptr::null_mut(), &message, &mut call);
        report(status, "placing the call");
        (status == PJ_SUCCESS).then_some(call)
    }
}

// ---------------------------------------------------------------------------
// Callbacks (on pjsua's thread; must never unwind into C)

fn guard(f: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(f));
}

fn side_of(call: CallId) -> Option<Side> {
    let account = call_info(call, |i| i.acc_id)?;
    Some(if account == PHONE_ACCOUNT.load(Ordering::SeqCst) { Side::Phone } else { Side::Line })
}

unsafe extern "C" fn on_log(level: c_int, data: *const c_char, len: c_int) {
    guard(|| {
        if level <= 2 {
            // SAFETY: pjsua passes `len` readable bytes.
            let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len.max(0) as usize) };
            eprint!("{}", String::from_utf8_lossy(bytes));
        }
    });
}

unsafe extern "C" fn on_phone(address: *const c_char, port: c_int, is_tcp: c_int, expires: c_uint) {
    // SAFETY: the shim passes a NUL-terminated address.
    guard(|| queue(Message::Phone { address: unsafe { CStr::from_ptr(address) }.to_string_lossy().into_owned(), port, tcp: is_tcp != 0, expires }));
}

/// The port a call arrives on decides its side, not the names in it.
unsafe extern "C" fn on_acc_find_for_incoming(rdata: *const pjsip_rx_data, acc_id: *mut pjsua_acc_id) {
    guard(|| unsafe {
        let account = if shim::jf_relay_from_phone_side(rdata) != 0 { &PHONE_ACCOUNT } else { &LINE_ACCOUNT };
        *acc_id = account.load(Ordering::SeqCst);
    });
}

unsafe extern "C" fn on_reg_state2(_acc_id: pjsua_acc_id, info: *mut pjsua_reg_info) {
    guard(|| {
        // SAFETY: valid for the duration of the callback.
        let Some(param) = (unsafe { info.as_ref().and_then(|i| i.cbparam.as_ref()) }) else { return };
        let reason = if param.status == PJ_SUCCESS { pj_to_string(&param.reason) } else { error_text(param.status) };
        queue(Message::Line { code: param.code, reason, expires: param.expiration });
    });
}

unsafe extern "C" fn on_incoming_call(_acc_id: pjsua_acc_id, call: pjsua_call_id, _rdata: *mut pjsip_rx_data) {
    guard(|| {
        let Some(side) = side_of(call) else { return };
        let number = call_info(call, |i| match side {
            Side::Line => sip_user(&pj_to_string(&i.remote_info)).to_owned(),
            Side::Phone => dialable(sip_user(&pj_to_string(&i.local_info))),
        });
        queue(Message::Call(Happened::Incoming { side, call, number: number.unwrap_or_default() }));
    });
}

unsafe extern "C" fn on_call_state(call: pjsua_call_id, _event: *mut pjsip_event) {
    guard(|| {
        let Some((state, code)) = call_info(call, |i| (i.state, i.last_status)) else { return };
        let happened = match state {
            // Only the side we called rings; the other is told by us.
            PJSIP_INV_STATE_EARLY if call_info(call, |i| i.role) == Some(PJSIP_ROLE_UAC) => Happened::Ringing(call),
            PJSIP_INV_STATE_CONFIRMED => Happened::Answered(call),
            PJSIP_INV_STATE_DISCONNECTED => Happened::Ended { call, code },
            _ => return,
        };
        queue(Message::Call(happened));
    });
}

unsafe extern "C" fn on_call_media_state(call: pjsua_call_id) {
    guard(|| {
        if call_info(call, |i| i.media_status) == Some(PJSUA_CALL_MEDIA_ACTIVE) {
            queue(Message::Call(Happened::Audio(call)));
        }
    });
}

/// Offers carry the codecs of the side they go to; answers follow the offer.
unsafe extern "C" fn on_call_sdp_created(call: pjsua_call_id, sdp: *mut pjmedia_sdp_session, _pool: *mut pj_pool_t, remote: *const pjmedia_sdp_session) {
    guard(|| {
        if remote.is_null()
            && let Some(side) = side_of(call)
        {
            // SAFETY: pjsua lends the description for changing here.
            unsafe { shim::jf_sdp_limit_codecs(sdp, (side == Side::Line).into()) };
        }
    });
}

unsafe extern "C" fn on_dtmf_digit(call: pjsua_call_id, digit: c_int) {
    guard(|| {
        if let Some(digit) = u8::try_from(digit).ok().map(char::from).filter(|c| c.is_ascii_graphic()) {
            queue(Message::Call(Happened::Digit { call, digit }));
        }
    });
}

// ---------------------------------------------------------------------------
// Helpers

/// Keeps C strings alive while pjsua holds pointers to them.
#[derive(Default)]
struct Arena(Vec<CString>);

impl Arena {
    fn pj(&mut self, s: &str) -> pj_str_t {
        let c = CString::new(s.replace('\0', "")).unwrap_or_default();
        let out = pj_str_t { ptr: c.as_ptr().cast_mut(), slen: c.as_bytes().len() as pj_ssize_t };
        self.0.push(c);
        out
    }
}

/// The info's strings point into itself, so it's lent, not returned.
fn call_info<R>(call: pjsua_call_id, f: impl FnOnce(&pjsua_call_info) -> R) -> Option<R> {
    let mut info = MaybeUninit::<pjsua_call_info>::zeroed();
    // SAFETY: pjsua fills the info when it returns success.
    unsafe { (pjsua_call_get_info(call, info.as_mut_ptr()) == PJ_SUCCESS).then(|| f(info.assume_init_ref())) }
}

fn report(status: pj_status_t, what: &str) {
    if status != PJ_SUCCESS {
        eprintln!("{what} failed: {}", error_text(status));
    }
}

fn check(status: pj_status_t, what: &str) -> Result<()> {
    if status == PJ_SUCCESS { Ok(()) } else { bail!("{what} failed: {}", error_text(status)) }
}

fn error_text(status: pj_status_t) -> String {
    let mut buf = [0 as c_char; 256];
    // SAFETY: pj_strerror writes at most the buffer's length.
    pj_to_string(&unsafe { pj_strerror(status, buf.as_mut_ptr(), buf.len()) })
}

fn pj_to_string(s: &pj_str_t) -> String {
    if s.ptr.is_null() || s.slen <= 0 {
        return String::new();
    }
    // SAFETY: a pj_str_t points at `slen` bytes.
    String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(s.ptr.cast::<u8>(), s.slen as usize) }).into_owned()
}
