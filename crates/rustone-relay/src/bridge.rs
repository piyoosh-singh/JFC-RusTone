//! Which call on the line belongs to which call on the phone, and what one
//! side doing something means for the other. No SIP here: it takes what
//! happened and answers with what to do.

use std::collections::HashMap;

pub type CallId = i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Line,
    Phone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Happened {
    /// A new call; `number` is who is calling (line) or who to call (phone).
    Incoming { side: Side, call: CallId, number: String },
    /// The outgoing call placed for `Action::Call { for_call }` exists, or
    /// couldn't be placed.
    Placed { for_call: CallId, call: Option<CallId> },
    Ringing(CallId),
    /// The call's audio is up.
    Audio(CallId),
    Answered(CallId),
    Ended { call: CallId, code: i32 },
    Digit { call: CallId, digit: char },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Call { side: Side, number: String, for_call: CallId },
    /// Answer an incoming call with this SIP code.
    Answer { call: CallId, code: i32 },
    Hangup { call: CallId, code: i32 },
    /// Join two calls' audio, both ways.
    Join(CallId, CallId),
    Digit { call: CallId, digit: char },
}

#[derive(Debug)]
struct Leg {
    side: Side,
    /// The call that came in, as opposed to the one we placed for it.
    came_in: bool,
    other: Option<CallId>,
    answered: bool,
    audio: bool,
}

#[derive(Debug, Default)]
pub struct Bridge {
    legs: HashMap<CallId, Leg>,
}

impl Bridge {
    pub fn on(&mut self, happened: Happened, phone_ready: bool) -> Vec<Action> {
        match happened {
            Happened::Incoming { side, call, number } => self.incoming(side, call, number, phone_ready),
            Happened::Placed { for_call, call } => self.placed(for_call, call),
            Happened::Ringing(call) => match self.other_incoming(call) {
                // The line already hears ringing.
                Some((other, Side::Phone)) => vec![Action::Answer { call: other, code: 180 }],
                _ => vec![],
            },
            Happened::Audio(call) => self.audio(call),
            Happened::Answered(call) => {
                if let Some(leg) = self.legs.get_mut(&call) {
                    leg.answered = true;
                }
                match self.other_incoming(call) {
                    Some((other, _)) => vec![Action::Answer { call: other, code: 200 }],
                    None => vec![],
                }
            }
            Happened::Ended { call, code } => self.ended(call, code),
            Happened::Digit { call, digit } => {
                self.legs.get(&call).and_then(|l| l.other).map(|other| Action::Digit { call: other, digit }).into_iter().collect()
            }
        }
    }

    fn incoming(&mut self, side: Side, call: CallId, number: String, phone_ready: bool) -> Vec<Action> {
        self.legs.insert(call, Leg { side, came_in: true, other: None, answered: false, audio: false });
        match side {
            Side::Line => {
                // Without a phone it only rings here, so the line's other
                // devices keep ringing too.
                let mut actions = vec![Action::Answer { call, code: 180 }];
                if phone_ready {
                    actions.push(Action::Call { side: Side::Phone, number, for_call: call });
                }
                actions
            }
            Side::Phone if number.is_empty() => vec![Action::Hangup { call, code: 484 }],
            Side::Phone => vec![Action::Call { side: Side::Line, number, for_call: call }],
        }
    }

    fn placed(&mut self, for_call: CallId, call: Option<CallId>) -> Vec<Action> {
        let Some(first) = self.legs.get_mut(&for_call) else {
            // The caller gave up meanwhile.
            return call.map(|call| Action::Hangup { call, code: 0 }).into_iter().collect();
        };
        let side = first.side;
        match call {
            Some(call) => {
                first.other = Some(call);
                let side = if side == Side::Line { Side::Phone } else { Side::Line };
                self.legs.insert(call, Leg { side, came_in: false, other: Some(for_call), answered: false, audio: false });
                vec![]
            }
            None if side == Side::Phone => vec![Action::Hangup { call: for_call, code: 503 }],
            None => vec![],
        }
    }

    fn audio(&mut self, call: CallId) -> Vec<Action> {
        let Some(leg) = self.legs.get_mut(&call) else { return vec![] };
        leg.audio = true;
        let (early, Some(other)) = (!leg.answered, leg.other) else { return vec![] };
        let Some(other_leg) = self.legs.get(&other) else { return vec![] };
        if other_leg.audio {
            return vec![Action::Join(call, other)];
        }
        // Ringback or an announcement from the line: let the phone hear it.
        if early && other_leg.came_in && other_leg.side == Side::Phone {
            return vec![Action::Answer { call: other, code: 183 }];
        }
        vec![]
    }

    fn ended(&mut self, call: CallId, code: i32) -> Vec<Action> {
        let Some(leg) = self.legs.remove(&call) else { return vec![] };
        let Some(other) = leg.other else { return vec![] };
        let Some(other_leg) = self.legs.get_mut(&other) else { return vec![] };
        other_leg.other = None;
        if other_leg.came_in && !other_leg.answered && other_leg.side == Side::Line && !leg.answered {
            // The phone declined or didn't answer: keep the home's other
            // devices ringing.
            return vec![];
        }
        let code = if other_leg.came_in && !other_leg.answered && code >= 400 { code } else { 0 };
        vec![Action::Hangup { call: other, code }]
    }

    /// The other side of `call`, when that is the unanswered call that came in.
    fn other_incoming(&self, call: CallId) -> Option<(CallId, Side)> {
        let other = self.legs.get(&call)?.other?;
        let leg = self.legs.get(&other)?;
        (leg.came_in && !leg.answered).then_some((other, leg.side))
    }
}

/// What a phone app sends as the number, as the line wants it: digits, `*`,
/// `#` and a leading `+`.
pub fn dialable(user: &str) -> String {
    let user = user.replace("%23", "#").replace("%2B", "+").replace("%2b", "+");
    user.char_indices().filter(|&(i, c)| c.is_ascii_digit() || c == '*' || c == '#' || (c == '+' && i == 0)).map(|(_, c)| c).collect()
}

/// The user part of a SIP address such as `"Name" <sip:user@host;x=y>`.
pub fn sip_user(uri: &str) -> &str {
    let lower = uri.to_ascii_lowercase();
    let start = ["sips:", "sip:", "tel:"].iter().find_map(|scheme| lower.find(scheme).map(|at| at + scheme.len()));
    let rest = &uri[start.unwrap_or(0)..];
    let rest = &rest[..rest.find(['>', ';', '?']).unwrap_or(rest.len())];
    rest.split_once('@').map_or(rest, |(user, _)| user)
}

/// A number for the screen: only its last four digits.
pub fn masked(number: &str) -> String {
    let shown: String = number.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    if number.chars().count() > 4 { format!("...{shown}") } else { shown }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Happened::*;

    fn incoming(side: Side, call: CallId) -> Happened {
        Incoming { side, call, number: "0123".into() }
    }

    #[test]
    fn a_call_from_the_line_rings_the_phone_and_joins() {
        let mut b = Bridge::default();
        assert_eq!(
            b.on(incoming(Side::Line, 1), true),
            [Action::Answer { call: 1, code: 180 }, Action::Call { side: Side::Phone, number: "0123".into(), for_call: 1 }]
        );
        assert_eq!(b.on(Placed { for_call: 1, call: Some(2) }, true), []);
        assert_eq!(b.on(Ringing(2), true), []);
        assert_eq!(b.on(Audio(2), true), []);
        assert_eq!(b.on(Answered(2), true), [Action::Answer { call: 1, code: 200 }]);
        assert_eq!(b.on(Audio(1), true), [Action::Join(1, 2)]);
        assert_eq!(b.on(Answered(1), true), []);
        assert_eq!(b.on(Ended { call: 1, code: 200 }, true), [Action::Hangup { call: 2, code: 0 }]);
        assert_eq!(b.on(Ended { call: 2, code: 200 }, true), []);
    }

    #[test]
    fn a_call_from_the_phone_reaches_the_line_with_its_ringback() {
        let mut b = Bridge::default();
        assert_eq!(b.on(incoming(Side::Phone, 1), true), [Action::Call { side: Side::Line, number: "0123".into(), for_call: 1 }]);
        b.on(Placed { for_call: 1, call: Some(2) }, true);
        assert_eq!(b.on(Ringing(2), true), [Action::Answer { call: 1, code: 180 }]);
        assert_eq!(b.on(Audio(2), true), [Action::Answer { call: 1, code: 183 }]);
        assert_eq!(b.on(Audio(1), true), [Action::Join(1, 2)]);
        assert_eq!(b.on(Answered(2), true), [Action::Answer { call: 1, code: 200 }]);
        assert_eq!(b.on(Digit { call: 1, digit: '5' }, true), [Action::Digit { call: 2, digit: '5' }]);
    }

    #[test]
    fn a_failed_call_tells_the_phone_why() {
        let mut b = Bridge::default();
        b.on(incoming(Side::Phone, 1), true);
        b.on(Placed { for_call: 1, call: Some(2) }, true);
        assert_eq!(b.on(Ended { call: 2, code: 486 }, true), [Action::Hangup { call: 1, code: 486 }]);
        b.on(incoming(Side::Phone, 3), true);
        assert_eq!(b.on(Placed { for_call: 3, call: None }, true), [Action::Hangup { call: 3, code: 503 }]);
    }

    #[test]
    fn the_home_keeps_ringing_without_the_phone() {
        let mut b = Bridge::default();
        assert_eq!(b.on(incoming(Side::Line, 1), false), [Action::Answer { call: 1, code: 180 }]);
        let mut b = Bridge::default();
        b.on(incoming(Side::Line, 1), true);
        b.on(Placed { for_call: 1, call: Some(2) }, true);
        assert_eq!(b.on(Ended { call: 2, code: 603 }, true), [], "declined on the phone");
        assert_eq!(b.on(Ended { call: 1, code: 487 }, true), []);
    }

    #[test]
    fn a_caller_who_gives_up_stops_the_phone() {
        let mut b = Bridge::default();
        b.on(incoming(Side::Line, 1), true);
        b.on(Placed { for_call: 1, call: Some(2) }, true);
        assert_eq!(b.on(Ended { call: 1, code: 487 }, true), [Action::Hangup { call: 2, code: 0 }]);
        b.on(incoming(Side::Phone, 3), true);
        b.on(Ended { call: 3, code: 487 }, true);
        assert_eq!(b.on(Placed { for_call: 3, call: Some(4) }, true), [Action::Hangup { call: 4, code: 0 }]);
    }

    #[test]
    fn numbers() {
        assert_eq!(sip_user("\"Ada\" <sip:+911234567890@ims.example;user=phone>"), "+911234567890");
        assert_eq!(sip_user("sip:100.64.0.1:5070"), "100.64.0.1:5070");
        assert_eq!(sip_user("<tel:0123;phone-context=x>"), "0123");
        assert_eq!(dialable("098-765 43210"), "09876543210");
        assert_eq!(dialable("%2B9198"), "+9198");
        assert_eq!(dialable("*123%23"), "*123#");
        assert_eq!(masked("+911234567890"), "...7890");
    }
}
