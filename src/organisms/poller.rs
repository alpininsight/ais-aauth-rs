//! A sans-I/O poller for deferred (202) responses.
//!
//! The [`Poller`] never does I/O or sleeps. Each [`Poller::step`] returns
//! the next [`PollStep`]; the caller performs it (signs and sends the GET
//! or POST, sleeps, shows the interaction code, answers the clarification)
//! and feeds the result back as a [`PollInput`]. The same machine serves
//! blocking and async callers.
//!
//! Rules (Python reference 0.5.0): `429` adds 5 s to the wait, `503` waits
//! `Retry-After` or twice the default; a `Location` on a 202 must stay on
//! the same origin; each interaction code is shown once; a clarification
//! answer is sent as `{"action": "clarification_response", ...}`; GET
//! polls and clarification POSTs share `max_polls`. Terminal statuses map
//! to `denied` (403), `expired` (408), `invalid_code` (410),
//! `server_error` (500) or `unexpected_status`, unless the body names an
//! error.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::url::{resolve_same_origin, split_url};
use crate::molecules::deferred::{PendingBody, PendingStatus};
use crate::molecules::requirement::{Requirement, parse_requirement_header};
use crate::molecules::response::HttpResponse;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// Default number of polls.
pub const DEFAULT_MAX_POLLS: u32 = 60;
/// Default wait between polls in seconds.
pub const DEFAULT_POLL_WAIT: u64 = 5;

/// Poller options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollOptions {
    /// Maximum GET polls plus clarification POSTs.
    pub max_polls: u32,
    /// Default wait in seconds when there is no `Retry-After`.
    pub default_wait: u64,
    /// Emit [`PollStep::Interaction`] for interaction codes.
    pub interaction: bool,
    /// Emit [`PollStep::Clarify`] for clarification questions.
    pub clarification: bool,
}

impl Default for PollOptions {
    fn default() -> Self {
        Self {
            max_polls: DEFAULT_MAX_POLLS,
            default_wait: DEFAULT_POLL_WAIT,
            interaction: true,
            clarification: true,
        }
    }
}

/// What the caller does next.
#[derive(Debug, Clone, PartialEq)]
pub enum PollStep {
    /// Send a signed `GET` to `url`, then feed [`PollInput::Response`].
    Get {
        /// The pending URL.
        url: String,
    },
    /// Sleep, then feed [`PollInput::Continue`].
    Sleep {
        /// Seconds.
        seconds: u64,
    },
    /// Show the code to the person, then feed [`PollInput::Continue`].
    Interaction {
        /// `{url}?code=...` when the challenge names a URL; `None` means
        /// the agent composes it from the person server's
        /// `interaction_endpoint`.
        url: Option<String>,
        /// The interaction code.
        code: String,
    },
    /// Answer the question with [`PollInput::Answer`] (`None` to skip).
    Clarify {
        /// The pending URL.
        url: String,
        /// The `clarification` member.
        question: Value,
    },
    /// Send a signed JSON `POST` with `body` to `url`, then feed
    /// [`PollInput::Response`].
    Post {
        /// The pending URL.
        url: String,
        /// The body.
        body: Value,
    },
    /// Finished.
    Done(PollOutcome),
}

/// Input to [`Poller::step`].
#[derive(Debug, Clone, PartialEq)]
pub enum PollInput {
    /// Start or continue after a sleep or interaction.
    Continue,
    /// The response to a `Get` or `Post`.
    Response(HttpResponse),
    /// The answer to a `Clarify`.
    Answer(Option<Value>),
}

/// The end of polling.
#[derive(Debug, Clone, PartialEq)]
pub struct PollOutcome {
    /// 2xx or 3xx.
    pub success: bool,
    /// The final status (0 for `max_polls_exceeded`).
    pub status: u16,
    /// The JSON body (empty when not an object).
    pub body: Map<String, Value>,
    /// `auth_token` from the body.
    pub auth_token: Option<String>,
    /// The error code on failure.
    pub error: Option<ErrorCode>,
    /// `detail` or `error_description`.
    pub detail: Option<String>,
    /// The final response.
    pub response: Option<HttpResponse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Start,
    AwaitResponse,
    Slept,
    Interacted,
    AwaitAnswer,
    Done,
}

/// The polling state machine.
#[derive(Debug, Clone)]
pub struct Poller {
    url: String,
    options: PollOptions,
    wait: u64,
    count: u32,
    prompted: BTreeSet<(Option<String>, String)>,
    current: Option<HttpResponse>,
    phase: Phase,
}

fn retry_after(response: &HttpResponse, default: u64) -> u64 {
    response
        .header("retry-after")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map_or(default, |v| v.max(0).unsigned_abs())
}

fn terminal_code(status: u16) -> ErrorCode {
    match status {
        403 => ErrorCode::Denied,
        408 => ErrorCode::Expired,
        410 => ErrorCode::InvalidCode,
        500 => ErrorCode::ServerError,
        _ => ErrorCode::UnexpectedStatus,
    }
}

impl Poller {
    /// A poller for `pending_url` (already checked to be on the origin of
    /// the original request, see [`pending_location`]).
    pub fn new(pending_url: &str, options: PollOptions) -> Self {
        Self {
            url: pending_url.into(),
            options,
            wait: options.default_wait,
            count: 0,
            prompted: BTreeSet::new(),
            current: None,
            phase: Phase::Start,
        }
    }

    /// Start from the 202 that created the pending request instead of
    /// polling first.
    pub fn with_initial_response(mut self, response: HttpResponse) -> Self {
        self.current = Some(response);
        self
    }

    /// The current pending URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The number of GET polls and POSTs so far.
    pub fn polls(&self) -> u32 {
        self.count
    }

    /// Advance the machine.
    pub fn step(&mut self, input: PollInput) -> Result<PollStep> {
        match (self.phase, input) {
            (Phase::Done, _) => Err(Error::new(ErrorCode::InvalidRequest, "polling is finished")),
            (Phase::Start, PollInput::Continue) => match self.current.take() {
                Some(r) => {
                    self.current = Some(r);
                    self.evaluate(false)
                }
                None => Ok(self.get()),
            },
            (Phase::Slept, PollInput::Continue) => Ok(self.get()),
            (Phase::Interacted, PollInput::Continue) => self.evaluate(true),
            (Phase::AwaitResponse, PollInput::Response(r)) => {
                self.current = Some(r);
                self.evaluate(false)
            }
            (Phase::AwaitAnswer, PollInput::Answer(Some(answer))) => {
                if self.count >= self.options.max_polls {
                    return Ok(self.exceeded());
                }
                self.count += 1;
                self.phase = Phase::AwaitResponse;
                Ok(PollStep::Post {
                    url: self.url.clone(),
                    body: json!({
                        "action": "clarification_response",
                        "clarification_response": answer,
                    }),
                })
            }
            (Phase::AwaitAnswer, PollInput::Answer(None)) => Ok(self.sleep_default()),
            _ => Err(Error::new(
                ErrorCode::InvalidRequest,
                "unexpected input for the polling state",
            )),
        }
    }

    fn exceeded(&mut self) -> PollStep {
        self.phase = Phase::Done;
        PollStep::Done(PollOutcome {
            success: false,
            status: 0,
            body: Map::new(),
            auth_token: None,
            error: Some(ErrorCode::MaxPollsExceeded),
            detail: Some(format!("exceeded {} polls", self.options.max_polls)),
            response: None,
        })
    }

    fn get(&mut self) -> PollStep {
        if self.count >= self.options.max_polls {
            return self.exceeded();
        }
        self.count += 1;
        self.phase = Phase::AwaitResponse;
        PollStep::Get {
            url: self.url.clone(),
        }
    }

    fn sleep_default(&mut self) -> PollStep {
        let seconds = self
            .current
            .as_ref()
            .map_or(self.wait, |r| retry_after(r, self.wait));
        self.phase = Phase::Slept;
        PollStep::Sleep { seconds }
    }

    fn evaluate(&mut self, interacted: bool) -> Result<PollStep> {
        let response = self
            .current
            .clone()
            .ok_or_else(|| Error::new(ErrorCode::InvalidRequest, "no response to evaluate"))?;
        let body: Map<String, Value> = response.json_object();
        match response.status {
            429 => {
                self.wait += 5;
                let seconds = self.wait.max(retry_after(&response, self.wait));
                self.phase = Phase::Slept;
                Ok(PollStep::Sleep { seconds })
            }
            503 => {
                let seconds = retry_after(&response, (self.wait * 2).max(1));
                self.phase = Phase::Slept;
                Ok(PollStep::Sleep { seconds })
            }
            202 => self.pending(&response, &body, interacted),
            status => {
                self.phase = Phase::Done;
                let success = (200..400).contains(&status);
                let s = |k: &str| body.get(k).and_then(Value::as_str).map(String::from);
                let error = (!success).then(|| {
                    s("error")
                        .and_then(|e| ErrorCode::from_wire(&e))
                        .unwrap_or_else(|| terminal_code(status))
                });
                Ok(PollStep::Done(PollOutcome {
                    success,
                    status,
                    auth_token: s("auth_token"),
                    detail: s("detail").or_else(|| s("error_description")),
                    error,
                    body,
                    response: Some(response),
                }))
            }
        }
    }

    fn pending(
        &mut self,
        response: &HttpResponse,
        body: &Map<String, Value>,
        interacted: bool,
    ) -> Result<PollStep> {
        if !interacted && let Some(location) = response.header("location") {
            self.url = pending_location(&self.url, &location)?;
        }
        let parsed = match response.header(crate::molecules::requirement::AAUTH_REQUIREMENT) {
            Some(raw) => Some(parse_requirement_header(&raw)?),
            None => None,
        };
        let pending = PendingBody::from_value(&Value::Object(body.clone()));
        let requirement = parsed
            .as_ref()
            .map(|p| p.requirement.as_str().to_owned())
            .or_else(|| pending.requirement.clone());
        let code = parsed
            .as_ref()
            .and_then(|p| p.code.clone())
            .or_else(|| pending.code.clone());
        if !interacted
            && self.options.interaction
            && requirement.as_deref() == Some(Requirement::Interaction.as_str())
            && pending.status != Some(PendingStatus::Interacting)
            && let Some(code) = code
        {
            let url = match parsed.as_ref().and_then(|p| p.url.clone()) {
                Some(u) => Some(interaction_url(&u, &code)?),
                None => None,
            };
            if self.prompted.insert((url.clone(), code.clone())) {
                self.phase = Phase::Interacted;
                return Ok(PollStep::Interaction { url, code });
            }
        }
        if self.options.clarification
            && requirement.as_deref() == Some(Requirement::Clarification.as_str())
            && let Some(question) = body.get("clarification").filter(|q| !q.is_null())
        {
            self.phase = Phase::AwaitAnswer;
            return Ok(PollStep::Clarify {
                url: self.url.clone(),
                question: question.clone(),
            });
        }
        Ok(self.sleep_default())
    }
}

/// `{url}?code={code}` for an interaction URL that is https without user
/// info, query or fragment. The code is percent-encoded.
pub fn interaction_url(url: &str, code: &str) -> Result<String> {
    let ok = split_url(url).is_some_and(|p| {
        p.scheme == "https" && p.userinfo.is_none() && p.query.is_none() && p.fragment.is_none()
    });
    if !ok {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "invalid interaction URL",
        ));
    }
    let encoded: String = code
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Ok(format!("{url}?code={encoded}"))
}

/// Resolve a 202 `Location` against `base` and require the same origin,
/// no user info and no fragment (`invalid_request` otherwise).
pub fn pending_location(base: &str, location: &str) -> Result<String> {
    let bad = || {
        Error::new(
            ErrorCode::InvalidRequest,
            "pending Location must stay on the same origin",
        )
    };
    if location.is_empty() || location.contains('#') {
        return Err(bad());
    }
    resolve_same_origin(base, location).ok_or_else(bad)
}
