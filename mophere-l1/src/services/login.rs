//! login.k — Login / Session Service
//!
//! Handles authentication sessions. Accepts tokens from privmgr.k
//! and translates them into CallerCred for process identity setup.
//!
//! Flow: privmgr issues token → login.k consumes token → returns CallerCred
//! This separation ensures login.k never touches passwords directly.

use crate::services::privmgr::{PrivManager, PrivError};
use mophere_core::types::{CallerCred, Pid, Uid, Gid};

/// Login service errors
#[derive(Debug)]
pub enum LoginError {
    PrivError(PrivError),
    UserNotFound,
}

impl From<PrivError> for LoginError {
    fn from(e: PrivError) -> Self {
        LoginError::PrivError(e)
    }
}

/// Login Service (login.k)
///
/// Owns the PrivManager — all privilege requests route through here.
pub struct LoginService {
    privmgr: PrivManager,
}

impl LoginService {
    pub fn new(privmgr: PrivManager) -> Self {
        Self { privmgr }
    }

    /// Full login flow: verify password → issue token → consume → return cred.
    ///
    /// This is the standard path for `su` and initial login.
    pub fn login_with_password(
        &mut self,
        username: &str,
        password: &[u8],
        target_uid: Uid,
        target_gid: Gid,
    ) -> Result<CallerCred, LoginError> {
        // Step 1: Request privilege token from privmgr (checks password)
        let token = self.privmgr.request_privilege(
            username, password, target_uid, target_gid,
        )?;

        // Step 2: Consume the one-time token
        let consumed = self.privmgr.consume_token(token.id)?;

        // Step 3: Build CallerCred from the validated token
        Ok(CallerCred {
            uid: consumed.target_uid,
            gid: consumed.target_gid,
            pid: Pid(0), // Actual PID assigned by scheduler in real impl
        })
    }

    /// Token-based login (for sudo / programmatic elevation).
    ///
    /// The caller already obtained a token from privmgr via IPC.
    /// login.k just consumes it and returns credentials.
    pub fn login_with_token(&mut self, token_id: u64) -> Result<CallerCred, LoginError> {
        let consumed = self.privmgr.consume_token(token_id)?;
        Ok(CallerCred {
            uid: consumed.target_uid,
            gid: consumed.target_gid,
            pid: Pid(0),
        })
    }

    /// Access privmgr (read-only)
    pub fn privmgr(&self) -> &PrivManager {
        &self.privmgr
    }

    /// Access privmgr for user management (password setup, etc.)
    pub fn privmgr_mut(&mut self) -> &mut PrivManager {
        &mut self.privmgr
    }
}
