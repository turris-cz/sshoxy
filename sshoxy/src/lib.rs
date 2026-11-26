use async_trait::async_trait;
use russh::server::{Msg, Session};
use russh::*;
use russh::{MethodKind, MethodSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::net::SocketAddr;
use tokio::sync::Mutex;

// ── SshServerHandler ─────────────────────────────────────────────────────────

/// Deals with connection from proxy to upstream SSH server.
#[derive(Clone)]
struct SshServerHandler {
    propagate_channel_failure: bool,
    /// Write half of the channel back to the connected SSH client.
    client_writer: Arc<Mutex<Option<ChannelWriteHalf<Msg>>>>,
    client_session_handle: Arc<Mutex<Option<server::Handle>>>,
}

impl SshServerHandler {
    /// Extract the client-side `ChannelId` and `server::Handle` together.
    /// Returns `None` if either is not yet populated, logging a warning.
    async fn client_id_and_handle(
        &self,
        context: &str,
    ) -> Option<(ChannelId, server::Handle)> {
        let writer_guard = self.client_writer.lock().await;
        let channel_id = match writer_guard.as_ref() {
            Some(w) => w.id(),
            None => {
                log::warn!("{}: client writer not ready, dropping frame", context);
                return None;
            }
        };
        drop(writer_guard);
        let handle_guard = self.client_session_handle.lock().await;
        match handle_guard.as_ref() {
            Some(h) => Some((channel_id, h.clone())),
            None => {
                log::warn!("{}: client session handle not ready, dropping frame", context);
                None
            }
        }
    }
}

impl client::Handler for SshServerHandler {
    type Error = russh::Error;

    #[allow(unused_variables)]
    async fn channel_success(
        &mut self,
        channel: ChannelId,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!("SSH server client: channel success (id={})", channel);
        if let Some((client_id, handle)) = self.client_id_and_handle("channel_success").await {
            handle
                .channel_success(client_id)
                .await
                .map_err(|_| Error::Disconnect)?;
        }
        Ok(())
    }

    #[allow(unused_variables)]
    async fn channel_failure(
        &mut self,
        channel: ChannelId,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!("SSH server client: channel failure (id={})", channel);
        if !self.propagate_channel_failure {
            return Ok(());
        }
        if let Some((client_id, handle)) = self.client_id_and_handle("channel_failure").await {
            handle
                .channel_failure(client_id)
                .await
                .map_err(|_| Error::Disconnect)?;
        }
        Ok(())
    }

    #[allow(unused_variables)]
    async fn extended_data(
        &mut self,
        channel: ChannelId,
        ext: u32,
        data: &[u8],
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "SSH server client: got extended data (size={}) (id={})",
            data.len(),
            channel
        );
        let guard = self.client_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.extended_data(ext, data).await,
            None => {
                log::warn!("extended_data: client writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "SSH server client: got data (size={}) (id={})",
            data.len(),
            channel
        );
        let guard = self.client_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.data(data).await,
            None => {
                log::warn!("data: client writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    /// NOTE: upstream host-key verification is intentionally bypassed here.
    /// This is a deliberate design choice for honeypot use-cases where the
    /// upstream server may not have a known/stable key. Any deployment that
    /// requires MITM protection **must not** use this library as-is and should
    /// implement its own `client::Handler` with proper key pinning.
    #[allow(unused_variables)]
    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    #[allow(unused_variables)]
    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!("SSH server client: channel close (id={})", channel);
        let guard = self.client_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.close().await,
            None => {
                log::warn!("channel_close: client writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!("SSH server client: channel eof (id={})", channel);
        let guard = self.client_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.eof().await,
            None => {
                log::warn!("channel_eof: client writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn exit_status(
        &mut self,
        channel: ChannelId,
        exit_status: u32,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "SSH server client: exit status {} (id={})",
            exit_status,
            channel
        );
        if let Some((client_id, handle)) = self.client_id_and_handle("exit_status").await {
            handle
                .exit_status_request(client_id, exit_status)
                .await
                .map_err(|_| Error::Disconnect)?;
        }
        Ok(())
    }
}

// ── ProxyHooks ────────────────────────────────────────────────────────────────

#[async_trait]
/// Extension trait for `Proxy<T>`.
///
/// Implement this on your handler type to intercept and transform credentials
/// (and, in future, other events) before they reach the upstream server.
/// All methods have default no-op implementations.
pub trait ProxyHooks: server::Handler {
    /// Called during password authentication, before the credentials are
    /// forwarded to the upstream server.
    ///
    /// The returned `(user, password)` pair is what gets forwarded. Override
    /// to inject metadata, log, or modify credentials.
    #[allow(unused_variables)]
    async fn pre_auth_password(
        &mut self,
        user: String,
        password: String,
        peer_addr: Option<SocketAddr>,
    ) -> (String, String) {
        (user, password)
    }
}

// ── Proxy<T> ──────────────────────────────────────────────────────────────────

/// Main structure representing the SSH proxy.
///
/// Implements `server::Handler` and delegates credential-related decisions to
/// the inner `T: ProxyHooks`. Create one instance with [`Proxy::new`] and pass
/// it to `russh::server::Server::new_client` via [`Proxy::clone_with_peer_addr`].
///
/// # Limitations
///
/// **Single-channel only.** Only one `channel_open_session` per connection is
/// supported. A second `channel_open_session` will overwrite the writer for the
/// first channel. SSH connection multiplexing (`direct-tcpip`, agent/X11
/// forwarding, multiple sessions) is not currently supported.
pub struct Proxy<T>
where
    T: server::Handler + Clone,
{
    handler: T,
    propagate_channel_failure: bool,
    peer_addr: Option<SocketAddr>,
    client_writer: Arc<Mutex<Option<ChannelWriteHalf<Msg>>>>,
    client_session_handle: Arc<Mutex<Option<server::Handle>>>,
    server_writer: Arc<Mutex<Option<ChannelWriteHalf<client::Msg>>>>,
    server_config: Arc<russh::client::Config>,
    server_addr: SocketAddr,
    /// Shared counter incremented once per `clone()`, giving each accepted
    /// connection a unique id for log correlation.
    connection_counter: Arc<AtomicUsize>,
    /// Unique id for this connection (0 = the template; 1+ = live connections).
    connection_id: usize,
}

impl<T> Clone for Proxy<T>
where
    T: server::Handler + Clone,
{
    fn clone(&self) -> Self {
        let connection_id = self.connection_counter.fetch_add(1, Ordering::Relaxed) + 1;
        Self {
            handler: self.handler.clone(),
            propagate_channel_failure: self.propagate_channel_failure,
            peer_addr: None,
            client_writer: Arc::new(Mutex::new(None)),
            client_session_handle: Arc::new(Mutex::new(None)),
            server_writer: Arc::new(Mutex::new(None)),
            server_config: self.server_config.clone(),
            server_addr: self.server_addr,
            connection_counter: self.connection_counter.clone(),
            connection_id,
        }
    }
}

impl<T> Proxy<T>
where
    T: server::Handler + Clone,
{
    /// Creates a new `Proxy` template.
    ///
    /// Call [`Proxy::clone_with_peer_addr`] (or `clone()`) inside
    /// `server::Server::new_client` to get a fresh per-connection instance.
    pub fn new(
        handler: T,
        server_config: russh::client::Config,
        server_addr: SocketAddr,
        propagate_channel_failure: bool,
    ) -> Self {
        Self {
            handler,
            peer_addr: None,
            propagate_channel_failure,
            client_writer: Arc::new(Mutex::new(None)),
            client_session_handle: Arc::new(Mutex::new(None)),
            server_writer: Arc::new(Mutex::new(None)),
            server_config: Arc::new(server_config),
            server_addr,
            connection_counter: Arc::new(AtomicUsize::new(0)),
            connection_id: 0,
        }
    }

    /// Returns a clone with the peer address set.
    ///
    /// Use this in `server::Server::new_client` so that `peer_addr` is
    /// propagated to `ProxyHooks::pre_auth_password`.
    pub fn clone_with_peer_addr(&self, peer_addr: Option<SocketAddr>) -> Self {
        let mut cloned = self.clone();
        cloned.peer_addr = peer_addr;
        cloned
    }
}

impl<T> server::Handler for Proxy<T>
where
    T: ProxyHooks + Send + Clone,
{
    type Error = T::Error;

    #[allow(unused_variables)]
    async fn auth_keyboard_interactive<'a>(
        &mut self,
        user: &str,
        submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<server::Auth, Self::Error> {
        log::debug!("Connected client ({}): auth_keyboard_interactive", self.connection_id);
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::Password);
        Ok(server::Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): auth_succeeded", self.connection_id);
        *self.client_session_handle.lock().await = Some(session.handle());
        Ok(())
    }

    #[allow(unused_variables)]
    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        log::debug!("Connected client ({}): auth_publickey", self.connection_id);
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::Password);
        Ok(server::Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    #[allow(unused_variables)]
    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "Connected client ({}): open_session (id={})",
            self.connection_id,
            channel.id()
        );
        let (mut reader, writer) = channel.split();
        *self.client_writer.lock().await = Some(writer);

        // Drain the channel's read half in a background task.
        // Without this drain the internal buffer fills up once
        // `channel_buffer_size` is reached and all writes stall.
        // The task terminates automatically when the channel closes.
        tokio::spawn(async move { while let Some(_msg) = reader.wait().await {} });

        reply.accept().await;
        Ok(())
    }

    #[allow(unused_variables)]
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        log::debug!("Connected client ({}): auth_password", self.connection_id);
        let (user, password) = self
            .handler
            .pre_auth_password(user.to_owned(), password.to_owned(), self.peer_addr)
            .await;

        let client_channel = Arc::new(Mutex::new(None));
        let client_session_handle = Arc::new(Mutex::new(None));
        let mut server_handle = client::connect(
            self.server_config.clone(),
            self.server_addr,
            SshServerHandler {
                propagate_channel_failure: self.propagate_channel_failure,
                client_writer: client_channel.clone(),
                client_session_handle: client_session_handle.clone(),
            },
        )
        .await?;

        let auth_result = server_handle
            .authenticate_password(user, password)
            .await?;

        if !auth_result.success() {
            log::debug!(
                "Connected client ({}): upstream server rejected credentials",
                self.connection_id
            );
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::Password);
            return Ok(server::Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            });
        }

        let channel = server_handle.channel_open_session().await?;

        self.client_writer = client_channel;
        self.client_session_handle = client_session_handle;

        let (mut reader, writer) = channel.split();
        *self.server_writer.lock().await = Some(writer);

        // Same drain pattern as `channel_open_session` above — keeps the
        // upstream channel from stalling while Handler callbacks handle the
        // data forwarding.
        tokio::spawn(async move { while let Some(_msg) = reader.wait().await {} });

        Ok(server::Auth::Accept)
    }

    #[allow(unused_variables)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): pty_request (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w
                .request_pty(true, term, col_width, row_height, pix_width, pix_height, modes)
                .await
                .map_err(Into::into),
            None => {
                log::warn!("pty_request: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): shell_request (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.request_shell(true).await.map_err(Into::into),
            None => {
                log::warn!("shell_request: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): env_request (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w
                .set_env(true, variable_name, variable_value)
                .await
                .map_err(Into::into),
            None => {
                log::warn!("env_request: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "Connected client ({}): got data (size={}) (id={})",
            self.connection_id,
            data.len(),
            channel
        );
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.data(data).await.map_err(Into::into),
            None => {
                log::warn!("data: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "Connected client ({}): got extended data (size={}) (id={})",
            self.connection_id,
            data.len(),
            channel
        );
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.extended_data(code, data).await.map_err(Into::into),
            None => {
                log::warn!("extended_data: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): channel_close (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.close().await.map_err(Into::into),
            None => {
                log::warn!("channel_close: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): channel_eof (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.eof().await.map_err(Into::into),
            None => {
                log::warn!("channel_eof: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!("Connected client ({}): exec_request (id={})", self.connection_id, channel);
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w.exec(true, data).await.map_err(Into::into),
            None => {
                log::warn!("exec_request: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }

    #[allow(unused_variables)]
    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::debug!(
            "Connected client ({}): window change request (id={})",
            self.connection_id,
            channel
        );
        let guard = self.server_writer.lock().await;
        match guard.as_ref() {
            Some(w) => w
                .window_change(col_width, row_height, pix_width, pix_height)
                .await
                .map_err(Into::into),
            None => {
                log::warn!("window_change_request: server writer not ready, dropping frame");
                Ok(())
            }
        }
    }
}
