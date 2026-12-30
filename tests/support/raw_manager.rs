//! A wire-level Manager for controlling when requests and replies end.

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};
use oinq::frame;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use review_protocol::AgentInfo;
use tokio::time::timeout;

use super::{Pki, WAIT, server_config_trusting};

// review-protocol's wire request codes are private. Keep these snapshots here
// so tests can control the streams without changing its public protocol API.
const GET_CONFIG: u32 = 36;
const UPDATE_CONFIG: u32 = 12;

pub struct RawManager(Endpoint);

impl RawManager {
    pub fn start(pki: &Pki) -> Result<Self> {
        let config = server_config_trusting(&pki.server, &pki.ca)?;
        Ok(Self(Endpoint::server(
            config,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )?))
    }

    pub fn addr(&self) -> Result<SocketAddr> {
        Ok(self.0.local_addr()?)
    }

    pub async fn accept(&self) -> Result<(Connection, AgentInfo)> {
        timeout(WAIT, async {
            let connection = self.0.accept().await.context("a new connection")?.await?;
            let (mut send, mut recv) = connection.accept_bi().await?;
            let info = frame::recv(&mut recv, &mut Vec::new()).await?;
            frame::send(
                &mut send,
                &mut Vec::new(),
                Ok::<_, String>(review_protocol::PROTOCOL_VERSION),
            )
            .await?;
            send.finish()?;
            Ok((connection, info))
        })
        .await?
    }
}

impl Drop for RawManager {
    fn drop(&mut self) {
        self.0.close(0_u32.into(), b"test finished");
    }
}

/// A fetch whose response is held until the test releases it.
pub struct Fetch(SendStream);

impl Fetch {
    pub async fn accept(connection: &Connection) -> Result<Self> {
        timeout(WAIT, async {
            let (send, mut recv) = connection.accept_bi().await?;
            let code: [u8; 4] = frame::recv(&mut recv, &mut Vec::new()).await?;
            assert_eq!(u32::from_le_bytes(code), GET_CONFIG);
            Ok(Self(send))
        })
        .await?
    }

    pub async fn respond(mut self, config: Option<&str>) -> Result<()> {
        frame::send(
            &mut self.0,
            &mut Vec::new(),
            config.ok_or_else(|| "config unavailable".to_string()),
        )
        .await?;
        self.0.finish()?;
        Ok(())
    }
}

/// A notice that leaves its request direction open until explicitly finished.
pub struct Notice {
    send: SendStream,
    recv: RecvStream,
}

impl Notice {
    pub async fn send(connection: &Connection) -> Result<Self> {
        let (mut send, recv) = connection.open_bi().await?;
        frame::send(&mut send, &mut Vec::new(), UPDATE_CONFIG.to_le_bytes()).await?;
        Ok(Self { send, recv })
    }

    pub async fn read_answer(&mut self) -> Result<()> {
        let answer: Result<(), String> =
            timeout(WAIT, frame::recv(&mut self.recv, &mut Vec::new())).await??;
        assert_eq!(answer, Ok(()));
        Ok(())
    }

    pub async fn finish(mut self) -> Result<()> {
        self.send.finish()?;
        assert_eq!(
            timeout(WAIT, self.recv.read_to_end(0)).await??,
            Vec::<u8>::new()
        );
        Ok(())
    }

    pub fn reset(mut self) -> Result<()> {
        self.send.reset(1_u32.into())?;
        self.recv.stop(1_u32.into())?;
        Ok(())
    }
}
