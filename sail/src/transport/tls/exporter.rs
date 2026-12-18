//! Keying material exported from a connection's TLS (RFC 5705, RFC 8446
//! section 7.5), for a protocol above it to bind itself to that TLS
//! session: what it derives from the material holds for this session
//! alone, and cannot be replayed or relayed into another.
//!
//! The protocol asks for its label in the connection's state
//! (`KeyingMaterial::request`) before TLS runs; the TLS layer, inbound or
//! outbound, plain or REALITY, exports it once its handshake is done
//! (`export_requested`), and the protocol reads it there afterwards.

use std::io;
use std::sync::Mutex;

use btls::ssl::SslRef;
use foreign_types::ForeignTypeRef;

use crate::session::ConnectionState;

/// The length of what is exported.
pub const KEYING_MATERIAL_LEN: usize = 32;

/// The keying material a connection's TLS exported for the label asked
/// for, kept in the connection's state.
#[derive(Default)]
pub struct KeyingMaterial(Mutex<Option<Exported>>);

struct Exported {
    label: &'static str,
    value: Option<[u8; KEYING_MATERIAL_LEN]>,
}

impl KeyingMaterial {
    /// Asks the TLS layer beneath to export material for `label`; what
    /// was exported before for another label is forgotten.
    pub fn request(&self, label: &'static str) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Exported { label, value: None });
    }

    /// What was exported for `label`, once the handshake is done.
    pub fn get(&self, label: &str) -> Option<[u8; KEYING_MATERIAL_LEN]> {
        let held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        held.as_ref()
            .filter(|e| e.label == label)
            .and_then(|e| e.value)
    }

    /// Sets what was exported for `label` without TLS (tests).
    #[cfg(test)]
    pub fn set(&self, label: &'static str, value: [u8; KEYING_MATERIAL_LEN]) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Exported {
            label,
            value: Some(value),
        });
    }
}

/// Exports what `state` asks for from `ssl`, whose handshake is done.
/// Nothing is exported where nothing was asked for. Over a detour whose
/// own connection is TLS too, the TLS run last, the protocol's own, is
/// what the material is kept from.
pub fn export_requested(state: &ConnectionState, ssl: &SslRef) -> io::Result<()> {
    let Some(material) = state.find::<KeyingMaterial>() else {
        return Ok(());
    };
    let mut held = material.0.lock().unwrap_or_else(|e| e.into_inner());
    let Some(exported) = held.as_mut() else {
        return Ok(());
    };
    exported.value = Some(export(ssl, exported.label)?);
    Ok(())
}

/// `KEYING_MATERIAL_LEN` bytes of keying material for `label`, with an
/// empty context.
pub fn export(ssl: &SslRef, label: &str) -> io::Result<[u8; KEYING_MATERIAL_LEN]> {
    let mut out = [0u8; KEYING_MATERIAL_LEN];
    let context: [u8; 0] = [];
    // SAFETY: `ssl` is a live SSL whose handshake is done; `out`, `label`
    // and `context` are valid for the lengths given. With `use_context`
    // set and no bytes, the context is empty rather than absent, which
    // TLS 1.2's exporter tells apart and TLS 1.3's does not.
    let ok = unsafe {
        btls_sys::SSL_export_keying_material(
            ssl.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            label.as_ptr().cast(),
            label.len(),
            context.as_ptr(),
            0,
            1,
        )
    };
    if ok != 1 {
        return Err(io::Error::other("tls: no keying material to export"));
    }
    Ok(out)
}

#[cfg(all(test, feature = "inbound-tls"))]
mod tests {
    use super::*;
    use crate::adapter::{InboundStreamHandler, InboundTransport};
    use crate::session::Session;
    use crate::transport::tls::TlsClient;

    const LABEL: &str = "EXPORTER-sail test";

    /// One handshake's two ends: what each exported for `LABEL`.
    async fn handshake(
        handler: &crate::transport::tls::inbound::StreamHandler,
        client: &TlsClient,
    ) -> ([u8; KEYING_MATERIAL_LEN], [u8; KEYING_MATERIAL_LEN]) {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let server_sess = Session::default();
        server_sess.state.get::<KeyingMaterial>().request(LABEL);
        let state = server_sess.state.clone();
        let (connected, served) = tokio::join!(
            client.connect("localhost", c, None, None),
            handler.handle(server_sess, Box::new(s))
        );
        let connected = connected.unwrap();
        let client_side = export(connected.conn().ssl(), LABEL).unwrap();
        assert!(matches!(served.unwrap(), InboundTransport::Stream(..)));
        let server_side = state.get::<KeyingMaterial>().get(LABEL).unwrap();
        (client_side, server_side)
    }

    /// Both ends of a handshake export the same material, the server's
    /// TLS layer as its state asked; another handshake exports other
    /// material, and another label nothing kept.
    #[tokio::test]
    async fn both_ends_agree_and_sessions_differ() {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let handler = crate::transport::tls::inbound::StreamHandler::new(
            cert.pem(),
            key_pair.serialize_pem(),
            vec![],
            Default::default(),
        )
        .unwrap();
        let client = TlsClient::with_identity(
            &[],
            Some(&cert.pem()),
            false,
            None,
            &crate::transport::tls::tests::test_roots(),
            None,
        )
        .unwrap();
        let (a_client, a_server) = handshake(&handler, &client).await;
        assert_eq!(a_client, a_server);
        let (b_client, b_server) = handshake(&handler, &client).await;
        assert_eq!(b_client, b_server);
        assert_ne!(a_client, b_client);

        let material = KeyingMaterial::default();
        material.request(LABEL);
        assert_eq!(material.get(LABEL), None);
        material.set(LABEL, a_client);
        assert_eq!(material.get("EXPORTER-other"), None);
        assert_eq!(material.get(LABEL), Some(a_client));
    }
}
