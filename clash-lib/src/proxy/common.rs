#[macro_export]
macro_rules! impl_default_connector {
    ($handler:ident) => {
        #[async_trait]
        impl DialWithConnector for $handler {
            fn support_dialer(&self) -> Option<&str> {
                self.opts.common_opts.connector.as_deref()
            }

            fn dialer(&self) -> Option<&dyn RemoteConnector> {
                let dialer = self.connector.get()?;
                tracing::debug!("{:?} is connecting via {:?}", self, dialer);
                Some(dialer.as_ref())
            }

            async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
                // Set once, when the proxy is loaded.
                let _ = self.connector.set(connector);
            }
        }
    };
}
