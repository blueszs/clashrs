use async_trait::async_trait;
use futures::future::BoxFuture;

/// Serves a bound listener. Dropping it closes the listener.
pub type Serving<'a> = BoxFuture<'a, std::io::Result<()>>;

#[async_trait]
pub trait InboundHandlerTrait: Sync + Send {
    /// support tcp or not
    fn handle_tcp(&self) -> bool;
    /// support udp or not
    fn handle_udp(&self) -> bool;
    /// Binds the listener. Nothing is served until the result is polled.
    async fn listen_tcp(&self) -> std::io::Result<Serving<'_>>;
    async fn listen_udp(&self) -> std::io::Result<Serving<'_>>;
    /// Waits until the ports can be bound again, once the listeners are
    /// dropped. For protocols whose connections share the listening socket.
    async fn released(&self) {}
}
