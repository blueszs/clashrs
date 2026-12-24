use futures::future::BoxFuture;

pub trait Runner: Send + Sync {
    /// Binds the listeners and serves them in the background. Returns what
    /// could not be bound; the rest is served anyway.
    fn start(&self) -> BoxFuture<'_, Vec<String>>;
    /// Signal the runner to shutdown.
    fn shutdown(&self);
    /// Waits until the runner has finished and its listeners are closed.
    fn join(&self) -> BoxFuture<'_, ()>;
}
