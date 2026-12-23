mod dial_failures;
mod dispatcher_impl;
pub(crate) mod proxy_quality;
pub(crate) mod relay;
#[cfg(feature = "mcp")]
pub(crate) use dispatcher_impl::reverse_lookup;
mod statistics_manager;
mod tracker;

#[cfg(feature = "mcp")]
pub use dial_failures::DialFailure;
pub use dispatcher_impl::Dispatcher;
pub(crate) use dispatcher_impl::{
    DispatcherOptions, active_chain, outbound_handler, route_session,
};
#[cfg(feature = "mcp")]
pub use statistics_manager::ClosedFlowInfo;
#[cfg(all(test, feature = "mcp"))]
pub use statistics_manager::FailureClass;
pub use statistics_manager::{Manager as StatisticsManager, UserTraffic};
pub use tracker::Tracker;
