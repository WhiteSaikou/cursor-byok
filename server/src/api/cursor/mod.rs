//! Wires the Cursor-facing API routes.

pub mod bidi;
mod handlers;
pub mod proxy;
mod run_sse;

pub use handlers::router;
pub(crate) use handlers::router_with_drift;
