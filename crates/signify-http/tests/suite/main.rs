//! The crate's integration tests, built as one binary.

mod support;

mod auth_properties;
mod auth_reference_vectors;
mod http_client_cpu;
mod http_client_loopback;
mod http_client_provider;
mod http_client_reference_vectors;
mod request_response_properties;
mod request_response_reference_vectors;
mod retry_properties;
mod retry_reference_vectors;
mod transport_properties;
mod transport_reference_vectors;
