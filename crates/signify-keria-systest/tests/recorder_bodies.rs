//! How the recorder writes request and response bodies.

use std::error::Error;
use std::sync::Arc;

use keri_cesr::base64::decode_url_safe;
use signify_http::header::Headers;
use signify_http::transport::{Method, Request, RequestUrl, Response, ScriptedTransport, StatusCode, Transport};
use signify_keria_systest::{Observation, Recorder};

#[tokio::test]
async fn a_body_that_is_not_utf8_survives_the_transcript() -> Result<(), Box<dyn Error>> {
    let binary = vec![0xff, 0xfe, 0x00, 0x80];
    let inner = ScriptedTransport::new().respond(Response::new(StatusCode::new(200)?, Headers::new(), binary.clone())?);
    let recorder = Recorder::new("bodies", Arc::new(inner));
    let request = Request::builder(Method::Post, RequestUrl::new("http://localhost:3901/identifiers")?)
        .body(binary.clone())
        .build()?;
    recorder.execute(request).await?;

    let written = serde_json::to_string(&recorder.observations())?;
    let read: Vec<Observation> = serde_json::from_str(&written)?;
    let observation = read.first().ok_or("nothing was recorded")?;
    assert_eq!(observation.response_body, None);
    assert_eq!(observation.request_body, None);
    let response = observation
        .response_body_base64
        .as_deref()
        .ok_or("the response body was lost")?;
    let request = observation
        .request_body_base64
        .as_deref()
        .ok_or("the request body was lost")?;
    assert_eq!(decode_url_safe(response)?, binary);
    assert_eq!(decode_url_safe(request)?, binary);
    Ok(())
}

#[tokio::test]
async fn a_text_body_is_kept_as_text() -> Result<(), Box<dyn Error>> {
    let inner = ScriptedTransport::new().respond(Response::new(StatusCode::new(200)?, Headers::new(), b"{}".to_vec())?);
    let recorder = Recorder::new("bodies", Arc::new(inner));
    let request = Request::builder(Method::Get, RequestUrl::new("http://localhost:3901/identifiers")?).build()?;
    recorder.execute(request).await?;

    let written = serde_json::to_string(&recorder.observations())?;
    assert!(!written.contains("_body_base64"), "{written}");
    let read: Vec<Observation> = serde_json::from_str(&written)?;
    assert_eq!(
        read.first()
            .and_then(|observation| observation.response_body.as_deref()),
        Some("{}")
    );
    Ok(())
}
