//! Hermetic assertions over which shape an agent answered an exchange submission with.
//!
//! `/exchanges` is answered with the bare message or an operation, depending on the agent; IPEX with an operation.

use std::error::Error;
use std::fs;
use std::path::Path;

use keria_types::api::OperationOutcome;
use serde::Deserialize;
use signify_client::endpoint::exchanges::ExchangeAnswer;

#[derive(Debug, Deserialize)]
struct Captured {
    scenario: String,
    preset: String,
    submissions: Vec<Submission>,
    conclusion: String,
}

#[derive(Debug, Deserialize)]
struct Submission {
    path: String,
    declared_upstream: String,
    sent: bool,
    answer: Option<String>,
    decodes_as_operation: bool,
    decodes_as_exchange: bool,
    error: Option<String>,
}

fn captured() -> Result<Option<Captured>, Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("the workspace root is not two levels above the manifest")?
        .join("crates/signify-client/fixtures/keria-integration/observations/exchange_answer.json");
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&fs::read_to_string(path)?)?))
}

#[test]
fn both_submission_paths_were_actually_reached() -> Result<(), Box<dyn Error>> {
    let Some(captured) = captured()? else {
        return Ok(());
    };
    assert_eq!(captured.scenario, "exchange_answer");
    assert_ne!(captured.preset, "");
    assert_eq!(captured.submissions.len(), 2);

    for submission in &captured.submissions {
        assert!(
            submission.sent,
            "{} never reached the agent: {}",
            submission.path,
            submission.error.as_deref().unwrap_or("no reason recorded")
        );
        assert!(submission.error.is_none());
        assert!(submission.answer.is_some(), "{} recorded no answer", submission.path);
    }

    let exchanges = captured
        .submissions
        .iter()
        .find(|entry| entry.path.ends_with("exchanges"))
        .ok_or("the recording never posted to the exchanges path")?;
    let ipex = captured
        .submissions
        .iter()
        .find(|entry| entry.path.contains("ipex"))
        .ok_or("the recording never posted to the ipex path")?;
    assert_eq!(exchanges.declared_upstream, "Exn");
    assert_eq!(ipex.declared_upstream, "ExchangeOperation");
    Ok(())
}

#[test]
fn every_answer_reads_as_exactly_one_shape() -> Result<(), Box<dyn Error>> {
    let Some(captured) = captured()? else {
        return Ok(());
    };

    for submission in &captured.submissions {
        let body = submission
            .answer
            .as_deref()
            .ok_or_else(|| format!("{} recorded no answer", submission.path))?;
        assert_ne!(
            submission.decodes_as_operation, submission.decodes_as_exchange,
            "{}'s answer contradicts the disjointness property",
            submission.path
        );

        let answer = ExchangeAnswer::from_body(body.as_bytes())
            .map_err(|error| format!("{}'s answer is neither shape: {error}", submission.path))?;
        let Some(operation) = answer.operation() else {
            assert!(submission.decodes_as_exchange);
            continue;
        };
        assert!(submission.decodes_as_operation);

        let said = answer
            .said()
            .ok_or_else(|| format!("{}'s answer carried no metadata", submission.path))?;
        match &operation.outcome {
            OperationOutcome::Completed(result) => assert_eq!(
                result.said, said,
                "the operation's result names a different message than its metadata"
            ),
            OperationOutcome::Failed(status) => {
                return Err(format!("{}'s operation failed: {}", submission.path, status.message).into());
            }
            OperationOutcome::Pending => {}
        }
        assert!(
            operation.name.ends_with(said),
            "the operation {} is not named after the message it carries",
            operation.name
        );
    }
    Ok(())
}

#[test]
fn the_ipex_path_answers_with_an_operation() -> Result<(), Box<dyn Error>> {
    let Some(captured) = captured()? else {
        return Ok(());
    };

    let ipex = captured
        .submissions
        .iter()
        .find(|entry| entry.path.contains("ipex"))
        .ok_or("the recording never posted to the ipex path")?;
    assert!(ipex.decodes_as_operation && !ipex.decodes_as_exchange);

    let exchanges = captured
        .submissions
        .iter()
        .find(|entry| entry.path.ends_with("exchanges"))
        .ok_or("the recording never posted to the exchanges path")?;
    assert_eq!(
        captured.conclusion.starts_with("**The two paths agree**"),
        exchanges.decodes_as_operation,
        "the recording concludes something else: {}",
        captured.conclusion
    );
    Ok(())
}
